//! Contract drift of an imported OpenAPI description: the exchanges in
//! history that belong to the import's collection, compared with the
//! import's stored original (`anvil_contract::drift`), and revising the
//! import with chosen suggestions.
//!
//! An exchange belongs to the import when its saved request was imported
//! from it (its `ImportSource`, under the current or an earlier import id),
//! or sits under the import root, or, for an import that made its own
//! workspace, is any request of that workspace: a request the user added
//! next to the imported ones is checked against the same description, so
//! paths the description lacks show up. Unsaved drafts are not recorded
//! with a request id and are not included.

use crate::specs::{PreparedSpecReimport, SpecSourceRecord};
use crate::workspace::{attachment_in, folders_in, requests_in};
use crate::{App, AppError, Result};
use anvil_contract::observe::{BODY_NOT_JSON, BodyBudget, MAX_BODY_CHECKED, ObservedBody, ObservedResponse, body_of, query_names};
use anvil_contract::{DriftOptions, DriftReport, Observation, Revision, Spec};
use anvil_domain::Id;
use anvil_domain::execution::{BodyCompleteness, ContentDecoding, ExecutionRecord, exchange_duration_us};
use anvil_domain::workspace::{Folder, RequestDefinition};
use anvil_import::{ReimportApproval, ReimportPlan};
use anvil_storage::{StoreRead, kind};
use std::collections::{HashMap, HashSet};

/// History records read for a report at most.
pub const MAX_DRIFT_RECORDS: usize = 1_000;
/// History entries of the workspace scanned for them (most belong to other
/// requests in a busy workspace).
const MAX_DRIFT_SCAN: usize = 20 * MAX_DRIFT_RECORDS;

/// The exchanges of an import's collection, as observations.
pub struct Collected {
    pub observations: Vec<Observation>,
    /// Records of the workspace that were read.
    pub scanned: usize,
    /// Evidence deliberately unavailable after metadata redaction.
    pub notes: Vec<String>,
}

/// A drift report with the description it compared, so that a caller can
/// revise that description without reading and parsing it again.
pub struct SourcedReport {
    pub report: DriftReport,
    /// The import's stored original, parsed.
    pub spec: Spec,
    /// The name of the file it was imported from.
    pub file_name: String,
}

/// `folder` and every folder above it in `folders`. A parent that is not
/// stored ends the walk (its id is included), as does a parent cycle.
fn ancestry(folders: &[Folder], folder: Option<Id>) -> HashSet<Id> {
    let parents: HashMap<Id, Option<Id>> = folders.iter().map(|f| (f.meta.id, f.parent_id)).collect();
    let mut above = HashSet::new();
    let mut cur = folder;
    while let Some(id) = cur
        && above.insert(id)
    {
        cur = parents.get(&id).copied().flatten();
    }
    above
}

/// The import whose drift covers a saved request.
struct DriftSource {
    rec: SpecSourceRecord,
    /// The operation the request was imported from.
    hint: Option<String>,
    /// The import's stored original, if it is stored.
    original: Option<Vec<u8>>,
}

/// The first of the OpenAPI imports `sources` whose drift covers saved
/// request `request` of `ws`, with the operation the request was imported
/// from: what [`App::drift_requests`] of each source in turn would find, from
/// one listing of the workspace.
fn covering_import_in(
    r: &StoreRead<'_>,
    ws: &Id,
    request: &Id,
    sources: Vec<SpecSourceRecord>,
) -> anvil_storage::store::Result<Option<(SpecSourceRecord, Option<String>)>> {
    if sources.is_empty() {
        return Ok(None);
    }
    // The whole list, not the one request: a stored request that does not
    // authenticate fails the check whichever it is.
    let target = requests_in(r, ws)?.into_iter().find(|r| r.meta.id == *request);
    // The folders the request is in, read for the first import with a root.
    let mut above: Option<HashSet<Id>> = None;
    for rec in sources {
        let under_root = match rec.root_folder_id {
            Some(root) => {
                let above = match &mut above {
                    Some(above) => above,
                    none => none.insert(ancestry(&folders_in(r, ws)?, target.as_ref().and_then(|r| r.folder_id))),
                };
                above.contains(&root)
            }
            None => true,
        };
        let Some(target) = &target else { continue };
        let imported = |id: &Id| *id == rec.source.import_id || rec.previous_import_ids.contains(id);
        let hint = target.spec.source.as_ref().filter(|s| imported(&s.import_id)).map(|s| s.operation_key.clone());
        if hint.is_some() || under_root {
            return Ok(Some((rec, hint)));
        }
    }
    Ok(None)
}

/// Parse an import's stored original.
fn parse_original(bytes: &[u8]) -> Result<Spec> {
    #[cfg(test)]
    tests::PARSES.set(tests::PARSES.get() + 1);
    Spec::parse(bytes).map_err(|e| AppError::Invalid(format!("the imported original is not an OpenAPI description: {e}")))
}

impl App {
    /// The saved requests an import's drift covers, with the operation each
    /// was imported from.
    fn drift_requests(&self, rec: &SpecSourceRecord) -> Result<HashMap<Id, Option<String>>> {
        let requests: Vec<RequestDefinition> = self.requests(&rec.workspace_id)?;
        let ids: HashSet<Id> = std::iter::once(rec.source.import_id).chain(rec.previous_import_ids.iter().copied()).collect();
        let under_root: HashSet<Id> = match rec.root_folder_id {
            Some(root) => {
                let folders = self.folders(&rec.workspace_id)?;
                let mut inside: HashSet<Id> = HashSet::from([root]);
                // Parents precede children only by chance; iterate to a fixed point.
                loop {
                    let before = inside.len();
                    for f in &folders {
                        if f.parent_id.is_some_and(|p| inside.contains(&p)) {
                            inside.insert(f.meta.id);
                        }
                    }
                    if inside.len() == before {
                        break;
                    }
                }
                inside
            }
            None => HashSet::new(),
        };
        Ok(requests
            .into_iter()
            .filter_map(|r| {
                let src = r.spec.source.as_ref().filter(|s| ids.contains(&s.import_id));
                let belongs = src.is_some() || rec.root_folder_id.is_none() || r.folder_id.is_some_and(|f| under_root.contains(&f));
                belongs.then(|| (r.meta.id, src.map(|s| s.operation_key.clone())))
            })
            .collect())
    }

    /// The newest `limit` exchanges of the import's collection.
    pub fn drift_observations(&self, import_id: &Id, limit: usize) -> Result<Collected> {
        let rec = self.spec_source_any(import_id)?;
        let requests = self.drift_requests(&rec)?;
        let entries = self.store.list_history(Some(&rec.workspace_id), None, (limit.min(MAX_DRIFT_RECORDS) * 20).min(MAX_DRIFT_SCAN))?;
        let mut observations = vec![];
        let mut scanned = 0;
        let mut notes = vec![];
        let mut budget = BodyBudget::default();
        for e in entries {
            let Some(rid) = e.request_id.as_deref().and_then(|r| r.parse::<Id>().ok()) else { continue };
            let Some(hint) = requests.get(&rid) else { continue };
            scanned += 1;
            let Some((record, body)) = self.store.get_history::<ExecutionRecord>(&e.id)? else { continue };
            let body = body.map(|b| b.to_vec());
            for note in metadata_notes(&record) {
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
            observations.push(observation(&record, body.as_deref(), hint.clone(), &mut budget));
            if observations.len() >= limit.min(MAX_DRIFT_RECORDS) {
                break;
            }
        }
        Ok(Collected { observations, scanned, notes })
    }

    /// The import whose drift covers saved request `request` of `ws` (`None`:
    /// none does) with its stored original, chosen and read in one read
    /// transaction: a reimport, which replaces the original, commits before
    /// or after it.
    fn drift_source_of(&self, ws: &Id, request: &Id) -> Result<Option<DriftSource>> {
        Ok(self.store.read_consistently(|r| {
            let mut sources: Vec<SpecSourceRecord> = r.list(kind::SPEC_SOURCE, Some(ws))?;
            sources.retain(|s| s.source.kind == anvil_import::SourceKind::OpenApi);
            let Some((rec, hint)) = covering_import_in(r, ws, request, sources)? else { return Ok(None) };
            #[cfg(test)]
            crate::workspace::tests::between_reads();
            let original = attachment_in(r, &rec.original_sha256)?;
            Ok(Some(DriftSource { rec, hint, original }))
        })?)
    }

    fn drift_spec(&self, import_id: &Id) -> Result<Spec> {
        self.source_spec(&self.spec_source_any(import_id)?)
    }

    fn source_spec(&self, rec: &SpecSourceRecord) -> Result<Spec> {
        parse_original(&self.source_original(rec)?)
    }

    /// Compare the import's collection history with its description.
    pub fn drift_report(&self, import_id: &Id, limit: usize) -> Result<DriftReport> {
        Ok(self.drift_report_with_source(import_id, limit)?.report)
    }

    /// [`App::drift_report`] with the description it compared.
    pub fn drift_report_with_source(&self, import_id: &Id, limit: usize) -> Result<SourcedReport> {
        let rec = self.spec_source_any(import_id)?;
        let spec = self.source_spec(&rec)?;
        let c = self.drift_observations(import_id, limit)?;
        let mut report = anvil_contract::analyze(&spec, &c.observations, &DriftOptions::default());
        report.notes.extend(c.notes);
        if c.observations.is_empty() {
            report.notes.push("No sends of this collection are in history yet: send its requests (or run them) and check again.".into());
        }
        Ok(SourcedReport { report, spec, file_name: rec.file_name })
    }

    /// Check one recorded exchange against the description its request was
    /// imported from (or whose collection it is in). `None` when it belongs
    /// to no OpenAPI import.
    pub fn drift_check_execution(&self, execution_id: &Id) -> Result<Option<(SpecSourceRecord, DriftReport)>> {
        let Some((record, body)) = self.store.get_history::<ExecutionRecord>(&execution_id.to_string())? else {
            return Err(AppError::NotFound("the exchange (history is off, or it was pruned)".into()));
        };
        let (Some(ws), Some(rid)) = (record.workspace_id, record.request_id) else { return Ok(None) };
        let Some(DriftSource { rec, hint, original }) = self.drift_source_of(&ws, &rid)? else { return Ok(None) };
        let spec = parse_original(&original.ok_or_else(|| AppError::NotFound("the imported original".into()))?)?;
        let body = body.map(|b| b.to_vec());
        let obs = observation(&record, body.as_deref(), hint, &mut BodyBudget::default());
        let mut report = anvil_contract::analyze(&spec, &[obs], &DriftOptions::default());
        report.notes.extend(metadata_notes(&record));
        Ok(Some((rec, report)))
    }

    /// The import's description revised with the suggestions `ids` of a
    /// fresh report.
    pub fn drift_revise(&self, import_id: &Id, ids: &[String], limit: usize) -> Result<Revision> {
        let spec = self.drift_spec(import_id)?;
        let c = self.drift_observations(import_id, limit)?;
        let report = anvil_contract::analyze(&spec, &c.observations, &DriftOptions::default());
        Ok(anvil_contract::revise(&spec, &report, ids))
    }

    /// [`App::drift_revise`] for saving a revision the user chose from a
    /// report they are looking at: a suggestion id names the change on this
    /// description, so an id the fresh report lacks means that change is
    /// different now (new traffic, a new version) and nothing is written.
    pub fn drift_revise_exact(&self, import_id: &Id, ids: &[String], limit: usize) -> Result<Revision> {
        let spec = self.drift_spec(import_id)?;
        let c = self.drift_observations(import_id, limit)?;
        let report = anvil_contract::analyze(&spec, &c.observations, &DriftOptions::default());
        let changed = ids.iter().filter(|id| !report.suggestions.iter().any(|s| &s.id == *id)).count();
        if changed > 0 {
            return Err(AppError::Invalid(format!("{changed} of the chosen revisions changed since this report; check again")));
        }
        Ok(anvil_contract::revise(&spec, &report, ids))
    }

    /// What reimporting the revised description would change.
    pub fn drift_reimport_plan(&self, import_id: &Id, ids: &[String], limit: usize) -> Result<(Revision, ReimportPlan)> {
        let rev = self.drift_revise(import_id, ids, limit)?;
        let current = self.spec_source_any(import_id)?.source.import_id;
        let plan = self.spec_reimport_plan(&current, rev.text.as_bytes())?;
        Ok((rev, plan))
    }

    /// Reimport the revised description as the import's new version: new
    /// operations become requests, safe updates apply, and conflicts and
    /// removals are kept as they are (see `docs/import.md#reimport`).
    ///
    /// The analysis runs again here, so `digest` (the previewed
    /// [`Revision::digest`]) must match: new traffic or a new version in
    /// between refuses the update instead of applying something else.
    pub fn drift_reimport_apply(&self, import_id: &Id, ids: &[String], limit: usize, digest: &str) -> Result<(Revision, usize)> {
        let (rev, prepared) = self.prepare_drift_reimport(import_id, ids, limit, digest)?;
        let n = self.apply_prepared_spec_reimport(prepared, &ReimportApproval::default())?;
        Ok((rev, n))
    }

    /// [`App::drift_reimport_apply`] up to the write: the revision, and the
    /// reimport of it that [`App::apply_prepared_spec_reimport`] applies with
    /// the default approval (conflicts and removals kept as they are), for a
    /// caller that checks what it would write first
    /// ([`App::spec_reimport_outcome`]).
    pub fn prepare_drift_reimport(
        &self,
        import_id: &Id,
        ids: &[String],
        limit: usize,
        digest: &str,
    ) -> Result<(Revision, PreparedSpecReimport)> {
        let rev = self.drift_revise(import_id, ids, limit)?;
        if rev.digest != digest {
            return Err(AppError::Invalid(
                "the revision changed since the preview (new traffic or a new version); preview it again".into(),
            ));
        }
        if rev.applied.is_empty() {
            return Err(AppError::Invalid("none of the chosen suggestions applies any more; check again".into()));
        }
        let rec = self.spec_source_any(import_id)?;
        let prepared = self.prepare_spec_reimport(&rec.source.import_id, rev.text.as_bytes().to_vec(), rec.file_name)?;
        Ok((rev, prepared))
    }
}

fn metadata_notes(record: &ExecutionRecord) -> Vec<String> {
    let mut notes = vec![];
    if record.prepared.content_type.is_some() && observable_media_type(record.prepared.content_type.as_deref()).is_none() {
        notes.push("Request media types containing redacted secrets were not checked.".into());
    }
    if record.response.as_ref().is_some_and(|r| {
        (r.body.content_type.is_some() && observable_media_type(r.body.content_type.as_deref()).is_none())
            || r.body.content_encoding.as_deref().is_some_and(redacted)
    }) {
        notes.push("Response metadata containing redacted secrets limits media-type or body checks.".into());
    }
    notes
}

fn contains_redacted(body: &[u8]) -> bool {
    let marker = anvil_domain::secret::REDACTED.as_bytes();
    body.windows(marker.len()).any(|w| w == marker)
}

fn redacted(value: &str) -> bool {
    value.contains(anvil_domain::secret::REDACTED)
}

/// Parameters do not select a contract media type; a redacted essence is
/// unknown evidence and must never create a new media-type suggestion.
fn observable_media_type(value: Option<&str>) -> Option<String> {
    let value = value?;
    let essence = value.split(';').next().unwrap_or(value);
    (!redacted(essence)).then(|| essence.trim().to_string())
}

/// An observation of a recorded exchange. `raw` is the stored response
/// body (still content-encoded), when history kept it; bodies parsed count
/// against `budget`.
pub fn observation(r: &ExecutionRecord, raw: Option<&[u8]>, hint: Option<String>, budget: &mut BodyBudget) -> Observation {
    let response = r.response.as_ref().map(|resp| {
        let ct = observable_media_type(resp.body.content_type.as_deref());
        let metadata_redacted =
            (resp.body.content_type.is_some() && ct.is_none()) || resp.body.content_encoding.as_deref().is_some_and(redacted);
        let complete = matches!(resp.body.completeness, BodyCompleteness::Complete) && !resp.body.display_truncated;
        let decoding_ok = !matches!(resp.body.decoding, Some(ContentDecoding::Failed | ContentDecoding::Unsupported));
        let body = match (resp.body.completeness, raw) {
            (BodyCompleteness::NoBody, _) => ObservedBody::Empty,
            // Nothing arrived, or what arrived decoded to nothing.
            (_, None) if complete && (resp.body.wire_bytes == 0 || (decoding_ok && resp.body.decoded_bytes == Some(0))) => {
                ObservedBody::Empty
            }
            // Cut short before any of the body arrived: not an empty body.
            (_, None) if resp.body.wire_bytes == 0 => ObservedBody::Unavailable("the response was cut short before its body".into()),
            _ if metadata_redacted => ObservedBody::Unavailable("response media type or content coding was redacted".into()),
            (_, None) => ObservedBody::Unavailable("history keeps no response bodies (Settings → History)".into()),
            (_, Some(bytes)) => {
                // Decoding stops just past what is checked (a larger body
                // is reported as too large).
                let limit = r.prepared.settings.limits.max_decoded_bytes.min(MAX_BODY_CHECKED as u64 + 1);
                let (body, scrubbed) = match anvil_transport::decode::decode(resp.body.content_encoding.as_deref(), bytes, limit) {
                    anvil_transport::decode::DecodeOutcome::Identity => {
                        (body_of(ct.as_deref(), bytes, complete, budget), contains_redacted(bytes))
                    }
                    anvil_transport::decode::DecodeOutcome::Decoded { bytes, truncated_at_limit } => {
                        (body_of(ct.as_deref(), &bytes, complete && !truncated_at_limit, budget), contains_redacted(&bytes))
                    }
                    _ => (ObservedBody::Unavailable("the body could not be decoded".into()), false),
                };
                // History scrubs sensitive extracted values out of the body it
                // keeps, which can leave the server's valid JSON unparsable.
                match body {
                    ObservedBody::Unavailable(why) if scrubbed && why == BODY_NOT_JSON => {
                        ObservedBody::Unavailable("sensitive values were redacted from the stored body".into())
                    }
                    body => body,
                }
            }
        };
        ObservedResponse {
            status: resp.status,
            content_type: ct,
            headers: resp.headers.iter().map(|h| h.name.to_ascii_lowercase()).collect(),
            bytes: resp.body.decoded_bytes.filter(|_| decoding_ok).or(Some(resp.body.wire_bytes)),
            body,
        }
    });
    Observation {
        id: r.id.to_string(),
        at: Some(r.started_at),
        method: r.prepared.method.to_ascii_uppercase(),
        url: r.prepared.url.clone(),
        operation_hint: hint,
        request_content_type: observable_media_type(r.prepared.content_type.as_deref()),
        request_bytes: r.prepared.body_bytes,
        query: query_names(&r.prepared.url),
        request_headers: r.prepared.headers.iter().map(|h| h.name.to_ascii_lowercase()).collect(),
        response,
        latency_ms: exchange_duration_us(&r.attempts).map(|us| us as f64 / 1000.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::SpecTarget;
    use crate::workspace::tests::{BETWEEN, lists_read, new_app, put_folder, second_app};
    use anvil_domain::request::RequestSpec;
    use anvil_import::ImportOptions;
    use std::cell::Cell;

    thread_local! {
        /// How often this thread read and parsed an import's original.
        pub(super) static PARSES: Cell<usize> = const { Cell::new(0) };
    }

    fn import(app: &App, title: &str, target: SpecTarget) -> SpecSourceRecord {
        let doc = format!(
            r#"{{"openapi":"3.1.0","info":{{"title":"{title}","version":"1"}},"servers":[{{"url":"https://api.invalid"}}],
              "paths":{{"/{title}":{{"get":{{"operationId":"{title}","responses":{{"200":{{"description":"ok"}}}}}}}}}}}}"#
        );
        let done = app.spec_import(doc.as_bytes(), &format!("{title}.json"), &ImportOptions::default(), target).unwrap();
        app.spec_source_any(&done.import_id).unwrap()
    }

    #[test]
    fn a_response_check_finds_its_import_from_one_listing() {
        let root = tempfile::tempdir().unwrap();
        let app = new_app(root.path());
        let ws = app.create_workspace("Shared").unwrap().meta.id;
        for title in ["one", "two", "three"] {
            import(&app, title, SpecTarget::Workspace { workspace_id: ws });
        }
        let sources = app.spec_sources(&ws).unwrap();
        assert_eq!(sources.len(), 3);
        let http = || RequestSpec::http("GET", "https://api.invalid/added");
        let mut requests = app.requests(&ws).unwrap();
        // Imported requests, one of them moved out of its import root.
        assert_eq!(requests.len(), 3);
        app.move_request(&requests[1].meta.id, None, 9.0).unwrap();
        // Added below each import root, two folders down.
        for rec in &sources {
            let outer = app.create_folder(&ws, rec.root_folder_id, "outer").unwrap().meta.id;
            let inner = app.create_folder(&ws, Some(outer), "inner").unwrap().meta.id;
            requests.push(app.create_request(&ws, Some(inner), "nested", http()).unwrap());
            requests.push(app.create_request(&ws, rec.root_folder_id, "at the root", http()).unwrap());
        }
        // In no import: at the top level, in another folder, in a cycle.
        let plain = app.create_folder(&ws, None, "plain").unwrap().meta.id;
        let mut a = app.create_folder(&ws, None, "a").unwrap();
        let b = app.create_folder(&ws, Some(a.meta.id), "b").unwrap().meta.id;
        for folder in [None, Some(plain), Some(b)] {
            requests.push(app.create_request(&ws, folder, "outside", http()).unwrap());
        }
        a.parent_id = Some(b);
        put_folder(&app, &a);

        let covering = |id: Id, sources: Vec<SpecSourceRecord>| {
            lists_read(|| app.store.read_consistently(|r| covering_import_in(r, &ws, &id, sources)).unwrap())
        };
        let mut found = 0;
        // And a request deleted since it was sent.
        for id in requests.iter().map(|r| r.meta.id).chain([Id::new()]) {
            let want = sources.iter().find_map(|rec| {
                let hint = app.drift_requests(rec).unwrap().get(&id).cloned()?;
                Some((rec.source.import_id, hint))
            });
            let (got, lists) = covering(id, sources.clone());
            assert_eq!(got.map(|(rec, hint)| (rec.source.import_id, hint)), want, "{id}");
            assert_eq!(lists, (1, 1), "{id}");
            let whole = app.drift_source_of(&ws, &id).unwrap();
            assert!(whole.as_ref().is_none_or(|s| s.original.is_some()), "{id}");
            assert_eq!(whole.map(|s| (s.rec.source.import_id, s.hint)), want, "{id}");
            found += usize::from(want.is_some());
        }
        assert_eq!(found, 9, "three imported and six added requests belong to an import");
        assert_eq!(covering(Id::new(), vec![]), (None, (0, 0)));

        // An earlier import id still links a request; without a root, every
        // request of the workspace belongs.
        let linked = &requests[1];
        let mut rec =
            sources.iter().find(|r| linked.spec.source.as_ref().is_some_and(|s| s.import_id == r.source.import_id)).unwrap().clone();
        rec.previous_import_ids = vec![std::mem::replace(&mut rec.source.import_id, Id::new())];
        let hint = linked.spec.source.as_ref().map(|s| s.operation_key.clone());
        assert_eq!(covering(linked.meta.id, vec![rec.clone()]).0.unwrap().1, hint);
        rec.root_folder_id = None;
        let outside = requests.last().unwrap().meta.id;
        let (got, lists) = covering(outside, vec![rec]);
        assert_eq!(got.unwrap().1, None);
        assert_eq!(lists, (1, 0));
    }

    #[test]
    fn a_response_check_reads_its_import_and_original_in_one_version() {
        let root = tempfile::tempdir().unwrap();
        let app = new_app(root.path());
        let rec = import(&app, "one", SpecTarget::NewWorkspace);
        let (ws, import_id) = (rec.workspace_id, rec.source.import_id);
        let request = app.requests(&ws).unwrap().pop().unwrap().meta.id;
        let v1 = app.spec_original(&import_id).unwrap();
        let v2 = String::from_utf8(v1.clone()).unwrap().replace("\"description\":\"ok\"", "\"description\":\"fine\"").into_bytes();
        assert_ne!(v1, v2);
        // Once the import is chosen, a reimport replaces and releases its original.
        let (other, next) = (second_app(&app), v2.clone());
        BETWEEN.set(Some(Box::new(move || {
            other.spec_reimport_apply(&import_id, &next, "one.json", &ReimportApproval::default()).unwrap();
        })));
        let source = app.drift_source_of(&ws, &request).unwrap().unwrap();
        assert!(BETWEEN.take().is_none(), "the reimport ran");
        assert_eq!((source.rec.original_sha256.as_str(), source.original), (rec.original_sha256.as_str(), Some(v1)));
        assert!(app.get_attachment(&rec.original_sha256).unwrap().is_none(), "the first original is gone");
        let source = app.drift_source_of(&ws, &request).unwrap().unwrap();
        assert_eq!(source.original, Some(v2));
    }

    #[test]
    fn a_report_with_its_source_parses_the_original_once() {
        let root = tempfile::tempdir().unwrap();
        let app = new_app(root.path());
        let rec = import(&app, "one", SpecTarget::NewWorkspace);
        PARSES.set(0);
        let sourced = app.drift_report_with_source(&rec.source.import_id, 10).unwrap();
        assert_eq!(PARSES.get(), 1);
        assert_eq!(sourced.file_name, "one.json");
        assert_eq!(sourced.spec.text().as_bytes(), app.spec_original(&rec.source.import_id).unwrap());
        assert_eq!(sourced.report, app.drift_report(&rec.source.import_id, 10).unwrap());
    }
}
