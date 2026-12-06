//! Export/import between the encrypted store and portable bundles.

use crate::linked_files::LinkedFileBinding;
use crate::workspace::{attachment_index_id, put_attachment_in};
use crate::{App, AppError, Result};
use anvil_domain::Id;
use anvil_domain::execution::ExecutionRecord;
use anvil_domain::integration::{IntegrationKind, IntegrationProfile};
use anvil_domain::workspace::Workspace;
use anvil_portability::bundle::{self, BundleKind, ExportMode, ExportOptions, ExportPreview};
use anvil_portability::plan::{self, ConflictPolicy, Existing, ImportPlan};
use anvil_portability::validate::{self, UncarriedAttachment};
use anvil_portability::{PortableGraph, SecretValue};
use anvil_storage::{KdfParams, StoreRead, kind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// The most history records of one workspace an export with history carries
/// (the newest); older ones are listed among the excluded items.
pub const EXPORT_HISTORY_LIMIT: usize = 1000;

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub plan: ImportPlan,
    pub warnings: Vec<String>,
    pub secrets_restored: bool,
    pub missing_secrets: Vec<String>,
    /// Linked local files the bundle's requests and datasets name
    /// (`request 'Upload': /path`). Each stays unused until the user
    /// chooses it on this device for that request or dataset.
    pub linked_files: Vec<String>,
    pub checkpoint: Option<String>,
    /// Workspace names as they will appear (or appear) after import.
    pub workspaces: Vec<String>,
    /// Ids of the imported workspaces (after any duplicate remap); empty for a preview.
    pub workspace_ids: Vec<String>,
    /// Whether the file is a full backup (restored) rather than a bundle.
    pub full_backup: bool,
    /// API standards rulesets carried by the bundle or backup.
    pub api_standards_count: usize,
    /// SHA-256 (lowercase hex) of the file as read. An approval given after
    /// the preview names it ([`ImportApproval::bundle_sha256`]), so it holds
    /// only for the file that was previewed.
    pub bundle_sha256: String,
    /// The lock policy of a restored backup that would have weakened this
    /// profile's: the restore kept this profile's instead
    /// (see [`crate::backup::KEPT_LOCK_NOTE`]). Never sent to the webview;
    /// the desktop applies it only once the user confirms it natively.
    #[serde(skip)]
    pub withheld_lock: Option<anvil_domain::settings::LockPolicy>,
}

/// What the user confirmed after reading an import preview.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImportApproval {
    /// Workspaces stored here that the bundle claims (the preview's
    /// `plan.existing_workspaces`) and that the user agreed to write into.
    /// Any claimed workspace missing from this list refuses the import.
    #[serde(default)]
    pub existing_workspaces: Vec<Id>,
    /// The preview's `bundle_sha256`: the file this approval was given for.
    /// Required while `existing_workspaces` names any workspace; a file with
    /// any other digest is refused before anything is read from it.
    #[serde(default)]
    pub bundle_sha256: Option<String>,
}

impl ImportApproval {
    /// Approval to write the previewed `file` into `existing_workspaces`.
    pub fn for_file(file: &[u8], existing_workspaces: Vec<Id>) -> Self {
        ImportApproval { existing_workspaces, bundle_sha256: Some(file_sha256(file)) }
    }

    /// Refuse to apply `file` unless it is the file this approval was given
    /// for. An approval that names no workspace and no digest approves
    /// nothing, so it holds for any file.
    pub(crate) fn check_file(&self, file: &[u8], done: &str) -> Result<()> {
        match &self.bundle_sha256 {
            Some(d) if !d.eq_ignore_ascii_case(&file_sha256(file)) => Err(AppError::Invalid(format!(
                "the file is not the one that was previewed (it changed or was replaced since); nothing was {done}. Preview it again."
            ))),
            None if !self.existing_workspaces.is_empty() => Err(AppError::Invalid(format!(
                "an approval to write into an existing workspace must name the previewed file's bundle_sha256; nothing was {done}."
            ))),
            _ => Ok(()),
        }
    }
}

/// Refuse to export a stored file larger than one bundle entry, naming the
/// file and the request or dataset that holds it. Files are capped when they
/// are attached ([`App::put_attachment`]); this catches ones stored before.
fn check_attachment_size(g: &PortableGraph, sha: &str, size: u64, max: u64) -> Result<()> {
    if size <= max {
        return Ok(());
    }
    let why = format!("{} is {size} bytes, over the {max}-byte limit for one bundle entry", validate::stored_file_holder(g, sha));
    Err(AppError::Bundle(bundle::BundleError::Limits(format!("{why}; remove it or attach a smaller file, then export again"))))
}

/// SHA-256 (lowercase hex) of an import file, as [`ImportReport::bundle_sha256`].
pub fn file_sha256(file: &[u8]) -> String {
    hex::encode(Sha256::digest(file))
}

impl App {
    /// Build the portable graph for one workspace (or all when `None`).
    /// Without `include_secrets`, each vault secret is listed among the
    /// graph's omitted items by label and id, never by value.
    pub fn graph(&self, ws: Option<&Id>, include_secrets: bool, include_history: bool) -> Result<PortableGraph> {
        let wss = match ws {
            Some(w) => vec![self.workspace(w)?],
            None => self.workspaces()?,
        };
        let mut g = PortableGraph { rulesets: self.store.list(kind::API_RULESET, None)?, ..Default::default() };
        for w in &wss {
            let id = w.meta.id;
            g.folders.extend(self.folders(&id)?);
            let reqs = self.requests(&id)?;
            for r in &reqs {
                if let Some(rid) = r.revision_id
                    && let Ok(rev) = self.revision(&rid)
                    && rev.request_id == r.meta.id
                {
                    g.revisions.push(rev);
                }
            }
            g.requests.extend(reqs);
            g.environments.extend(self.environments(&id)?);
            g.tls_profiles.extend(self.tls_profiles(&id)?);
            g.proxy_profiles.extend(self.proxy_profiles(&id)?);
            g.integrations.extend(self.integrations(&id)?);
            g.datasets.extend(self.datasets(&id)?);
            g.scenarios.extend(self.scenarios(&id)?);
            for sid in self.store.list_secret_ids(Some(&id))? {
                if let Ok(parsed) = sid.parse::<Id>()
                    && let Some((label, value)) = self.store.get_secret(&parsed)?
                {
                    if include_secrets {
                        g.secrets.insert(sid, SecretValue { label, value: value.to_string(), workspace_id: Some(id.to_string()) });
                    } else {
                        // Left out by label only, so the export lists
                        // what the receiver has to set up again.
                        g.omitted.push(format!("secret '{label}' ({sid})"));
                    }
                }
            }
            if include_history {
                // The newest records only; the export lists the cut among
                // its excluded items. One decryption per record: the
                // listing's own. The bundle carries records, not response
                // bodies.
                let mut entries = self.store.list_history_with::<serde_json::Value>(Some(&id), None, EXPORT_HISTORY_LIMIT + 1)?;
                if entries.len() > EXPORT_HISTORY_LIMIT {
                    entries.truncate(EXPORT_HISTORY_LIMIT);
                    g.omitted.push(format!(
                        "history records of workspace '{}' older than its newest {EXPORT_HISTORY_LIMIT} (an export carries at most {EXPORT_HISTORY_LIMIT} per workspace)",
                        w.name
                    ));
                }
                for (_, rec) in entries {
                    g.history.push(rec?);
                }
            }
        }
        // A load plan travels with the requests, dataset and environment it
        // names. One that still names one deleted since is left out, and
        // listed among the export's excluded items: an import refuses a plan
        // whose objects are not in the bundle.
        for w in &wss {
            let id = w.meta.id;
            let requests: HashSet<Id> = g.requests.iter().filter(|r| r.workspace_id == id).map(|r| r.meta.id).collect();
            let datasets: HashSet<Id> = g.datasets.iter().filter(|d| d.workspace_id == id).map(|d| d.meta.id).collect();
            let environments: HashSet<Id> = g.environments.iter().filter(|e| e.workspace_id == id).map(|e| e.meta.id).collect();
            for p in self.load_plans(&id)? {
                let runs = p.chain.iter().chain(p.mix.iter().map(|m| &m.request_id)).all(|r| requests.contains(r));
                let dataset = p.dataset_id.is_none_or(|d| datasets.contains(&d));
                let environment = p.environment_id.is_none_or(|e| environments.contains(&e));
                if runs && dataset && environment {
                    g.load_plans.push(p);
                } else {
                    g.omitted.push(format!("load plan '{}' (it names a request, dataset or environment deleted since)", p.name));
                }
            }
        }
        g.workspaces = wss;
        // The data of every dataset with sensitive columns in the profile:
        // a bundle never carries it as a plaintext entry, also when only a
        // request of an exported workspace uses the same file. Read before
        // the files (their size check concerns plaintext entries only) and
        // again after: an import stores a dataset before its file, so a file
        // read here whose sensitive dataset arrived meanwhile is classified.
        let withheld_before = self.sensitive_dataset_hashes()?;
        // Attachments referenced anywhere in the graph. One whose content
        // cannot be read here travels without it, and the export lists it
        // among its excluded items.
        let text = serde_json::to_string(&g.requests)? + &serde_json::to_string(&g.datasets)?;
        for cap in text.split("\"sha256\":\"").skip(1) {
            let sha: String = cap.chars().take(64).collect();
            if sha.len() == 64
                && let Some(b) = self.get_attachment(&sha)?
            {
                if !withheld_before.contains(&sha) {
                    check_attachment_size(&g, &sha, b.len() as u64, bundle::MAX_ENTRY_BYTES)?;
                }
                g.attachments.insert(sha, b);
            }
        }
        g.withheld = withheld_before;
        g.withheld.extend(self.sensitive_dataset_hashes()?);
        Ok(g)
    }

    /// The content hash of the stored data of every dataset with sensitive
    /// columns in the profile.
    fn sensitive_dataset_hashes(&self) -> Result<std::collections::BTreeSet<String>> {
        let mut out = std::collections::BTreeSet::new();
        for w in self.workspaces()? {
            out.extend(sensitive_dataset_hashes_in(&self.datasets(&w.meta.id)?));
        }
        Ok(out)
    }

    /// What [`App::export_with_standards`] would write. A full backup is
    /// not a bundle: see [`App::backup_preview`].
    pub fn export_preview_with_standards(
        &self,
        ws: Option<&Id>,
        mode: ExportMode,
        include_history: bool,
        include_standards: bool,
    ) -> Result<ExportPreview> {
        refuse_full_backup(mode)?;
        let mut g = self.graph(ws, !matches!(mode, ExportMode::ShareSafely), include_history)?;
        if !include_standards {
            g.rulesets.clear();
        }
        let settings = self.settings()?;
        let opts = ExportOptions {
            kind: BundleKind::Workspace,
            mode,
            passphrase: Some("preview-only-passphrase"),
            include_history,
            // Preview counts production metadata without deriving a key.
            kdf: KdfParams::interactive(),
            app_version: env!("CARGO_PKG_VERSION"),
        };
        Ok(bundle::preview_redacting(&g, &opts, &settings.redaction_names)?)
    }

    /// Write a bundle of one workspace, or of every workspace when `ws` is
    /// `None`; profile API standards travel only with `include_standards`.
    /// A full backup is not a bundle: see [`App::export_backup`].
    pub fn export_with_standards(
        &self,
        ws: Option<&Id>,
        mode: ExportMode,
        passphrase: Option<&str>,
        include_history: bool,
        include_standards: bool,
    ) -> Result<(Vec<u8>, ExportPreview)> {
        refuse_full_backup(mode)?;
        let mut g = self.graph(ws, !matches!(mode, ExportMode::ShareSafely), include_history)?;
        if !include_standards {
            g.rulesets.clear();
        }
        let settings = self.settings()?;
        let opts = ExportOptions {
            kind: BundleKind::Workspace,
            mode,
            passphrase,
            include_history,
            kdf: KdfParams::interactive(),
            app_version: env!("CARGO_PKG_VERSION"),
        };
        Ok(bundle::write_redacting(&g, &opts, &settings.redaction_names)?)
    }

    /// Dry run: validate and plan without mutating anything. Bundles that
    /// describe a full backup are refused; full backups are restored with
    /// [`App::restore`].
    pub fn import_preview(&self, bytes: &[u8], passphrase: Option<&str>, policy: ConflictPolicy) -> Result<ImportReport> {
        let bundle_sha256 = file_sha256(bytes);
        let opened = bundle::open(bytes, passphrase)?;
        let withheld_links = withheld_console_links(&opened.manifest);
        let mut graph = opened.graph;
        for ruleset in &mut graph.rulesets {
            crate::standards::normalize_imported_ruleset(ruleset)?;
            ruleset.enabled = false;
        }
        let uncarried = validate::uncarried_attachments(&graph)?;
        let (existing, stored, local_rulesets, raw_settings) = self.store.read_consistently(|r| {
            Ok((
                existing(r)?,
                stored_among(r, &uncarried)?,
                r.list::<anvil_domain::settings::StoredRuleset>(kind::API_RULESET, None)?,
                r.get::<serde_json::Value>(kind::APP_SETTINGS, &crate::settings_id())?,
            ))
        })?;
        let include_recommended = crate::decode_app_settings(raw_settings)?.api_standards.include_recommended;
        if policy == ConflictPolicy::Replace {
            for incoming in &mut graph.rulesets {
                if let Some(local) = local_rulesets.iter().find(|local| local.id == incoming.id) {
                    incoming.enabled = local.enabled;
                }
            }
        }
        let mut warnings = opened.warnings;
        warnings.extend(uncarried_warnings(&uncarried, &stored, "bundle", "imported")?);
        // Named as the import will name them (see `workspace_names`), here
        // and in the device-identity note.
        let skip = |id: &Id| policy == ConflictPolicy::Merge && existing.objects.contains(id);
        warnings.extend(drop_withheld_console_links(&mut graph, &withheld_links, &skip));
        let workspaces = workspace_names(&graph.workspaces, &existing.workspaces, policy, &skip);
        let named: Vec<Workspace> =
            graph.workspaces.iter().zip(&workspaces).map(|(w, name)| Workspace { name: name.clone(), ..w.clone() }).collect();
        // An import the preview can tell will be refused changes no
        // selector and seals no workspace, so it announces neither (these
        // notes are added below, once every refusal the preview can tell is
        // known); its other notes, names and counts are still listed.
        let mut refused = false;
        if let Some(e) = uncreatable_workspaces(&named, &existing.workspaces, &skip) {
            warnings.push(format!("{e}; the import will be refused"));
            refused = true;
        }
        if policy == ConflictPolicy::Duplicate {
            let mut hashes: HashSet<String> = local_rulesets.iter().map(|r| hex::encode(Sha256::digest(r.text.as_bytes()))).collect();
            let before = graph.rulesets.len();
            graph.rulesets.retain(|r| hashes.insert(r.sha256.clone()));
            if before > graph.rulesets.len() {
                warnings.push(format!("{} duplicate API ruleset(s) with matching SHA-256 are skipped.", before - graph.rulesets.len()));
            }
        }
        let replacing: HashSet<Id> =
            if policy == ConflictPolicy::Replace { graph.rulesets.iter().map(|r| r.id).collect() } else { HashSet::new() };
        let skipped: HashSet<Id> = if policy == ConflictPolicy::Merge {
            graph.rulesets.iter().filter(|r| existing.objects.contains(&r.id)).map(|r| r.id).collect()
        } else {
            HashSet::new()
        };
        let combined = crate::standards::combine_rulesets_in_stored_order(&local_rulesets, &graph.rulesets, &replacing, true, &skipped);
        if let Err(e) = crate::standards::validate_standards(
            &anvil_domain::settings::ApiStandards { include_recommended, rulesets: combined.clone() },
            &local_rulesets,
        ) {
            warnings.push(format!("Imported API standards exceed profile limits: {e}; the import will be refused"));
            refused = true;
        }
        if let Err(e) = crate::standards::layered_for_port(&combined, include_recommended) {
            warnings.push(format!("Imported API standards would not load: {e}"));
        }
        // The data of a dataset with sensitive columns is stored only beside
        // such a dataset that will be here once this policy applies.
        let sealed = sensitive_carried(&opened.sealed_attachments, &graph);
        if !sealed.is_empty() {
            let mut kept = self.sensitive_dataset_hashes()?;
            let skip = |id: &Id| policy == ConflictPolicy::Merge && existing.objects.contains(id);
            kept.extend(sensitive_dataset_hashes_in(&graph.datasets.iter().filter(|d| !skip(&d.meta.id)).cloned().collect::<Vec<_>>()));
            for sha in sealed.iter().filter(|h| !kept.contains(*h)) {
                warnings.push(discarded_sealed_note(&graph, sha, &skip));
            }
        }
        let plan = plan::plan(&graph, &existing, policy);
        // Replace refuses to overwrite an object or secret of another
        // workspace (the plan lists them, and the preview shows them).
        refused |= policy == ConflictPolicy::Replace && !(plan.foreign_objects.is_empty() && plan.foreign_secrets.is_empty());
        if !refused {
            warnings.extend(crate::device_identity::sealed_note(&named));
            warnings.extend(shadowed_names(&named, &existing.workspaces, policy, &skip));
        }
        Ok(ImportReport {
            plan,
            warnings,
            secrets_restored: opened.secrets_restored,
            missing_secrets: missing_secrets(&graph),
            linked_files: graph.linked_files(),
            checkpoint: None,
            workspaces,
            workspace_ids: vec![],
            full_backup: false,
            api_standards_count: graph.rulesets.len(),
            bundle_sha256,
            withheld_lock: None,
        })
    }

    /// Apply after taking a restore checkpoint. Objects and secrets are
    /// written in one transaction, which any failure before its commit rolls
    /// back. Attachments are stored after the commit and stay stored if that
    /// step fails. Bundles that describe a full backup are refused before
    /// anything is written.
    ///
    /// The whole import is refused, before anything is written, when:
    /// - `approval` was given for another file (its `bundle_sha256`), or
    ///   names an existing workspace without naming a file;
    /// - a request or dataset names a stored attachment by content hash that
    ///   the bundle does not carry, and content with that hash is stored
    ///   here: it would resolve to bytes the bundle never carried. One whose
    ///   content is not stored here is accepted with a warning;
    /// - under Merge or Replace, the bundle claims a workspace stored here
    ///   that `approval` does not name: what it writes there could use that
    ///   workspace's vault secrets, and a bundle's encryption says nothing
    ///   about who wrote it;
    /// - under Replace, a bundle secret's id is stored here under a workspace
    ///   outside the bundle (or under none), or a bundle object's kind and id
    ///   are stored here in another workspace: an object or secret is never
    ///   overwritten or moved out of its workspace.
    pub fn import_approved(
        &self,
        bytes: &[u8],
        passphrase: Option<&str>,
        policy: ConflictPolicy,
        approval: &ImportApproval,
    ) -> Result<ImportReport> {
        self.import_approved_if(bytes, passphrase, policy, approval, &|| true)
    }

    /// [`App::import_approved`] that asks `proceed` once the bundle is open
    /// (its vault key derived and its contents checked) and before anything
    /// is written, the restore checkpoint included. `false` ends the import
    /// there with [`AppError::Canceled`], and nothing is written: the desktop
    /// cancels an import this way, since the key derivation itself cannot be
    /// interrupted.
    pub fn import_approved_if(
        &self,
        bytes: &[u8],
        passphrase: Option<&str>,
        policy: ConflictPolicy,
        approval: &ImportApproval,
        proceed: &dyn Fn() -> bool,
    ) -> Result<ImportReport> {
        approval.check_file(bytes, "imported")?;
        let opened = bundle::open(bytes, passphrase)?;
        let withheld_links = withheld_console_links(&opened.manifest);
        let mut g = opened.graph;
        for ruleset in &mut g.rulesets {
            crate::standards::normalize_imported_ruleset(ruleset)?;
            ruleset.enabled = false;
        }
        let uncarried = validate::uncarried_attachments(&g)?;
        let sealed = sensitive_carried(&opened.sealed_attachments, &g);
        // What Merge will keep in place, read beforehand only to word the note
        // for data that is not stored (the storage decision is transactional).
        let kept_ids = if sealed.is_empty() || policy != ConflictPolicy::Merge {
            HashSet::new()
        } else {
            self.store.read_consistently(|r| Ok(existing(r)?.objects))?
        };
        if !proceed() {
            return Err(AppError::Canceled);
        }
        let imported_at = anvil_domain::Timestamp::now();
        // A failure rolls back this import's own transaction and nothing else.
        // The checkpoint is never restored automatically: that would also
        // erase whatever other callers saved since it was taken. A refusal
        // returns before anything is written, and removes the checkpoint.
        let (checkpoint, (plan, mut notes)) = self.checkpointed("before-import", |s| {
            // Read inside the transaction, so merge and naming decisions see
            // exactly what the writes below land on.
            let existing = existing(&s.as_read())?;
            let stored = stored_among(&s.as_read(), &uncarried)?;
            let notes = match uncarried_warnings(&uncarried, &stored, "bundle", "imported") {
                Ok(notes) => notes,
                Err(e) => return Ok(Err(e)),
            };
            let plan = plan::plan(&g, &existing, policy);
            let unapproved: Vec<String> = plan
                .existing_workspaces
                .iter()
                .filter(|w| !approval.existing_workspaces.contains(&w.id))
                .map(|w| format!("'{}' ({})", w.name, w.id))
                .collect();
            if !unapproved.is_empty() {
                return Ok(Err(AppError::Invalid(format!(
                    "this bundle writes into your existing workspace {}, and what it imports there can use that workspace's vault secrets; nothing was imported. Import as copies, or confirm writing into it after the preview.",
                    unapproved.join(", ")
                ))));
            }
            if policy == ConflictPolicy::Replace && !plan.foreign_objects.is_empty() {
                return Ok(Err(AppError::Invalid(format!(
                    "Replace cannot overwrite objects that belong to another workspace ({}); nothing was imported. Import as copies instead.",
                    plan.foreign_objects.join(", ")
                ))));
            }
            if policy == ConflictPolicy::Replace && !plan.foreign_secrets.is_empty() {
                return Ok(Err(AppError::Invalid(format!(
                    "Replace cannot overwrite secrets that belong to a workspace outside the bundle ({}); nothing was imported. Import as copies instead.",
                    plan.foreign_secrets.join(", ")
                ))));
            }
            let mut notes = notes;
            if policy == ConflictPolicy::Duplicate {
                let local_rulesets: Vec<anvil_domain::settings::StoredRuleset> = s.list(kind::API_RULESET, None)?;
                let mut hashes: HashSet<String> = local_rulesets
                    .iter()
                    .map(|r| hex::encode(Sha256::digest(r.text.as_bytes())))
                    .collect();
                let before = g.rulesets.len();
                g.rulesets.retain(|r| hashes.insert(r.sha256.clone()));
                if g.rulesets.len() < before {
                    notes.push(format!("{} duplicate API ruleset(s) with matching SHA-256 are skipped.", before - g.rulesets.len()));
                }
                // Fresh ids for every object, revision and secret: the copy
                // can never overwrite or share anything with its source.
                plan::remap_all(&mut g)?;
            }
            let skip = |id: &Id| policy == ConflictPolicy::Merge && existing.objects.contains(id);
            let local_rulesets: Vec<anvil_domain::settings::StoredRuleset> = s.list(kind::API_RULESET, None)?;
            if policy == ConflictPolicy::Replace {
                for incoming in &mut g.rulesets {
                    if let Some(local) = local_rulesets.iter().find(|local| local.id == incoming.id) {
                        incoming.enabled = local.enabled;
                    }
                }
            }
            let settings = match crate::decode_app_settings(s.get::<serde_json::Value>(kind::APP_SETTINGS, &crate::settings_id())?) {
                Ok(settings) => settings,
                Err(e) => return Ok(Err(e)),
            };
            let include_recommended = settings.api_standards.include_recommended;
            let replacing: HashSet<Id> = if policy == ConflictPolicy::Replace {
                g.rulesets.iter().map(|r| r.id).collect()
            } else {
                HashSet::new()
            };
            let skipped: HashSet<Id> = if policy == ConflictPolicy::Merge {
                g.rulesets.iter().filter(|r| skip(&r.id)).map(|r| r.id).collect()
            } else {
                HashSet::new()
            };
            let combined = crate::standards::combine_rulesets_in_stored_order(&local_rulesets, &g.rulesets, &replacing, true, &skipped);
            if let Err(e) = crate::standards::validate_standards(
                &anvil_domain::settings::ApiStandards { include_recommended, rulesets: combined.clone() },
                &local_rulesets,
            ) {
                return Ok(Err(e));
            }
            if let Err(e) = crate::standards::layered_for_port(&combined, include_recommended) {
                notes.push(format!("Imported API standards would not load: {e}"));
            }
            // A different workspace with the same name (case ignored, as
            // names are looked up) would be indistinguishable in the UI and
            // ambiguous to the CLI; label the incoming copy with a name no
            // other workspace has. The preview names them the same way.
            let names = workspace_names(&g.workspaces, &existing.workspaces, policy, &skip);
            for (w, name) in g.workspaces.iter_mut().zip(names) {
                w.name = name;
            }
            if let Some(e) = uncreatable_workspaces(&g.workspaces, &existing.workspaces, &skip) {
                return Ok(Err(AppError::Invalid(format!("{e}; nothing was imported. Import as copies instead."))));
            }
            notes.extend(shadowed_names(&g.workspaces, &existing.workspaces, policy, &skip));
            for w in &g.workspaces {
                if !skip(&w.meta.id) {
                    s.put(kind::WORKSPACE, &w.meta.id, None, None, 0.0, w)?;
                }
            }
            for f in &g.folders {
                if !skip(&f.meta.id) {
                    s.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, f)?;
                }
            }
            for r in &g.requests {
                if !skip(&r.meta.id) {
                    s.put(kind::REQUEST, &r.meta.id, Some(&r.workspace_id), r.folder_id.as_ref(), r.sort_key, r)?;
                }
            }
            // Validation guarantees each revision's request is in the bundle.
            let request_ws: HashMap<Id, Id> = g.requests.iter().map(|q| (q.meta.id, q.workspace_id)).collect();
            for r in &g.revisions {
                if !skip(&r.id) {
                    s.put(kind::REVISION, &r.id, request_ws.get(&r.request_id), Some(&r.request_id), 0.0, r)?;
                }
            }
            for e in &g.environments {
                if !skip(&e.meta.id) {
                    s.put(kind::ENVIRONMENT, &e.meta.id, Some(&e.workspace_id), None, 0.0, e)?;
                }
            }
            for p in &g.tls_profiles {
                if !skip(&p.id) {
                    s.put(kind::TLS_PROFILE, &p.id, Some(&p.workspace_id), None, 0.0, p)?;
                }
            }
            for p in &g.proxy_profiles {
                if !skip(&p.id) {
                    s.put(kind::PROXY_PROFILE, &p.id, Some(&p.workspace_id), None, 0.0, p)?;
                }
            }
            notes.extend(drop_withheld_console_links(&mut g, &withheld_links, &skip));
            // An imported gateway profile for hosts a profile of the same
            // workspace already covers would shadow it (or be shadowed by it):
            // only the first match is used. Say so instead of either silently.
            for p in g.integrations.iter().filter(|p| !skip(&p.id)) {
                let local: Vec<IntegrationProfile> = s.list(kind::INTEGRATION, Some(&p.workspace_id))?;
                for l in local.iter().filter(|l| l.id != p.id && gateway_hosts_overlap(l, p)) {
                    notes.push(format!(
                        "Imported gateway profile '{}' covers hosts of the gateway profile '{}' already in this workspace; requests to those hosts use only one of them (each record names which). Remove the one you do not want.",
                        p.name, l.name
                    ));
                }
            }
            for p in &g.integrations {
                if !skip(&p.id) {
                    s.put(kind::INTEGRATION, &p.id, Some(&p.workspace_id), None, 0.0, p)?;
                }
            }
            for d in &g.datasets {
                if !skip(&d.meta.id) {
                    s.put(kind::DATASET, &d.meta.id, Some(&d.workspace_id), None, 0.0, d)?;
                }
            }
            for sc in &g.scenarios {
                if !skip(&sc.meta.id) {
                    s.put(kind::SCENARIO, &sc.meta.id, Some(&sc.workspace_id), None, 0.0, sc)?;
                }
            }
            for p in &g.load_plans {
                if !skip(&p.id) {
                    s.put(kind::LOAD_PLAN, &p.id, Some(&p.workspace_id), None, 0.0, p)?;
                }
            }
            let ruleset_sort_keys: HashMap<String, f64> =
                s.object_meta(kind::API_RULESET)?.into_iter().map(|row| (row.id, row.sort_key)).collect();
            let mut next_ruleset_sort = ruleset_sort_keys.values().copied().fold(-1.0_f64, f64::max) + 1.0;
            for ruleset in &g.rulesets {
                if !skip(&ruleset.id) {
                    let sort_key = ruleset_sort_keys.get(&ruleset.id.to_string()).copied().unwrap_or(next_ruleset_sort);
                    s.put(kind::API_RULESET, &ruleset.id, None, None, sort_key, ruleset)?;
                    next_ruleset_sort = next_ruleset_sort.max(sort_key + 1.0);
                }
            }
            // Validation keeps only records of a workspace in the bundle, as
            // valid execution records; the bundle carries no response bodies.
            // A record is never dated after its import, so age-based
            // retention always reaches it.
            for h in &g.history {
                let mut rec: ExecutionRecord = serde_json::from_value(h.clone())?;
                if policy == ConflictPolicy::Merge && existing.history.contains_key(&rec.id) {
                    continue;
                }
                rec.started_at = rec.started_at.min(imported_at);
                let started_at = rec.started_at.unix_millis();
                s.add_history(&rec.id, rec.workspace_id.as_ref(), rec.request_id.as_ref(), started_at, &rec, None)?;
            }
            // A linked-file binding was chosen for the request or dataset it
            // names; one this import overwrites is not that object any more.
            let written: HashSet<Id> =
                g.requests.iter().map(|r| r.meta.id).chain(g.datasets.iter().map(|d| d.meta.id)).filter(|id| !skip(id)).collect();
            let bindings: Vec<LinkedFileBinding> = s.list(kind::LINKED_FILE, None)?;
            for b in bindings.iter().filter(|b| written.contains(&b.referrer.id())) {
                s.delete(kind::LINKED_FILE, &b.id)?;
            }
            for (id, v) in &g.secrets {
                if let Ok(sid) = id.parse::<Id>() {
                    if policy == ConflictPolicy::Merge && existing.secrets.contains_key(&sid) {
                        continue;
                    }
                    // Owned by a workspace of this import (remapped for Duplicate).
                    let ws = v.workspace_id.as_deref().and_then(|w| w.parse::<Id>().ok());
                    s.put_secret(&sid, ws.as_ref(), &v.label, &v.value)?;
                }
            }
            // This device's JWT-SVID stays out of every workspace written here
            // until the user allows it on this device.
            crate::device_identity::seal_in(s, g.workspaces.iter().map(|w| &w.meta.id))?;
            Ok(Ok((plan, notes)))
        })?;
        for (sha, bytes) in &g.attachments {
            // Data the vault carried belongs to a dataset with sensitive
            // columns: stored only while such a dataset here names it (Merge
            // may have kept an existing dataset instead), checked in the same
            // transaction that stores it, so a later export still withholds it.
            let sealed = sealed.contains(sha);
            let stored = self.store.atomically(|s| {
                if sealed && !sensitive_dataset_hashes_in(&s.list::<anvil_domain::workspace::Dataset>(kind::DATASET, None)?).contains(sha) {
                    return Ok(None);
                }
                // The items written above reference it, so it is not marked as
                // added by a user (see `App::put_attachment`).
                put_attachment_in(s, sha, bytes, None).map(Some)
            })?;
            match stored {
                None => notes.push(discarded_sealed_note(&g, sha, &|id: &Id| kept_ids.contains(id))),
                Some(anvil_domain::request::AttachmentRef::Stored { sha256, .. }) if sha256 != *sha => {
                    return Err(AppError::Invalid(format!("attachment {sha} failed its integrity check")));
                }
                Some(_) => {}
            }
        }
        let mut warnings = opened.warnings;
        warnings.extend(notes);
        warnings.extend(crate::device_identity::sealed_note(&g.workspaces));
        Ok(ImportReport {
            plan,
            warnings,
            secrets_restored: opened.secrets_restored,
            missing_secrets: missing_secrets(&g),
            linked_files: g.linked_files(),
            checkpoint: Some(checkpoint.display().to_string()),
            workspaces: g.workspaces.iter().map(|w| w.name.clone()).collect(),
            workspace_ids: g.workspaces.iter().map(|w| w.meta.id.to_string()).collect(),
            full_backup: false,
            api_standards_count: g.rulesets.len(),
            bundle_sha256: file_sha256(bytes),
            withheld_lock: None,
        })
    }
}

/// Full backups are ANVILBAK files written by [`App::export_backup`], never
/// bundles.
fn refuse_full_backup(mode: ExportMode) -> Result<()> {
    if mode == ExportMode::FullBackup {
        return Err(bundle::BundleError::FullBackupNotABundle.into());
    }
    Ok(())
}

/// Every stored object, secret and history record with its owner, and every
/// stored workspace with its name, read through `s`.
pub(crate) fn existing(s: &StoreRead<'_>) -> anvil_storage::store::Result<Existing> {
    let mut e = Existing::default();
    for k in kind::ALL {
        for m in s.object_meta(k)? {
            if let Ok(id) = m.id.parse() {
                e.objects.insert(id);
                e.owners.insert((m.kind, id), m.workspace_id.and_then(|w| w.parse().ok()));
            }
        }
    }
    for w in s.list::<Workspace>(kind::WORKSPACE, None)? {
        e.workspaces.insert(w.meta.id, w.name);
    }
    for (id, owner) in s.secret_owners()? {
        if let Ok(id) = id.parse() {
            e.secrets.insert(id, owner.and_then(|w| w.parse().ok()));
        }
    }
    for h in s.history_entries()? {
        if let Ok(id) = h.id.parse() {
            e.history.insert(id, h.workspace_id.and_then(|w| w.parse().ok()));
        }
    }
    Ok(e)
}

/// The content hashes among `uncarried` whose content is stored here, read
/// through `r`: each resolves, as a stored attachment of any request or
/// dataset would.
pub(crate) fn stored_among(r: &StoreRead<'_>, uncarried: &[UncarriedAttachment]) -> anvil_storage::store::Result<HashSet<String>> {
    let mut out = HashSet::new();
    for u in uncarried {
        if out.contains(&u.sha256) {
            continue;
        }
        let index: Option<serde_json::Value> = r.get(kind::IMPORT_SOURCE, &attachment_index_id(&u.sha256))?;
        let blob = index.as_ref().and_then(|i| i.get("blob")).and_then(|b| b.as_str());
        if let Some(blob) = blob
            && r.get_blob(blob)?.is_some()
        {
            out.insert(u.sha256.clone());
        }
    }
    Ok(out)
}

/// The content hash of the stored data of each dataset in `datasets` that
/// has sensitive columns.
fn sensitive_dataset_hashes_in(datasets: &[anvil_domain::workspace::Dataset]) -> std::collections::BTreeSet<String> {
    datasets
        .iter()
        .filter(|d| !d.sensitive_columns.is_empty())
        .filter_map(|d| match &d.attachment {
            anvil_domain::request::AttachmentRef::Stored { sha256, .. } => Some(sha256.clone()),
            anvil_domain::request::AttachmentRef::LinkedFile { .. } => None,
        })
        .collect()
}

/// The carried attachments that are the data of a dataset with sensitive
/// columns: those the encrypted vault carried, and those a file written
/// before vault carriage holds as plain entries for such a dataset.
fn sensitive_carried(sealed: &std::collections::BTreeSet<String>, g: &PortableGraph) -> std::collections::BTreeSet<String> {
    let mut out = sealed.clone();
    out.extend(sensitive_dataset_hashes_in(&g.datasets).into_iter().filter(|h| g.attachments.contains_key(h)));
    out
}

/// The note for the data of a dataset with sensitive columns that an import
/// does not store, naming the incoming requests and datasets that are
/// written (not `kept` in place by Merge) and use it.
fn discarded_sealed_note(g: &PortableGraph, sha: &str, kept: &dyn Fn(&Id) -> bool) -> String {
    let incoming = PortableGraph {
        requests: g.requests.iter().filter(|r| !kept(&r.meta.id)).cloned().collect(),
        datasets: g.datasets.iter().filter(|d| !kept(&d.meta.id)).cloned().collect(),
        ..Default::default()
    };
    let users: Vec<String> =
        validate::uncarried_attachments(&incoming).unwrap_or_default().into_iter().filter(|u| u.sha256 == sha).map(|u| u.item).collect();
    let lead = "The data of a dataset with sensitive columns in the file is not stored here: no dataset with sensitive columns here uses it (Merge kept an existing dataset in place).";
    if users.is_empty() { lead.to_string() } else { format!("{lead} {} will fail until the file is attached again.", users.join(", ")) }
}

/// Check the stored attachments a bundle or backup (`file`) names without
/// their bytes against `stored`, the hashes whose content is stored here.
/// One that is stored refuses the whole file, since the reference would
/// resolve to bytes the file never carried, possibly another workspace's.
/// Otherwise returns one warning per item that names any of them.
pub(crate) fn uncarried_warnings(
    uncarried: &[UncarriedAttachment],
    stored: &HashSet<String>,
    file: &str,
    done: &str,
) -> Result<Vec<String>> {
    if let Some(u) = uncarried.iter().find(|u| stored.contains(&u.sha256)) {
        return Err(AppError::Invalid(format!(
            "{} uses a stored attachment that the {file} does not carry, and content with that hash is already stored on this device; nothing was {done}.",
            u.item
        )));
    }
    let mut warnings: Vec<String> = Vec::new();
    for u in uncarried {
        let warning =
            format!("{} uses a stored file that the {file} does not include; it will fail until the file is attached again.", u.item);
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    Ok(warnings)
}

/// "label (id)" of every secret an object of the graph references (a proxy
/// password and an integration's credentials as much as a request's auth)
/// that the bundle does not carry, as a full backup's restore lists them.
fn missing_secrets(g: &PortableGraph) -> Vec<String> {
    let mut refs = Vec::new();
    crate::backup::secret_refs(&serde_json::to_value(g).unwrap_or_default(), &mut refs);
    let mut out: Vec<String> =
        refs.into_iter().filter(|(id, _)| !g.secrets.contains_key(id)).map(|(id, label)| format!("{label} ({id})")).collect();
    out.sort();
    out.dedup();
    out
}

/// Whether two Ferrum gateway profiles name a common frontend host (with
/// overlapping ports). Host patterns are compared literally: a wildcard
/// (`*.example.com`) that covers the other profile's host is not detected
/// here. Every record still names the profile used when several match.
fn gateway_hosts_overlap(a: &IntegrationProfile, b: &IntegrationProfile) -> bool {
    let (IntegrationKind::FerrumGateway { hosts: x, .. }, IntegrationKind::FerrumGateway { hosts: y, .. }) = (&a.kind, &b.kind);
    x.iter().any(|h| y.iter().any(|k| h.host.eq_ignore_ascii_case(&k.host) && (h.port.is_none() || k.port.is_none() || h.port == k.port)))
}

/// The `{{placeholder}}` text a share-safely bundle left where it took out
/// a gateway profile's console link, by the profile's place in the bundle's
/// `integrations` list, as its manifest lists them (pointer
/// `/integrations/<n>/console_url`); none for another mode. The list keeps
/// its order through the import (a Duplicate import's fresh ids included),
/// so the place still names the profile the manifest meant.
fn withheld_console_links(manifest: &bundle::Manifest) -> HashMap<usize, String> {
    if manifest.mode != ExportMode::ShareSafely {
        return HashMap::new();
    }
    manifest
        .placeholders
        .iter()
        .filter_map(|p| {
            let index = p.pointer.strip_prefix("/integrations/")?.strip_suffix("/console_url")?;
            // A JSON Pointer array index: `0`, or digits without a leading
            // zero (RFC 6901), as the restore that follows pointers reads it.
            let canonical = index == "0" || (!index.is_empty() && !index.starts_with('0') && index.bytes().all(|b| b.is_ascii_digit()));
            let index = index.parse::<usize>().ok().filter(|_| canonical)?;
            Some((index, format!("{{{{{}}}}}", p.placeholder)))
        })
        .collect()
}

/// Leaves out the console link of each gateway profile the import writes
/// that the share-safely bundle withheld: the profile at a place its
/// manifest lists for a console link (`withheld`, [`withheld_console_links`])
/// whose link is exactly the placeholder listed for that place, which is
/// not a link Anvil opens, since the link is used as written, never
/// resolved; so the profile can be edited and saved. Any other link (one an
/// encrypted-transfer bundle restored, a reference-shaped one a bundle
/// carries as written, or another profile's link that happens to read as a
/// listed placeholder) is imported as the bundle has it. One note for each.
fn drop_withheld_console_links(g: &mut PortableGraph, withheld: &HashMap<usize, String>, skip: &dyn Fn(&Id) -> bool) -> Vec<String> {
    let mut notes = Vec::new();
    for (index, p) in g.integrations.iter_mut().enumerate() {
        let Some(placeholder) = withheld.get(&index) else { continue };
        if skip(&p.id) {
            continue;
        }
        let IntegrationKind::FerrumGateway { console_url, .. } = &mut p.kind;
        if console_url.as_deref().is_some_and(|raw| raw == placeholder) {
            *console_url = None;
            notes.push(format!(
                "Imported gateway profile '{}' has no console link: the share-safely bundle left a placeholder where it took out a link with a credential. Set it again in the profile.",
                p.name
            ));
        }
    }
    notes
}

/// The names the bundle's workspaces `incoming` have once `policy` applies,
/// in order: a workspace Merge keeps (`skip`) keeps its stored name; every
/// other one keeps its own name unless a workspace that stays, or one named
/// before it, already has it (case ignored), in which case it gets an
/// imported form of it ([`crate::workspace::ImportedNames`]). A stored
/// workspace Replace overwrites does not keep its name taken; Duplicate
/// overwrites none (its copies get new ids).
fn workspace_names(
    incoming: &[Workspace],
    existing: &HashMap<Id, String>,
    policy: ConflictPolicy,
    skip: &dyn Fn(&Id) -> bool,
) -> Vec<String> {
    let overwritten: HashSet<Id> = if policy == ConflictPolicy::Duplicate {
        HashSet::new()
    } else {
        incoming.iter().map(|w| w.meta.id).filter(|id| !skip(id) && existing.contains_key(id)).collect()
    };
    // A workspace id is taken too: a lookup tries ids first, so a name equal
    // to another workspace's id would select that workspace. Duplicate gives
    // the bundle's workspaces new ids, so only theirs here are not.
    let kept_ids = incoming.iter().map(|w| &w.meta.id).filter(|_| policy != ConflictPolicy::Duplicate);
    let ids: Vec<String> = existing.keys().chain(kept_ids).map(Id::to_string).collect();
    let mut names = crate::workspace::ImportedNames::new(
        existing.iter().filter(|(id, _)| !overwritten.contains(*id)).map(|(_, n)| n.as_str()).chain(ids.iter().map(String::as_str)),
    );
    // The stored workspaces that keep their name as far as the bundle goes
    // (they stay, or Replace overwrites them under that name), by that name
    // as a lookup compares it ([`names_match`]: case ignored), built once.
    let incoming_names: HashMap<Id, &str> = incoming.iter().map(|w| (w.meta.id, w.name.as_str())).collect();
    let mut kept_names: HashMap<String, Vec<Id>> = HashMap::new();
    for (id, name) in existing {
        let keeps = !overwritten.contains(id)
            || incoming_names.get(id).is_some_and(|incoming| anvil_domain::workspace::names_match(incoming, name));
        if keeps {
            kept_names.entry(name.to_lowercase()).or_default().push(*id);
        }
    }
    // A name that spells the workspace's own kept id selects that workspace
    // whichever way a lookup goes, so it keeps it unless another workspace
    // has that name and keeps it as far as the bundle goes (no other row can
    // take it: the id is taken). Taking it then would move that workspace's
    // name to this one.
    let own_id_name = |w: &Workspace| {
        policy != ConflictPolicy::Duplicate
            && anvil_domain::workspace::names_match(&w.name, &w.meta.id.to_string())
            && !kept_names.get(&w.name.to_lowercase()).is_some_and(|ids| ids.iter().any(|id| *id != w.meta.id))
    };
    // A workspace keeps its current name first: one Merge skips keeps its
    // stored name, and one Replace overwrites with the name it already has
    // here claims it before any other row. Then every other row whose own
    // name is free reserves it, so a suffix never takes it; the rest get the
    // first free imported form. A workspace's name thus never moves to
    // another id, unless the bundle renames that workspace.
    let mut out: Vec<Option<String>> =
        incoming
            .iter()
            .map(|w| match existing.get(&w.meta.id) {
                Some(stored) if skip(&w.meta.id) => Some(stored.clone()),
                Some(stored) if overwritten.contains(&w.meta.id) && anvil_domain::workspace::names_match(stored, &w.name) => {
                    if own_id_name(w) { Some(w.name.clone()) } else { names.reserve(&w.name) }
                }
                _ => None,
            })
            .collect();
    for (slot, w) in out.iter_mut().zip(incoming) {
        if slot.is_none() && !skip(&w.meta.id) {
            *slot = if own_id_name(w) { Some(w.name.clone()) } else { names.reserve(&w.name) };
        }
    }
    for (slot, w) in out.iter_mut().zip(incoming) {
        if slot.is_none() {
            *slot = Some(names.claim(&w.name));
        }
    }
    out.into_iter().flatten().collect()
}

/// How the note for a stored workspace name that an imported id shadows
/// begins (the desktop shows it when it first appears at import time).
pub const SHADOWED_NAME_NOTE: &str = "An imported workspace's id is another workspace's name";

/// Notes for stored workspaces whose name equals (case ignored) the id of a
/// workspace the import adds: a lookup tries the exact id first, so after
/// the import that id selects the new workspace. Merge and Replace keep the
/// bundle's ids; Duplicate gives new ones, so it shadows nothing. `incoming`
/// carries the names the import gives: a stored workspace that Replace
/// overwrites takes its incoming name, and the note says so when that
/// differs. One pass over each side.
fn shadowed_names(
    incoming: &[Workspace],
    existing: &HashMap<Id, String>,
    policy: ConflictPolicy,
    skip: &dyn Fn(&Id) -> bool,
) -> Vec<String> {
    if policy == ConflictPolicy::Duplicate {
        return vec![];
    }
    // Only a workspace the import writes is added: Merge skips one whose id
    // any stored object has.
    let added: HashMap<String, &Workspace> = incoming
        .iter()
        .filter(|w| !existing.contains_key(&w.meta.id) && !skip(&w.meta.id))
        .map(|w| (w.meta.id.to_string().to_lowercase(), w))
        .collect();
    if added.is_empty() {
        return vec![];
    }
    let replaced: HashMap<Id, &str> = if policy == ConflictPolicy::Replace {
        incoming.iter().filter(|w| existing.contains_key(&w.meta.id)).map(|w| (w.meta.id, w.name.as_str())).collect()
    } else {
        HashMap::new()
    };
    let mut notes: Vec<String> = existing
        .iter()
        .filter_map(|(local, name)| {
            let w = added.get(&name.to_lowercase())?;
            let after = replaced.get(local).copied().unwrap_or(name);
            Some(if after == name {
                format!(
                    "{SHADOWED_NAME_NOTE}: '{}' now selects the imported workspace '{}', not the workspace named '{name}' ({local}), since ids are matched first. Select that one by its id {local} or rename it, or import with Duplicate, which gives the imported workspaces new ids.",
                    w.meta.id, w.name
                )
            } else {
                format!(
                    "{SHADOWED_NAME_NOTE}: '{}' now selects the imported workspace '{}', not the workspace {local}, named '{name}' before this import, which names it '{after}'. Select that one by its id {local} or that name, or import with Duplicate, which gives the imported workspaces new ids.",
                    w.meta.id, w.name
                )
            })
        })
        .collect();
    notes.sort();
    notes
}

/// Why the import cannot add a bundle workspace: Merge keeps every stored
/// object, so one whose id another kind of stored object has (a folder, a
/// request) is skipped, and what the bundle puts in it would have no
/// workspace. `None` when every workspace is written or already stored.
fn uncreatable_workspaces(incoming: &[Workspace], existing: &HashMap<Id, String>, skip: &dyn Fn(&Id) -> bool) -> Option<String> {
    let clashing: Vec<String> = incoming
        .iter()
        .filter(|w| skip(&w.meta.id) && !existing.contains_key(&w.meta.id))
        .map(|w| format!("'{}' ({})", w.name, w.meta.id))
        .collect();
    (!clashing.is_empty()).then(|| {
        format!(
            "Merge cannot add the bundle's workspace {}: another kind of object stored here has its id, and Merge keeps what is stored",
            clashing.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::ProfileManager;
    use anvil_domain::request::{AttachmentRef, Body, RequestSpec};

    #[test]
    fn an_export_names_a_stored_file_larger_than_a_bundle_entry() {
        let root = tempfile::tempdir().unwrap();
        let pm = ProfileManager::new(root.path());
        let (s, dek, _recovery) = pm.create_passphrase("t", "correct horse battery", KdfParams::testing()).unwrap();
        let h = anvil_storage::vault::read_header(&s.dir).unwrap();
        let app = App::open(s.dir, h, dek).unwrap();
        let ws = app.create_workspace("Legacy").unwrap().meta.id;
        let attachment = app.put_attachment("huge.bin", b"eleven byte", None).unwrap();
        let AttachmentRef::Stored { sha256, .. } = attachment.clone() else { unreachable!() };
        let mut spec = RequestSpec::http("POST", "https://api.example.test/");
        spec.body = Body::Binary { attachment, content_type: None };
        app.create_request(&ws, None, "Upload", spec).unwrap();
        let g = app.graph(Some(&ws), false, false).unwrap();
        // Scaled down: an 11-byte file against a 10-byte entry budget.
        check_attachment_size(&g, &sha256, 11, 11).unwrap();
        let error = check_attachment_size(&g, &sha256, 11, 10).unwrap_err();
        assert!(matches!(error, AppError::Bundle(bundle::BundleError::Limits(_))));
        let message = error.to_string();
        assert!(message.contains("the file 'huge.bin' of request 'Upload' is 11 bytes"), "{message}");
    }

    /// A Replace of many stored workspaces, each named with its own id in
    /// another case, keeps every name, and the names a workspace keeps are
    /// looked up once each, not compared row by row (this stays linear).
    #[test]
    fn many_workspaces_named_with_their_own_ids_keep_them_in_linear_time() {
        let workspace = |name: Option<&str>| {
            let meta = anvil_domain::workspace::Meta::new();
            let name = name.map_or_else(|| meta.id.to_string().to_uppercase(), str::to_string);
            Workspace {
                meta,
                name,
                description: String::new(),
                settings: Default::default(),
                variables: vec![],
                auth: anvil_domain::auth::AuthConfig::None,
                active_environment_id: None,
            }
        };
        let incoming: Vec<Workspace> = (0..20_000).map(|_| workspace(None)).collect();
        let existing: HashMap<Id, String> = incoming.iter().map(|w| (w.meta.id, w.name.clone())).collect();
        let started = std::time::Instant::now();
        let names = workspace_names(&incoming, &existing, ConflictPolicy::Replace, &|_| false);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(names.iter().zip(&incoming).all(|(name, w)| *name == w.name));
    }
}
