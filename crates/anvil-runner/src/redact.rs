//! Run-level redaction.
//!
//! The engine already redacts what it knows per execution: sensitive header /
//! parameter / field names and every secret *variable value* it substituted.
//! Run-local values add two sources the engine cannot know about on its own:
//!
//! * dataset `sensitive_columns` (passed to the engine as secret variables,
//!   so a step that uses them is redacted by the engine too), and
//! * values extracted with `sensitive: true` — which first appear in the
//!   *response* of the step that extracts them, before any variable carries
//!   them.
//!
//! [`RunSecrets`] collects both and scrubs every executed record (before it
//! is recorded in history) and every report string with the engine's
//! [`Redactor`] (exact-value redaction plus the sensitive names). Values
//! shorter than 4 characters are not exact-value scrubbed (the engine's rule:
//! they would shred ordinary text); name-based redaction still applies.

use anvil_domain::execution::ExecutionRecord;
use anvil_engine::ExecutionOutput;
use anvil_engine::redact::{BodyMatcher, Redactor};
use std::collections::VecDeque;

/// Bound on remembered run secrets (oldest evicted first). Current-iteration
/// values are always present because they are added last.
pub const MAX_RUN_SECRETS: usize = 4_096;

#[derive(Clone, Default)]
pub struct RunSecrets {
    values: VecDeque<String>,
    names: Vec<String>,
    redactor: Redactor,
    /// Every remembered value, matched in one pass over a body.
    body: BodyMatcher,
}

impl RunSecrets {
    pub fn new(names: Vec<String>) -> Self {
        let mut s = RunSecrets { values: VecDeque::new(), names, redactor: Redactor::default(), body: BodyMatcher::default() };
        s.rebuild();
        s
    }

    /// Rebuild the matchers from the values and names: once per change of
    /// either (an `add_values` call adds every value of an iteration at once).
    fn rebuild(&mut self) {
        self.redactor = Redactor::new(self.values.iter().cloned().collect(), self.names.clone());
        self.body = BodyMatcher::new(&self.values);
    }

    /// Add values; returns true if anything new was added.
    pub fn add_values<I: IntoIterator<Item = String>>(&mut self, it: I) -> bool {
        let mut changed = false;
        for v in it {
            if v.len() < 4 {
                continue;
            }
            if let Some(pos) = self.values.iter().position(|x| *x == v) {
                // Refresh recency so current-iteration values are not evicted.
                let x = self.values.remove(pos).expect("position is valid");
                self.values.push_back(x);
                continue;
            }
            self.values.push_back(v);
            while self.values.len() > MAX_RUN_SECRETS {
                self.values.pop_front();
            }
            changed = true;
        }
        if changed {
            self.rebuild();
        }
        changed
    }

    pub fn add_name(&mut self, name: &str) {
        if !self.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            self.names.push(name.to_string());
            self.rebuild();
        }
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    pub fn text(&self, s: &str) -> String {
        self.redactor.text(s)
    }

    pub fn url(&self, s: &str) -> String {
        self.redactor.url(s)
    }

    pub fn has_values(&self) -> bool {
        !self.values.is_empty()
    }

    /// Scrub every string of an execution record that can carry a value.
    pub fn scrub_record(&self, r: &mut ExecutionRecord) {
        self.redactor.record_metadata(r);
    }

    /// Scrub run secrets from the captured body before it is recorded in
    /// history. A content-encoded body cannot be scrubbed in place: it is
    /// kept only when it was decoded completely and the decoded content holds
    /// no run secret. Otherwise (a secret found, decoding truncated, failed or
    /// unsupported, or decompression off) neither the raw nor the decoded
    /// body is kept, and the returned note says so.
    pub fn scrub_body(&self, out: &mut ExecutionOutput) -> Option<String> {
        self.body.scrub_body(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_domain::secret::REDACTED;

    #[test]
    fn values_are_bounded_and_short_values_ignored() {
        let mut s = RunSecrets::new(vec![]);
        assert!(!s.add_values(vec!["abc".to_string()]));
        assert!(s.add_values((0..MAX_RUN_SECRETS + 10).map(|i| format!("secret-{i:05}"))));
        assert_eq!(s.values.len(), MAX_RUN_SECRETS);
        assert_eq!(s.text("x secret-04105 y"), format!("x {REDACTED} y"));
        assert_eq!(s.text("secret-00000"), "secret-00000", "oldest evicted");
    }

    #[test]
    fn records_redact_url_values_as_urls() {
        use anvil_domain::diagnostics::{Confidence, DiagnosticFinding, Evidence, EvidenceSource, Owner, Severity, SourceScope};
        use anvil_domain::execution::{FailureKind, Phase, TransportFailure};

        let ctx = anvil_engine::ExecutionContext::standalone(anvil_domain::request::RequestSpec::http("GET", "https://example.test/"));
        let resolver = anvil_engine::vars::Resolver::new(vec![], None);
        let failure = TransportFailure::new(Phase::Prepare, FailureKind::InvalidUrl, "not sent");
        let mut record = anvil_engine::record::local_failure(&ctx, &resolver, anvil_domain::Timestamp::now(), failure).record;
        // `%2D` is not a canonical encoding: exact-value scrubbing misses it,
        // URL redaction does not.
        record.prepared.inferred.push("auth dpop.htu: https://h/u/run%2Dvalue-5e6f/x".into());
        let endpoint = "idp.test/t/run%2Dvalue-5e6f/authorize";
        record.findings.push(DiagnosticFinding {
            code: "auth.browser_session_required".into(),
            rule_id: "auth.session".into(),
            rule_version: 1,
            title: "login".into(),
            explanation: format!("example.test redirected this request ({endpoint})."),
            scope: SourceScope::Unknown,
            confidence: Confidence::Likely,
            severity: Severity::Error,
            evidence: vec![Evidence {
                source: EvidenceSource::HttpHeader,
                key: "redirect.authorization_endpoint".into(),
                value: endpoint.into(),
                attempt: Some(1),
            }],
            alternatives: vec![],
            does_not_prove: vec![],
            remediation: vec![],
            owner: Owner::Caller,
            confirm_with: vec![],
        });

        let mut s = RunSecrets::new(vec![]);
        s.add_values(vec!["run-value-5e6f".to_string()]);
        s.scrub_record(&mut record);
        assert!(record.prepared.inferred.contains(&format!("auth dpop.htu: https://h/u/{REDACTED}/x")), "{:?}", record.prepared.inferred);
        let f = record.findings.last().unwrap();
        assert_eq!(f.evidence[0].value, format!("idp.test/t/{REDACTED}/authorize"));
        assert_eq!(f.explanation, format!("example.test redirected this request (idp.test/t/{REDACTED}/authorize)."));
    }
}
