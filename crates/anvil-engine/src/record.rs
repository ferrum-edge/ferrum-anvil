//! Assembles the authoritative [`ExecutionRecord`]: outcome dimensions,
//! diagnosis, assertions, extraction and redaction.

use crate::ExecutionOutput;
use crate::assertions::{self, CompiledRules, Observed, ParsedBody};
use crate::context::ExecutionContext;
use crate::redact::Redactor;
use crate::vars::Resolver;
use anvil_diagnostics::{DiagnosticInput, FerrumTrust};
use anvil_domain::Id;
use anvil_domain::Timestamp;
use anvil_domain::execution::*;
use anvil_domain::outcome::*;
use anvil_domain::request::Body;
use anvil_domain::settings::EffectiveSettings;
use anvil_domain::workload::WorkloadApiEvidence;
use anvil_transport::decode::{self, DecodeOutcome};
use anvil_transport::http::AttemptOutput;
use bytes::Bytes;

pub struct Assembly<'a> {
    pub ctx: &'a ExecutionContext,
    pub started_at: Timestamp,
    pub prepared_method: String,
    pub prepared_url: String,
    pub prepared_headers: Vec<(String, String)>,
    pub prepared_body: Bytes,
    pub content_type: Option<String>,
    pub auth_label: String,
    pub auth_facts: Vec<(String, String)>,
    pub settings: EffectiveSettings,
    pub tls_profile: Option<String>,
    pub proxy: Option<String>,
    pub tls_verification_enabled: bool,
    pub inferred: Vec<String>,
    pub lint_bypassed: Option<String>,
    pub attempts: Vec<AttemptObservation>,
    pub last: AttemptOutput,
    pub trust: FerrumTrust,
    pub credentials_stripped: bool,
    /// Why the redirect that is the final response was not followed, when
    /// Anvil refused to follow it (its target and any preparation error are
    /// in the prepared request's notes).
    pub redirect_not_followed: Option<anvil_domain::outcome::RedirectRefusal>,
    pub protocol_fallback_from: Option<String>,
    pub redactor: &'a Redactor,
    pub extra_findings: Vec<anvil_diagnostics::Draft>,
    pub stream: Option<StreamTranscript>,
    pub protocol_status_override: Option<ProtocolStatus>,
    /// SPIFFE Workload API calls and SVIDs used (public data only).
    pub workload_api: Option<WorkloadApiEvidence>,
    /// What the checks read in place of the response body, if not the body
    /// itself (see [`BodyView`]).
    pub body_view: Option<BodyView<'a>>,
    /// What the trusted profile's diagnostic reference lookup learned about
    /// the final response (G01), when one is configured.
    pub gateway_detail: Option<anvil_diagnostics::gateway_detail::GatewayDetail>,
}

/// Picks what diagnosis, assertions and extractions read from a response:
/// called once, with the response (before its headers are redacted) and the
/// decoded body, before anything reads the body. `None`: the body itself.
/// An MCP execution reads the JSON-RPC response out of a POST answered with
/// an event stream this way, and the session id out of its headers.
pub type BodyView<'a> = &'a (dyn Fn(Option<&ResponseRecord>, &[u8]) -> Option<Bytes> + Sync);

/// A tunnel refusal body as the record keeps it: redacted, then cut to
/// [`anvil_transport::hbone::MAX_REFUSAL_BODY`], and whether it was cut. The
/// transport captures more than the bound, so a secret the endpoint echoes
/// across it is recognised whole instead of leaving its prefix.
fn refusal_body(r: &Redactor, captured: &str) -> (String, bool) {
    let mut cut = captured.len().min(anvil_transport::hbone::MAX_REFUSAL_BODY);
    while !captured.is_char_boundary(cut) {
        cut -= 1;
    }
    (anvil_transport::session::redact_then_cut(&|s: &str| r.text_any_case(s), captured, cut), cut < captured.len())
}

pub(crate) fn redact_attempts(attempts: &mut [AttemptObservation], r: &Redactor) {
    for a in attempts {
        a.method = r.metadata_text(&a.method);
        a.url = r.text_any_case(&r.url(&a.url));
        if let Some(f) = &mut a.failure {
            r.failure(f);
        }
        for phase in &mut a.phases {
            phase.detail = phase.detail.as_deref().map(|s| r.text_any_case(s));
        }
        let Some(connection) = &mut a.connection else { continue };
        if let Some(proxy) = &mut connection.via_proxy {
            *proxy = r.metadata_text(proxy);
        }
        if let Some(header) = &mut connection.proxy_header {
            let redact = |s: &str| r.metadata_text(s);
            anvil_transport::proxy_protocol::scrub_observation(header, Some(&redact));
        }
        if let Some(tls) = &mut connection.tls {
            redact_tls(tls, r);
        }
        if let Some(t) = &mut connection.tunnel {
            t.endpoint = r.metadata_text(&t.endpoint);
            t.authority = r.metadata_text(&t.authority);
            if let Some(tls) = &mut t.tls {
                redact_tls(tls, r);
            }
            if let Some(f) = &mut t.failure {
                r.failure(f);
            }
            for phase in &mut t.phases {
                phase.detail = phase.detail.as_deref().map(|s| r.text_any_case(s));
            }
            if let Some(b) = &mut t.refusal_body {
                let (kept, cut) = refusal_body(r, b);
                *b = kept;
                t.refusal_body_truncated |= cut;
            }
            // A CONNECT-UDP request carries the request's auth headers.
            t.connect_headers = r.headers(&t.connect_headers);
            t.response_headers = r.headers(&t.response_headers);
        }
    }
}

/// Certificate and identity observations can repeat a templated host or a
/// server-controlled redirect destination. Scrub these copies only after
/// diagnosis has consumed the original transport evidence.
fn redact_tls(t: &mut TlsObservation, r: &Redactor) {
    t.server_name = r.metadata_text(&t.server_name);
    for value in [&mut t.sni, &mut t.peer_spiffe_id, &mut t.version, &mut t.cipher_suite, &mut t.alpn_negotiated, &mut t.alert_received]
        .into_iter()
        .flatten()
    {
        *value = r.metadata_text(value);
    }
    for value in &mut t.alpn_offered {
        *value = r.metadata_text(value);
    }
    match &mut t.identity_check {
        Some(PeerIdentityCheck::HostName { name }) => *name = r.metadata_text(name),
        Some(PeerIdentityCheck::SpiffeId { expected, trust_domain }) => {
            *expected = r.metadata_text(expected);
            *trust_domain = r.metadata_text(trust_domain);
        }
        Some(PeerIdentityCheck::SpiffeTrustDomain { trust_domain }) => *trust_domain = r.metadata_text(trust_domain),
        None => {}
    }
    if let TlsVerification::Failed { detail, .. } = &mut t.verification {
        *detail = r.metadata_text(detail);
    }
    for cert in t.peer_certificates.iter_mut().chain(t.client_certificate_presented.iter_mut()) {
        for value in [
            &mut cert.subject,
            &mut cert.issuer,
            &mut cert.not_before,
            &mut cert.not_after,
            &mut cert.serial_hex,
            &mut cert.sha256_fingerprint,
            &mut cert.key_algorithm,
        ] {
            *value = r.metadata_text(value);
        }
        for value in &mut cert.subject_alt_names {
            *value = r.metadata_text(value);
        }
    }
}

/// The decoded representation of a response body and how decoding went.
#[derive(Default)]
struct BodyDecoding {
    /// Decoded bytes (a prefix when decoding stopped at the limit).
    bytes: Option<Bytes>,
    /// Absent when the body has no content-coding.
    status: Option<ContentDecoding>,
    detail: Option<String>,
}

fn decode_body(r: &ResponseRecord, raw: &[u8], limit: u64, session: bool, answer_captured_len: Option<usize>) -> BodyDecoding {
    let answer_prefix = answer_captured_len
        .filter(|&n| n <= raw.len() && matches!(r.body.completeness, BodyCompleteness::Complete | BodyCompleteness::StoppedAfterAnswer))
        .map(|n| &raw[..n]);
    let has_coding =
        r.body.content_encoding.as_deref().is_some_and(|ce| !ce.trim().is_empty() && !ce.trim().eq_ignore_ascii_case("identity"));
    // Reading stopped once the body held the answer: the coded stream has no
    // end yet, and what arrived decodes as a prefix (including when trailing
    // probe frames pushed wire_bytes past capture_bytes after the watched
    // answer had already been captured whole).
    let incremental_slice = if r.body.completeness == BodyCompleteness::StoppedAfterAnswer && !r.body.display_truncated {
        Some(raw)
    } else if r.body.display_truncated {
        answer_prefix
    } else {
        None
    };
    if let Some(slice) = incremental_slice
        && has_coding
        && let Some(mut d) = decode::IncrementalDecoder::new(r.body.content_encoding.as_deref(), limit)
        && let Ok(bytes) = d.push(slice)
    {
        return BodyDecoding {
            bytes: Some(Bytes::from(bytes)),
            status: Some(ContentDecoding::Complete),
            detail: Some("decoded up to where reading stopped, after the answer had arrived".into()),
        };
    }
    let partial = r.body.display_truncated || r.body.completeness != BodyCompleteness::Complete;
    match decode::decode(r.body.content_encoding.as_deref(), raw, limit) {
        DecodeOutcome::Identity => BodyDecoding::default(),
        // A capture cut short is not the whole encoded body, even when its
        // bytes decode cleanly (the cut can fall between two gzip members).
        DecodeOutcome::Decoded { bytes, truncated_at_limit: false } if capture_gap(&r.body, session, answer_prefix.is_some()).is_some() => {
            let captured = format!("only {} bytes of the body were captured", raw.len());
            // A local limit (capture or response size) leaves a decoded
            // prefix; a body the peer or a cancel cut short is not decoded.
            if r.body.display_truncated || r.body.completeness == BodyCompleteness::StoppedAtLocalLimit {
                BodyDecoding {
                    bytes: Some(Bytes::from(bytes)),
                    status: Some(ContentDecoding::TruncatedAtLimit),
                    detail: Some(format!("decoding stopped at the end of the captured bytes; {captured}")),
                }
            } else {
                BodyDecoding {
                    bytes: None,
                    status: Some(ContentDecoding::Failed),
                    detail: Some(format!("the encoded body is incomplete; {captured}")),
                }
            }
        }
        DecodeOutcome::Decoded { bytes, truncated_at_limit: false } => {
            BodyDecoding { bytes: Some(Bytes::from(bytes)), status: Some(ContentDecoding::Complete), detail: None }
        }
        DecodeOutcome::Decoded { bytes, truncated_at_limit: true } => {
            // If trailing probe frames pushed the decoded body past `limit`
            // after the watched answer was already captured whole, decode the
            // exact answer prefix incrementally so assertions/extractions run.
            if let Some(prefix) = answer_prefix
                && has_coding
                && let Some(mut d) = decode::IncrementalDecoder::new(r.body.content_encoding.as_deref(), limit)
                && let Ok(ans_bytes) = d.push(prefix)
            {
                return BodyDecoding {
                    bytes: Some(Bytes::from(ans_bytes)),
                    status: Some(ContentDecoding::Complete),
                    detail: Some("decoded up to where reading stopped, after the answer had arrived".into()),
                };
            }
            BodyDecoding {
                bytes: Some(Bytes::from(bytes)),
                status: Some(ContentDecoding::TruncatedAtLimit),
                detail: Some(format!("decoding stopped at the local limit of {limit} decoded bytes")),
            }
        }
        DecodeOutcome::Unsupported { coding } => BodyDecoding {
            bytes: None,
            status: Some(ContentDecoding::Unsupported),
            detail: Some(format!("content-coding '{coding}' is not supported")),
        },
        DecodeOutcome::Failed { coding, message } => {
            // A capture cut short explains a decoder error on its own.
            let note = if partial { format!("; only {} bytes of the body were captured", raw.len()) } else { String::new() };
            BodyDecoding {
                bytes: None,
                status: Some(ContentDecoding::Failed),
                detail: Some(format!("{coding} decoding failed: {message}{note}")),
            }
        }
    }
}

/// Why the captured body is not the whole response body, or `None` when it
/// is. A transport that read to the end can still have kept only a prefix
/// (the capture limit), and a prefix is not evidence of what the rest says. A
/// session (WebSocket, gRPC stream, SSE, TCP, UDP) ends on its own terms, so
/// only a capture cut short by the capture limit counts there.
fn capture_gap(body: &BodyCapture, session: bool, answer_captured: bool) -> Option<String> {
    let received = body.wire_bytes;
    match body.completeness {
        // Reading stopped once the body held the answer the request needed
        // (an MCP event stream after its JSON-RPC response): what the checks
        // read is whole.
        BodyCompleteness::Complete | BodyCompleteness::NoBody | BodyCompleteness::StoppedAfterAnswer => {}
        _ if session => {}
        BodyCompleteness::Incomplete => return Some(format!("the response ended before its framing completed after {received} bytes")),
        BodyCompleteness::Canceled => return Some(format!("reading the response body was canceled after {received} bytes")),
        BodyCompleteness::StoppedAtLocalLimit => {
            return Some(format!("reading stopped at the local response limit after {received} bytes"));
        }
    }
    if answer_captured {
        return None;
    }
    let captured = body.captured_bytes;
    body.display_truncated.then(|| format!("only {captured} of {received} received body bytes were captured (capture limit)"))
}

pub fn protocol_status_http(resp: Option<&ResponseRecord>) -> ProtocolStatus {
    match resp {
        Some(r) => ProtocolStatus::Http { status: r.status, reason: r.reason.clone() },
        None => ProtocolStatus::None,
    }
}

pub fn assemble(a: Assembly<'_>) -> ExecutionOutput {
    assemble_with(a, None)
}

/// [`assemble`] with the engine's compiled rules (`Engine::rules`); `None`:
/// this execution's own.
pub(crate) fn assemble_with(a: Assembly<'_>, rules: Option<&CompiledRules>) -> ExecutionOutput {
    let Assembly { ctx, started_at, attempts, last, redactor, .. } = a;
    let response = last.response.clone();
    let raw_body = last.body.clone();
    let answer_captured_len = last.answer_captured_len;
    // Decode for display/assertions; the raw captured bytes stay the evidence.
    let BodyDecoding { bytes: decoded, status: decoding_status, detail: raw_decoding_detail } = match &response {
        Some(r) if a.settings.decompress && !raw_body.is_empty() => {
            decode_body(r, &raw_body, a.settings.limits.max_decoded_bytes, a.stream.is_some(), answer_captured_len)
        }
        _ => BodyDecoding::default(),
    };
    let body_for_eval: &[u8] = decoded.as_deref().unwrap_or(&raw_body);
    let viewed: Option<Bytes> = a.body_view.and_then(|view| view(response.as_ref(), body_for_eval));
    let body_for_eval: &[u8] = viewed.as_deref().unwrap_or(body_for_eval);
    // Parsed at most once for every extraction and assertion.
    let parsed_body = ParsedBody::new(body_for_eval);
    let own_rules = CompiledRules::default();
    let rules = rules.unwrap_or(&own_rules);
    let raw_decoding_gap: Option<String> = match decoding_status {
        Some(status) if !status.is_complete() => Some(raw_decoding_detail.clone().unwrap_or_else(|| "decoding did not complete".into())),
        _ => None,
    };
    let raw_body_unavailable: Option<String> = response
        .as_ref()
        .and_then(|r| capture_gap(&r.body, a.stream.is_some(), answer_captured_len.is_some() && viewed.is_some()))
        .or_else(|| raw_decoding_gap.clone());

    // Run extractions before diagnosis, assertions, or record formatting so
    // newly extracted `sensitive: true` values and names enter the redactor
    // before any evidence is formatted or clipped, and oversized (>64 KiB)
    // sensitive extractions fail closed before any response data is retained.
    let extraction_results =
        assertions::extract_with(&ctx.spec.extractions, response.as_ref(), &parsed_body, raw_body_unavailable.as_deref(), rules);
    let mut oversized_sensitive: Vec<String> = Vec::new();
    let mut new_sensitive_values: Vec<String> = Vec::new();
    let mut new_sensitive_names: Vec<String> = Vec::new();
    let mut extracted = Vec::new();
    let mut extracted_values = Vec::new();
    let mut extraction_errors = Vec::new();
    for r in extraction_results {
        match r {
            Ok((name, value, sensitive)) => {
                if sensitive && value.len() > crate::MAX_SENSITIVE_EXTRACTION_BYTES {
                    oversized_sensitive.push(name);
                    continue;
                }
                if sensitive {
                    new_sensitive_names.push(name.clone());
                    new_sensitive_values.push(value.clone());
                }
                extracted.push(name.clone());
                extracted_values.push((name, value, sensitive));
            }
            Err(e) => extraction_errors.push(e),
        }
    }

    if !oversized_sensitive.is_empty() {
        let dispatch = DispatchState::summarize(attempts.iter().map(|x| x.dispatch));
        let mut record = ExecutionRecord {
            id: Id::new(),
            schema_version: anvil_domain::SCHEMA_VERSION,
            adapter_version: anvil_transport::ADAPTER_VERSION.to_string(),
            catalog_version: anvil_diagnostics::catalog_version_for(&a.trust),
            compatibility_id: match &a.trust {
                FerrumTrust::Trusted { compatibility_id, .. } => Some(compatibility_id.clone()),
                _ => None,
            },
            workspace_id: ctx.workspace_id,
            request_id: ctx.request_id,
            revision_id: ctx.revision_id,
            environment_id: ctx.environment_id,
            started_at,
            finished_at: Timestamp::now(),
            prepared: PreparedSummary {
                protocol: ctx.spec.protocol,
                method: a.prepared_method.clone(),
                url: String::new(),
                headers: vec![],
                body_bytes: a.prepared_body.len() as u64,
                body_sha256: if a.prepared_body.is_empty() { None } else { Some(anvil_transport::certs::sha256_hex(&a.prepared_body)) },
                content_type: a.content_type.clone(),
                auth_label: a.auth_label.clone(),
                tls_profile: a.tls_profile.clone(),
                proxy: a.proxy.clone(),
                tls_verification_enabled: a.tls_verification_enabled,
                settings: a.settings.clone(),
                inferred: vec![],
                omitted_secrets: vec![],
                workload_api: a.workload_api.clone().map(|w| redact_workload(w, redactor)),
            },
            attempts: vec![],
            response: None,
            stream: None,
            outcome: ExecutionOutcome {
                transport: TransportState::Failed,
                application: ApplicationState::NotEvaluated,
                assertions: AssertionState::NotRun,
                completeness: None,
                protocol_status: ProtocolStatus::None,
                dispatch,
                warnings: vec![],
                summary: String::new(),
                redirect_refusal: a.redirect_not_followed,
            },
            assertion_results: vec![],
            extracted: vec![],
            findings: vec![],
        };
        if let Some(cause) = a.redirect_not_followed {
            record
                .outcome
                .warnings
                .push(OutcomeWarning { code: WarningCode::RedirectNotFollowed, message: refused_redirect_discarded(Some(cause)) });
        }
        let last_var = oversized_sensitive.last().expect("oversized_sensitive is non-empty");
        record.outcome.summary = format!("Sensitive extraction '{last_var}' exceeded the 64 KiB limit; response data was discarded.");
        redactor.record_metadata(&mut record);
        return ExecutionOutput {
            response_metadata: None,
            record,
            body: Bytes::new(),
            decoded_body: None,
            extracted: vec![],
            refused_sensitive_extractions: oversized_sensitive,
            session_facts: None,
            session_attempts: vec![],
            session_auxiliary_outcome: None,
        };
    }

    let updated_redactor;
    let redactor: &Redactor = if !new_sensitive_values.is_empty() || !new_sensitive_names.is_empty() {
        let mut r = redactor.clone();
        for name in &new_sensitive_names {
            r.add_name(name);
        }
        r.add_secrets(new_sensitive_values);
        updated_redactor = r;
        &updated_redactor
    } else {
        redactor
    };

    // The decoder quotes the response's content coding, lowercased: scrubbed
    // in any case before assertions, warnings or the record can repeat it.
    let decoding_detail = raw_decoding_detail.map(|d| redactor.text_any_case(&d));
    let decoding_gap: Option<String> = match decoding_status {
        Some(status) if !status.is_complete() => Some(decoding_detail.clone().unwrap_or_else(|| "decoding did not complete".into())),
        _ => None,
    };
    // A body that is only partly captured or whose decoding did not complete
    // is not evaluated as if it were the content: body assertions and
    // extractions report why instead. Transport completion is a separate
    // dimension, and status, header and transport assertions still run. The
    // capture gap comes first: it also explains a decoder that failed on a
    // prefix.
    let body_unavailable: Option<String> = response
        .as_ref()
        .and_then(|r| capture_gap(&r.body, a.stream.is_some(), answer_captured_len.is_some() && viewed.is_some()))
        .or_else(|| decoding_gap.clone());
    let mut response = response;
    if let Some(r) = response.as_mut() {
        r.body.decoded_bytes = decoded.as_ref().map(|d| d.len() as u64);
        r.body.decoding = decoding_status;
        r.body.decoding_detail = decoding_detail.clone();
    }

    let protocol_status = a.protocol_status_override.clone().unwrap_or_else(|| protocol_status_http(response.as_ref()));
    let final_attempt = attempts.last();
    let transport = if a.stream.is_some() {
        // An opened session (WebSocket, gRPC stream, SSE, TCP, UDP) ends on its
        // own terms — close handshake, stop condition, peer end — so its
        // completion comes from the session outcome, not HTTP body framing.
        match final_attempt.and_then(|x| x.failure.as_ref()) {
            None => TransportState::Completed,
            Some(f) if f.kind == FailureKind::Canceled => TransportState::Canceled,
            Some(_) => TransportState::Incomplete,
        }
    } else {
        match (&response, final_attempt.and_then(|x| x.failure.as_ref())) {
            (None, Some(f)) if f.kind == FailureKind::Canceled => TransportState::Canceled,
            (None, _) => TransportState::Failed,
            (Some(r), _) => match r.body.completeness {
                BodyCompleteness::Complete | BodyCompleteness::NoBody | BodyCompleteness::StoppedAfterAnswer => TransportState::Completed,
                BodyCompleteness::Canceled => TransportState::Canceled,
                BodyCompleteness::Incomplete | BodyCompleteness::StoppedAtLocalLimit => TransportState::Incomplete,
            },
        }
    };
    let transport = match (&protocol_status, transport) {
        (ProtocolStatus::Grpc { source: GrpcStatusSource::Missing, .. }, TransportState::Completed) => TransportState::Incomplete,
        (_, t) => t,
    };

    // Excerpts a finding quotes from the response are redacted before they
    // are cut: the findings are redacted again below, but a secret that
    // crossed a cut would no longer match there.
    let redact_excerpt = |s: &str| redactor.text_any_case(s);
    let diag_input = DiagnosticInput {
        protocol: ctx.spec.protocol,
        method: &a.prepared_method,
        preparation_failure: None,
        attempts: &attempts,
        response: response.as_ref(),
        body: body_for_eval,
        stream: a.stream.as_ref(),
        protocol_status: &protocol_status,
        trust: &a.trust,
        tls_verification_enabled: a.tls_verification_enabled,
        credentials_stripped_on_redirect: a.credentials_stripped,
        protocol_fallback_from: a.protocol_fallback_from.clone(),
        workload: a.workload_api.as_ref(),
        gateway_detail: a.gateway_detail.as_ref(),
        redact: Some(&redact_excerpt),
    };
    let mut diagnosis = anvil_diagnostics::diagnose(&diag_input);
    for d in a.extra_findings {
        diagnosis.findings.push(anvil_diagnostics::render::render(d));
    }
    // An event stream Anvil stopped as planned (`max_events`, the idle limit,
    // a Close) ended without a failure but is never a complete body. Its HTTP
    // status is the application answer, as for a stream the server ended
    // (#689); a cancel or the total deadline is a failure and stays unjudged.
    let planned_stream_stop = matches!(protocol_status, ProtocolStatus::Sse { closed_by: ClosedBy::Client | ClosedBy::Timeout, .. })
        && transport == TransportState::Completed;
    let body_complete = planned_stream_stop || response.as_ref().map(|r| r.body.completeness.holds_the_answer()).unwrap_or(false);
    // A partial or undecodable body cannot show an application-level fault.
    let body_complete = body_complete && decoding_gap.is_none();
    // A SOAP fault or GraphQL error arrives in a 2xx body. When only a prefix
    // of that body was captured, or the body is too large to be inspected, a
    // fault in it goes unseen, so the application outcome is not determined
    // rather than read as a success. (A SOAP envelope over the limit says so
    // itself, with its own warning.)
    let judged_from_body = matches!(ctx.spec.body, Body::Soap { .. } | Body::GraphQl { .. });
    let not_inspected = (diagnosis.body.over_parse_limit && diagnosis.body.xml_not_inspected.is_none())
        .then(|| format!("it is over the {} KiB inspected for one", anvil_diagnostics::facts::MAX_PARSE / 1024));
    let undetermined = body_unavailable.clone().or(not_inspected).filter(|_| judged_from_body && body_complete);
    let body_complete = body_complete && undetermined.is_none();
    // A redirect into an interactive login (AUTH-017) never evaluated the API,
    // even when the login page itself answered 200.
    // Nor did a redirect Anvil refused to follow: the response is the
    // redirect itself, and its target never received the request.
    let application = if diagnosis.stopped_at_login || a.redirect_not_followed.is_some() {
        ApplicationState::NotEvaluated
    } else {
        anvil_diagnostics::assess_application(&protocol_status, &diagnosis.body, body_complete)
    };
    let mut warnings = diagnosis.warnings.clone();
    if let Some(reason) = undetermined.filter(|_| application == ApplicationState::NotEvaluated) {
        let message = format!(
            "The application outcome was not determined: a SOAP fault or GraphQL error is reported in the response body, and the complete body was not inspected ({reason})"
        );
        warnings.push(OutcomeWarning { code: WarningCode::PartialVisibility, message: redactor.text_any_case(&message) });
    }
    if let Some(refusal) = &a.redirect_not_followed {
        // Fixed words only: the target and a preparation error stay in the
        // prepared request's notes, where they always were.
        let message = refusal.warning(response.as_ref().map(|r| r.status));
        warnings.push(OutcomeWarning { code: WarningCode::RedirectNotFollowed, message });
    }
    if let Some(l) = &a.lint_bypassed {
        warnings.push(OutcomeWarning { code: WarningCode::LintBypassed, message: format!("Sent despite a lint error: {l}") });
    }
    // A capture cut short is routine for a large body; it is worth a warning
    // only when a check would have read the body. Incomplete decoding always
    // warns.
    let has_checks = ctx.spec.assertions.iter().any(|x| x.enabled) || !ctx.spec.extractions.is_empty();
    if let Some(reason) = body_unavailable.as_ref().filter(|_| has_checks || decoding_gap.is_some()) {
        let message = format!("The complete response body is not available ({reason}); body assertions and extractions were not evaluated");
        warnings.push(OutcomeWarning { code: WarningCode::PartialVisibility, message: redactor.text_any_case(&message) });
    }

    // Every attempt counts: a slow hop before a fast redirect or fallback is
    // still time the request took.
    let latency_ms = exchange_duration_us(&attempts).map(|us| us / 1000);
    let assertion_results = assertions::evaluate_with(
        &ctx.spec.assertions,
        &Observed {
            response: response.as_ref(),
            body: body_for_eval,
            body_unavailable: body_unavailable.as_deref(),
            latency_ms,
            protocol_status: &protocol_status,
            stream: a.stream.as_ref(),
            findings: &diagnosis.findings,
            transport,
        },
        redactor,
        &parsed_body,
        rules,
    );
    drop(parsed_body);
    let assertion_state = if ctx.spec.assertions.iter().all(|x| !x.enabled) {
        AssertionState::NotRun
    } else if assertion_results.iter().all(|r| r.passed) {
        AssertionState::Pass
    } else {
        AssertionState::Fail
    };

    for e in extraction_errors {
        warnings.push(OutcomeWarning { code: WarningCode::PartialVisibility, message: redactor.text_any_case(&e) });
    }

    let dispatch = DispatchState::summarize(attempts.iter().map(|x| x.dispatch));
    let summary = summary_line(transport, application, &protocol_status, &diagnosis.findings);
    let response_metadata = response.as_ref().map(crate::ResponseMetadata::from_response);
    let findings = diagnosis.findings;
    let prepared_headers: Vec<HeaderEntry> =
        a.prepared_headers.iter().map(|(n, v)| HeaderEntry { name: redactor.text_any_case(n), value: redactor.header(n, v) }).collect();
    let mut inferred: Vec<String> = a.inferred.iter().map(|i| redactor.inferred(i)).collect();
    for (k, v) in &a.auth_facts {
        inferred.push(redactor.inferred(&format!("auth {k}: {v}")));
    }
    let record = ExecutionRecord {
        id: Id::new(),
        schema_version: anvil_domain::SCHEMA_VERSION,
        adapter_version: anvil_transport::ADAPTER_VERSION.to_string(),
        catalog_version: anvil_diagnostics::catalog_version_for(&a.trust),
        compatibility_id: match &a.trust {
            FerrumTrust::Trusted { compatibility_id, .. } => Some(compatibility_id.clone()),
            _ => None,
        },
        workspace_id: ctx.workspace_id,
        request_id: ctx.request_id,
        revision_id: ctx.revision_id,
        environment_id: ctx.environment_id,
        started_at,
        finished_at: Timestamp::now(),
        prepared: PreparedSummary {
            protocol: ctx.spec.protocol,
            method: a.prepared_method.clone(),
            url: redactor.url(&a.prepared_url),
            headers: prepared_headers,
            body_bytes: a.prepared_body.len() as u64,
            body_sha256: if a.prepared_body.is_empty() { None } else { Some(anvil_transport::certs::sha256_hex(&a.prepared_body)) },
            content_type: a.content_type.clone(),
            auth_label: a.auth_label.clone(),
            tls_profile: a.tls_profile.clone(),
            proxy: a.proxy.clone(),
            tls_verification_enabled: a.tls_verification_enabled,
            settings: a.settings.clone(),
            inferred,
            omitted_secrets: vec![],
            workload_api: a.workload_api.clone().map(|w| redact_workload(w, redactor)),
        },
        attempts,
        response,
        stream: a.stream,
        outcome: ExecutionOutcome {
            transport,
            application,
            assertions: assertion_state,
            completeness: None,
            protocol_status,
            dispatch,
            warnings,
            summary,
            redirect_refusal: a.redirect_not_followed,
        },
        assertion_results,
        extracted,
        findings,
    };
    let mut record = record;
    redactor.record_metadata(&mut record);
    record.outcome.completeness = record.response.as_ref().map(|r| r.body.completeness);
    ExecutionOutput {
        response_metadata,
        record,
        body: raw_body,
        decoded_body: decoded,
        extracted: extracted_values,
        refused_sensitive_extractions: vec![],
        session_facts: None,
        session_attempts: vec![],
        session_auxiliary_outcome: None,
    }
}

/// The refused-redirect warning of an execution whose response data was
/// discarded, in fixed words: no traffic text or redirect target survives.
pub fn refused_redirect_discarded(cause: Option<RedirectRefusal>) -> String {
    let tail = match cause {
        // Earlier redirects of a cut chain were sent (#712).
        Some(RedirectRefusal::LimitReached) => {
            "The chain was cut short, so the API it leads to was not reached; the response is the redirect itself (its details were discarded with the response data)."
        }
        _ => {
            "Nothing was sent to the redirect target, so the API it points to was not called; the response is the redirect itself (its details were discarded with the response data)."
        }
    };
    match cause {
        Some(c) => format!("{REDIRECT_NOT_FOLLOWED}{}. {tail}", c.cause()),
        None => format!("The redirect was not followed. {tail}"),
    }
}

/// Fail closed on an oversized sensitive extraction: discard every
/// response-derived record surface and body while preserving any refused
/// redirect in fixed words.
pub fn discard_for_oversized_sensitive_extraction(out: &mut ExecutionOutput, var: &str) {
    out.body = Bytes::new();
    out.decoded_body = None;
    if let Some(response) = &mut out.record.response {
        response.body.captured_bytes = 0;
        response.body.blob_sha256 = None;
    }
    out.record.prepared.url.clear();
    out.record.prepared.headers.clear();
    out.record.prepared.inferred.clear();
    out.record.attempts.clear();
    out.record.response = None;
    out.response_metadata = None;
    out.record.stream = None;
    out.record.assertion_results.clear();
    out.record.extracted.clear();
    out.record.findings.clear();
    out.record.outcome.transport = TransportState::Failed;
    out.record.outcome.application = ApplicationState::NotEvaluated;
    out.record.outcome.assertions = AssertionState::NotRun;
    out.record.outcome.protocol_status = ProtocolStatus::None;
    out.record.outcome.completeness = None;
    let o = &out.record.outcome;
    let refused = o
        .warnings
        .iter()
        .find(|w| w.code == WarningCode::RedirectNotFollowed)
        .map(|w| o.redirect_refusal.or_else(|| RedirectRefusal::named_in(&w.message)));
    out.record.outcome.warnings.clear();
    if let Some(cause) = refused {
        out.record
            .outcome
            .warnings
            .push(OutcomeWarning { code: WarningCode::RedirectNotFollowed, message: refused_redirect_discarded(cause) });
    }
    out.record.outcome.summary = format!("Sensitive extraction '{var}' exceeded the 64 KiB limit; response data was discarded.");
}

pub fn summary_line(
    t: TransportState,
    app: ApplicationState,
    ps: &ProtocolStatus,
    findings: &[anvil_domain::diagnostics::DiagnosticFinding],
) -> String {
    let status = match ps {
        ProtocolStatus::Http { status, reason } => format!("HTTP {status} {}", reason.clone().unwrap_or_default()).trim().to_string(),
        ProtocolStatus::Grpc { grpc_status, .. } => {
            format!("gRPC status {}", grpc_status.map(|g| g.to_string()).unwrap_or_else(|| "missing".into()))
        }
        ProtocolStatus::WebSocket { close_code, .. } => {
            format!("WebSocket close {}", close_code.map(|c| c.to_string()).unwrap_or_else(|| "none".into()))
        }
        ProtocolStatus::Sse { http_status, events, .. } => format!("SSE {http_status}, {events} events"),
        ProtocolStatus::Tcp { bytes_received, .. } => format!("TCP, {bytes_received} bytes received"),
        ProtocolStatus::Udp { datagrams_sent, datagrams_received, .. } => format!("UDP {datagrams_received}/{datagrams_sent} responses"),
        ProtocolStatus::None => "no response".into(),
    };
    let transport = match t {
        TransportState::Completed => "completed",
        TransportState::Failed => "failed",
        TransportState::Incomplete => "incomplete",
        TransportState::Canceled => "canceled",
        TransportState::Unknown => "unknown",
    };
    let application = match app {
        ApplicationState::Success => "success",
        ApplicationState::Failure => "failure",
        ApplicationState::NotEvaluated => "not evaluated",
    };
    let top = findings.iter().find(|f| f.severity >= anvil_domain::diagnostics::Severity::Warning).map(|f| f.title.clone());
    match top {
        Some(t0) => format!("{status} — transport {transport}, application {application}: {t0}"),
        None => format!("{status} — transport {transport}, application {application}"),
    }
}

/// Workload API evidence carries no secret by construction; its free-text
/// fields (server messages, check details) still pass the exact-value
/// redactor.
fn redact_workload(mut w: WorkloadApiEvidence, r: &Redactor) -> WorkloadApiEvidence {
    use anvil_domain::workload::WorkloadCallResult as R;
    for c in &mut w.calls {
        match &mut c.result {
            R::Unavailable { detail, .. } | R::NoIdentity { detail } | R::Malformed { detail } => *detail = r.text_any_case(detail),
            R::Status { message, .. } => *message = r.text_any_case(message),
            R::Ok | R::Timeout { .. } => {}
        }
    }
    if let Some(j) = &mut w.jwt_svid {
        for c in &mut j.checks {
            c.detail = r.text_any_case(&c.detail);
        }
    }
    w
}

/// Record for a local preparation failure (nothing was sent).
pub fn local_failure(ctx: &ExecutionContext, resolver: &Resolver, started_at: Timestamp, f: TransportFailure) -> ExecutionOutput {
    local_failure_with(ctx, resolver, started_at, f, None)
}

/// [`local_failure`] with the Workload API evidence gathered before it.
pub fn local_failure_with(
    ctx: &ExecutionContext,
    resolver: &Resolver,
    started_at: Timestamp,
    f: TransportFailure,
    workload: Option<WorkloadApiEvidence>,
) -> ExecutionOutput {
    let redactor = Redactor::for_execution(resolver, &ctx.redaction_names);
    let workload = workload.filter(|w| !w.is_empty()).map(|w| redact_workload(w, &redactor));
    let mut f = f;
    f.message = redactor.text_any_case(&f.message);
    let ps = ProtocolStatus::None;
    let diag = anvil_diagnostics::diagnose(&DiagnosticInput {
        protocol: ctx.spec.protocol,
        method: &ctx.spec.method,
        preparation_failure: Some(&f),
        attempts: &[],
        response: None,
        body: &[],
        stream: None,
        protocol_status: &ps,
        trust: &FerrumTrust::NotConfigured,
        tls_verification_enabled: true,
        credentials_stripped_on_redirect: false,
        protocol_fallback_from: None,
        workload: workload.as_ref(),
        gateway_detail: None,
        redact: Some(&|s: &str| redactor.text_any_case(s)),
    });
    let settings = crate::settings::resolve(&ctx.settings_layers);
    let summary = diag.findings.first().map(|x| x.title.clone()).unwrap_or_else(|| "Not sent".into());
    let record = ExecutionRecord {
        id: Id::new(),
        schema_version: anvil_domain::SCHEMA_VERSION,
        adapter_version: anvil_transport::ADAPTER_VERSION.to_string(),
        catalog_version: anvil_diagnostics::catalog_version_for(&FerrumTrust::NotConfigured),
        compatibility_id: None,
        workspace_id: ctx.workspace_id,
        request_id: ctx.request_id,
        revision_id: ctx.revision_id,
        environment_id: ctx.environment_id,
        started_at,
        finished_at: Timestamp::now(),
        prepared: PreparedSummary {
            protocol: ctx.spec.protocol,
            method: ctx.spec.method.clone(),
            url: redactor.url(&ctx.spec.url),
            headers: vec![],
            body_bytes: 0,
            body_sha256: None,
            content_type: None,
            auth_label: "not prepared".into(),
            tls_profile: None,
            proxy: None,
            tls_verification_enabled: true,
            settings,
            inferred: vec![],
            omitted_secrets: vec![],
            workload_api: workload,
        },
        attempts: vec![AttemptObservation {
            early_data: None,
            index: 0,
            reason: AttemptReason::Initial,
            method: ctx.spec.method.clone(),
            url: redactor.url(&ctx.spec.url),
            started_at,
            connection: None,
            phases: vec![PhaseTiming {
                phase: Phase::Prepare,
                status: PhaseStatus::Failed,
                start_us: Some(0),
                end_us: Some(0),
                detail: f.field.clone(),
            }],
            dispatch: DispatchState::NotDispatched,
            bytes: ByteCounts::default(),
            response_status: None,
            failure: Some(f),
            duration_us: 0,
        }],
        response: None,
        stream: None,
        outcome: ExecutionOutcome {
            transport: TransportState::Failed,
            application: ApplicationState::NotEvaluated,
            assertions: AssertionState::NotRun,
            completeness: None,
            protocol_status: ps,
            dispatch: DispatchState::NotDispatched,
            warnings: diag.warnings,
            summary: format!("Not sent — {summary}"),
            redirect_refusal: None,
        },
        assertion_results: vec![],
        extracted: vec![],
        findings: diag.findings,
    };
    let mut record = record;
    redactor.record_metadata(&mut record);
    ExecutionOutput {
        response_metadata: None,
        record,
        body: Bytes::new(),
        decoded_body: None,
        extracted: vec![],
        refused_sensitive_extractions: vec![],
        session_facts: None,
        session_attempts: vec![],
        session_auxiliary_outcome: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_domain::secret::REDACTED;

    #[test]
    fn a_refusal_body_is_redacted_before_it_is_cut_to_its_bound() {
        let secret = "tok-SENSITIVE-refusal-8d1p";
        let r = Redactor::new(vec![secret.into()], vec![]);
        // The bound falls 4 characters into the secret.
        let pad = "p".repeat(anvil_transport::hbone::MAX_REFUSAL_BODY - 4);
        let (kept, cut) = refusal_body(&r, &format!("{pad}{secret} and more"));
        assert_eq!(kept, format!("{pad}{REDACTED}"));
        assert!(cut, "a body past the bound is marked as cut");
        // Within the bound: kept whole, redacted.
        let (kept, cut) = refusal_body(&r, &format!("denied: {secret}"));
        assert_eq!(kept, format!("denied: {REDACTED}"));
        assert!(!cut);
    }

    #[test]
    fn inferred_auth_facts_are_redacted_and_the_htu_as_a_url() {
        let r = Redactor::new(vec!["path-secret-7f3a".into()], vec![]);
        // `%2D` is not a canonical encoding, so only URL redaction finds it.
        let htu = r.inferred("auth dpop.htu: https://h/u/path%2Dsecret-7f3a/x");
        assert_eq!(htu, format!("auth dpop.htu: https://h/u/{REDACTED}/x"));
        assert_eq!(r.inferred("auth hmac.nonce: n-path-secret-7f3a"), format!("auth hmac.nonce: n-{REDACTED}"));
        assert_eq!(r.inferred("Accept-Encoding: gzip, br"), "Accept-Encoding: gzip, br");
    }

    /// One complete gzip member holding `hello`.
    const GZIP_HELLO: [u8; 25] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05,
        0x00, 0x00, 0x00,
    ];

    fn gzip_response(completeness: BodyCompleteness, wire_bytes: u64, display_truncated: bool) -> ResponseRecord {
        ResponseRecord {
            status: 200,
            reason: None,
            http_version: "HTTP/1.1".into(),
            headers: vec![],
            trailers: vec![],
            trailers_received: false,
            body: BodyCapture {
                completeness,
                wire_bytes,
                declared_length: None,
                captured_bytes: GZIP_HELLO.len() as u64,
                display_truncated,
                content_type: Some("text/plain".into()),
                content_encoding: Some("gzip".into()),
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: None,
            },
        }
    }

    #[test]
    fn a_capture_cut_short_is_never_labelled_completely_decoded() {
        let whole = decode_body(&gzip_response(BodyCompleteness::Complete, 25, false), &GZIP_HELLO, 1024, false, None);
        assert_eq!(whole.status, Some(ContentDecoding::Complete));
        // The capture ends between two gzip members: its bytes decode
        // cleanly, but they are not the whole body.
        let captured = decode_body(&gzip_response(BodyCompleteness::Complete, 50, true), &GZIP_HELLO, 1024, false, None);
        assert_eq!(captured.status, Some(ContentDecoding::TruncatedAtLimit));
        assert_eq!(captured.bytes.as_deref(), Some(&b"hello"[..]), "the decoded prefix stays viewable");
        assert!(captured.detail.as_deref().is_some_and(|d| d.contains("only 25 bytes")), "{:?}", captured.detail);
        let limited = decode_body(&gzip_response(BodyCompleteness::StoppedAtLocalLimit, 25, false), &GZIP_HELLO, 1024, false, None);
        assert_eq!(limited.status, Some(ContentDecoding::TruncatedAtLimit));
        for cut in [BodyCompleteness::Incomplete, BodyCompleteness::Canceled] {
            let d = decode_body(&gzip_response(cut, 25, false), &GZIP_HELLO, 1024, false, None);
            assert_eq!(d.status, Some(ContentDecoding::Failed), "{cut:?}");
            assert!(d.bytes.is_none(), "{cut:?}");
        }
        // A session ends on its own terms; only the capture limit counts there.
        let session = decode_body(&gzip_response(BodyCompleteness::Incomplete, 25, false), &GZIP_HELLO, 1024, true, None);
        assert_eq!(session.status, Some(ContentDecoding::Complete));
        // An answer captured whole before trailing probe bytes overflowed capture_bytes
        // or max_decoded_bytes still decodes its exact answer prefix cleanly.
        let mut two_members = Vec::from(GZIP_HELLO);
        two_members.extend_from_slice(&GZIP_HELLO);
        let probe_truncated =
            decode_body(&gzip_response(BodyCompleteness::StoppedAfterAnswer, 60, true), &two_members, 6, false, Some(GZIP_HELLO.len()));
        assert_eq!(probe_truncated.status, Some(ContentDecoding::Complete));
        assert_eq!(probe_truncated.bytes.as_deref(), Some(&b"hello"[..]));
        let probe_over_decoded_limit =
            decode_body(&gzip_response(BodyCompleteness::Complete, 50, false), &two_members, 6, false, Some(GZIP_HELLO.len()));
        assert_eq!(probe_over_decoded_limit.status, Some(ContentDecoding::Complete));
        assert_eq!(probe_over_decoded_limit.bytes.as_deref(), Some(&b"hello"[..]));
    }

    /// The output of a request `spec` answered with a complete `body`.
    fn assembled(
        spec: anvil_domain::request::RequestSpec,
        body: &str,
        redactor: &Redactor,
        rules: Option<&CompiledRules>,
    ) -> ExecutionOutput {
        let ctx = ExecutionContext::standalone(spec);
        let started_at = Timestamp::now();
        let response = ResponseRecord {
            status: 200,
            reason: None,
            http_version: "HTTP/1.1".into(),
            headers: vec![],
            trailers: vec![],
            trailers_received: false,
            body: BodyCapture {
                completeness: BodyCompleteness::Complete,
                wire_bytes: body.len() as u64,
                declared_length: Some(body.len() as u64),
                captured_bytes: body.len() as u64,
                display_truncated: false,
                content_type: None,
                content_encoding: None,
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: None,
            },
        };
        let assembly = Assembly {
            ctx: &ctx,
            started_at,
            prepared_method: "GET".into(),
            prepared_url: "https://example.test/".into(),
            prepared_headers: vec![],
            prepared_body: Bytes::new(),
            content_type: None,
            auth_label: "none".into(),
            auth_facts: vec![],
            settings: EffectiveSettings::default(),
            tls_profile: None,
            proxy: None,
            tls_verification_enabled: true,
            inferred: vec![],
            lint_bypassed: None,
            attempts: vec![],
            last: AttemptOutput {
                observation: anvil_transport::session::new_attempt(0, AttemptReason::Initial, "GET", "https://example.test/"),
                response: Some(response),
                body: Bytes::from(body.to_string()),
                answer_captured_len: None,
            },
            trust: FerrumTrust::NotConfigured,
            credentials_stripped: false,
            redirect_not_followed: None,
            protocol_fallback_from: None,
            redactor,
            extra_findings: vec![],
            stream: None,
            protocol_status_override: None,
            workload_api: None,
            body_view: None,
            gateway_detail: None,
        };
        assemble_with(assembly, rules)
    }

    /// Every extraction and assertion of an execution reads one parse of the
    /// body, whether it succeeds or not, and a body no rule reads is not
    /// parsed.
    #[test]
    fn a_body_is_parsed_once_for_every_check() {
        use anvil_domain::assertions::{Assertion, AssertionKind, Comparison, Extraction, ExtractionSource};
        let xml = |i: usize| i % 2 == 1;
        let source = |i: usize| match xml(i) {
            true => ExtractionSource::XPath { path: format!("/r/v{i}") },
            false => ExtractionSource::JsonPath { path: format!("$.v{i}") },
        };
        let kind = |i: usize| match xml(i) {
            true => AssertionKind::XPath { path: format!("/r/v{i}"), comparison: Comparison::Exists, value: String::new() },
            false => AssertionKind::JsonPath { path: format!("$.v{i}"), comparison: Comparison::Exists, value: String::new() },
        };
        let mut spec = anvil_domain::request::RequestSpec::http("GET", "https://example.test/");
        spec.extractions = (0..4).map(|i| Extraction { variable: format!("v{i}"), source: source(i), sensitive: i == 0 }).collect();
        spec.assertions = (0..8).map(|i| Assertion { enabled: true, label: String::new(), kind: kind(i) }).collect();
        spec.assertions.push(Assertion { enabled: true, label: String::new(), kind: AssertionKind::JsonSchema { schema: "{}".into() } });
        let rules = CompiledRules::default();
        let parses = |spec: &anvil_domain::request::RequestSpec, body: &str| {
            assertions::BODIES_PARSED.with(|n| n.set((0, 0)));
            let out = assembled(spec.clone(), body, &Redactor::default(), Some(&rules));
            (assertions::BODIES_PARSED.with(|n| n.get()), out)
        };
        let (counts, out) = parses(&spec, r#"{"v0":"token-value-1","v2":"b"}"#);
        assert_eq!(counts, (1, 1));
        assert_eq!(out.extracted, [("v0".to_string(), "token-value-1".to_string(), true), ("v2".to_string(), "b".to_string(), false)]);
        assert_eq!(out.record.assertion_results[0].actual.as_deref(), Some(REDACTED), "an extracted secret is masked in the results");
        assert!(out.record.assertion_results[1].message.contains("body is not XML"));
        assert!(out.record.assertion_results[8].passed);
        let (counts, out) = parses(&spec, "neither");
        assert_eq!(counts, (1, 1), "a failure is kept too");
        assert!(out.record.assertion_results.iter().all(|r| !r.passed));
        spec.extractions.clear();
        spec.assertions.iter_mut().for_each(|a| a.enabled = false);
        assert_eq!(parses(&spec, "{}").0, (0, 0));
    }

    #[test]
    fn extraction_regex_errors_are_redacted_in_the_stored_record() {
        let secret = "known-secret-7f3a";
        let spec = anvil_domain::request::RequestSpec {
            extractions: vec![anvil_domain::assertions::Extraction {
                variable: "value".into(),
                source: anvil_domain::assertions::ExtractionSource::Regex { pattern: format!("{secret}("), group: 0 },
                sensitive: false,
            }],
            ..anvil_domain::request::RequestSpec::http("GET", "https://example.test/")
        };
        let redactor = Redactor::new(vec![secret.into()], vec![]);
        let output = assembled(spec, "body", &redactor, None);

        let warning = output
            .record
            .outcome
            .warnings
            .iter()
            .find(|warning| warning.code == WarningCode::PartialVisibility)
            .expect("invalid extraction regex should produce a warning");
        assert!(!warning.message.contains(secret));
        assert!(warning.message.contains(REDACTED));
    }
}
