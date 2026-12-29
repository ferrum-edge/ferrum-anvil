//! Export an Anvil HTTP load plan as an Apache JMeter test plan (`.jmx`).
//!
//! The export prepares every step exactly as a load run prepares it: the
//! request's own [`anvil_engine::prepare::prepare_http`] with the step's
//! variable layers, so the method, URL, query encoding, headers (the
//! inferred `Content-Type`, `User-Agent`, `Accept` and `Accept-Encoding`
//! included) and body bytes are Anvil's own. Values that change per
//! iteration (dataset cells, values extracted by an earlier chain step,
//! `anvil.iteration` / `anvil.vu`, dynamic helpers) and secrets are replaced
//! by unique alphanumeric markers before preparation (no encoder alters
//! them), then the markers in the prepared request become JMeter
//! expressions: `${anvil_ds_0}`, `${anvil_x_0}`, `${__UUID()}`,
//! `${__P(anvil.secret.…,)}`. A marker inside a query parameter or a
//! form-urlencoded body becomes `${__urlencode(…)}`, as Anvil encodes there.
//!
//! What JMeter cannot do as Anvil does is either **refused**
//! ([`ExportRefused`], every reason at once) or **listed** in
//! [`ExportReport::differences`]; nothing is dropped silently. In particular
//! JMeter's HTTP samplers accept any server certificate, so a request that
//! Anvil sends with certificate and host-name verification is refused
//! (LOAD-012): only a TLS profile that already turns verification off (the
//! same behaviour) is exported.
//!
//! Secrets never reach the `.jmx`: they are JMeter properties
//! (`${__P(anvil.secret.<name>,)}`), and a setUp thread group stops the test
//! before any traffic when one is not set. Their values are written only on
//! the explicit secret-export path ([`ExportOptions::include_secrets`]), to a
//! separate properties file for `jmeter -q`.

use crate::jmx::{self, Node, Prop, Text};
use anvil_domain::Id;
use anvil_domain::assertions::{AssertionKind, Comparison, ExtractionSource};
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::load::{ConnectionMode, LoadPlan, LoadUnitKind, Workload};
use anvil_domain::request::{Body, LintSendPolicy, Protocol};
use anvil_domain::secret::{SecretRef, SensitiveValue, TemplateKind, TemplateSyntax, classify_template_value};
use anvil_domain::settings::{HttpVersionPolicy, IpPreference, ResolverMode};
use anvil_domain::tls::TlsMinVersion;
use anvil_engine::ExecutionContext;
use anvil_engine::vars::{DEFERRED_SECRET_VALUE, Resolver, VarEntry, VarLayer, random_int_range};
use anvil_load::LoadJob;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use zeroize::Zeroizing;

/// The Apache JMeter release the exported plans target and the hosted
/// round trip runs (`.github/workflows/jmeter.yml`).
pub const JMETER_VERSION: &str = "5.6.3";

/// Prefix of the markers that stand in for per-iteration values and
/// secrets while a step is prepared. A plan whose text already contains it
/// is refused, so every marker found afterwards is one of ours.
const MARK: &str = "ANVILJMX";

/// Methods JMeter's HttpClient 4 sampler sends.
const METHODS: &[&str] = &[
    "GET",
    "POST",
    "HEAD",
    "PUT",
    "OPTIONS",
    "TRACE",
    "DELETE",
    "PATCH",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
    "MKCALENDAR",
    "SEARCH",
];
/// Methods that may carry a request body in the exported sampler.
/// Methods for which JMeter 5.6.3's HttpClient 4 sampler attaches a request
/// entity (`HTTPHC4Impl` defines its own `HttpDelete` extending
/// `HttpEntityEnclosingRequestBase`, so `POST`, `PUT`, `PATCH`, and `DELETE`
/// all send raw request bodies).
const BODY_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// JMeter variable holding the previous chain step's 3-digit status (or
/// `none` after a transport failure or timeout).
const RC_VAR: &str = "anvil_rc";
const PICK_VAR: &str = "anvil_pick";
const ITERATION_VAR: &str = "anvil_iteration";

#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Write the secrets the plan uses to a separate properties file
    /// ([`Export::secrets_properties`]). Off by default: the `.jmx` then
    /// names the properties and nothing holds their values.
    pub include_secrets: bool,
    /// File name the plan's CSV Data Set reads, relative to the `.jmx`.
    pub dataset_file: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions { include_secrets: false, dataset_file: "dataset.csv".into() }
    }
}

/// What to export: the plan, its frozen execution contexts (exactly what a
/// load run prepares, [`anvil_load::LoadJob`]) and the requests' names.
pub struct ExportInput<'a> {
    pub plan: &'a LoadPlan,
    pub job: &'a LoadJob,
    pub request_names: &'a HashMap<Id, String>,
}

/// The exported plan.
pub struct Export {
    pub jmx: String,
    /// The dataset as the CSV the plan's CSV Data Set reads (header row,
    /// every cell quoted). Holds secret values only when the dataset has
    /// sensitive columns, which needs [`ExportOptions::include_secrets`].
    pub dataset_csv: Option<Vec<u8>>,
    /// `anvil.secret.*=value` lines for `jmeter -q`, only with
    /// [`ExportOptions::include_secrets`] and when the plan uses a secret.
    pub secrets_properties: Option<Zeroizing<String>>,
    pub report: ExportReport,
}

/// How the plan was translated, what differs and what JMeter needs.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExportReport {
    pub plan_id: Id,
    pub plan_name: String,
    pub jmeter_version: String,
    pub adapter_version: String,
    /// Anvil concept → JMeter element, for what this plan uses.
    pub mapping: Vec<Mapping>,
    /// Behaviour JMeter does not reproduce exactly (listed, never silent).
    pub differences: Vec<String>,
    /// JMeter properties the plan reads with `${__P(…)}`; each must be set
    /// (for example with `jmeter -q <secrets file>`) or the plan stops before
    /// any traffic.
    pub secret_properties: Vec<SecretProperty>,
    /// Non-secret JMeter properties to pass with `-J` so JMeter follows the
    /// plan's settings (e.g. XML JTL save settings that omit URLs and response
    /// bodies).
    pub jmeter_properties: Vec<(String, String)>,
    pub dataset: Option<DatasetReport>,
    pub thread_groups: usize,
    /// Samples a complete run records when that is fixed by the plan (an
    /// iteration workload of a chain whose steps all complete).
    pub expected_samples: Option<u64>,
    pub secrets_written: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mapping {
    pub anvil: String,
    pub jmeter: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecretProperty {
    pub name: String,
    /// What it holds (never its value).
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DatasetReport {
    pub file: String,
    pub rows: usize,
    pub columns: Vec<String>,
    /// SHA-256 of the Anvil dataset's exact bytes (as in Anvil reports).
    pub source_sha256: String,
    /// SHA-256 of the CSV written for JMeter.
    pub csv_sha256: String,
    /// Columns whose values are secrets (the file is then secret material).
    pub sensitive_columns: Vec<String>,
}

/// One reason the plan cannot be exported faithfully.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Reason {
    /// The request (by name), when the reason is about one step.
    pub request: Option<String>,
    /// Stable code, e.g. `strict_tls`, `unsupported_protocol`, `auth`.
    pub code: &'static str,
    pub message: String,
}

/// The plan was not exported. Every reason found is listed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExportRefused {
    pub reasons: Vec<Reason>,
}

impl std::fmt::Display for ExportRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the load plan cannot be exported to JMeter: ")?;
        for (i, r) in self.reasons.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            match &r.request {
                Some(q) => write!(f, "request '{q}': {} ({})", r.message, r.code)?,
                None => write!(f, "{} ({})", r.message, r.code)?,
            }
        }
        Ok(())
    }
}

impl std::error::Error for ExportRefused {}

fn reason(request: Option<&str>, code: &'static str, message: impl Into<String>) -> Reason {
    Reason { request: request.map(str::to_string), code, message: message.into() }
}

// ---------------------------------------------------------------- markers

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Mark {
    /// A JMeter variable (dataset column, extracted value, iteration counter).
    Var(String),
    /// A JMeter variable carrying sensitive data (a sensitive dataset column
    /// or a sensitive extraction): renders like [`Mark::Var`], but triggers
    /// credential-forwarding protections such as the redirect check.
    SensitiveVar(String),
    /// A secret property (index into [`Secrets::props`]).
    Secret(usize),
    /// A JMeter function for a dynamic helper.
    Helper(String),
    /// `anvil.vu`: depends on the thread group.
    Vu,
    /// A dynamic helper JMeter cannot reproduce; refused where it is used.
    /// `anvil_refuses` is true when Anvil itself refuses every send (unknown
    /// helper, unreadable or empty `$randomInt` range, or empty `$randomFrom`
    /// choices);
    /// `header_unsafe` is true when a choice cannot be a valid HTTP header
    /// value.
    Unsupported { message: String, anvil_refuses: bool, header_unsafe: bool },
}

#[derive(Default)]
struct Markers {
    list: Vec<Mark>,
    index: HashMap<Mark, usize>,
}

enum Part<'s> {
    Lit(&'s str),
    Mark(usize),
}

impl Markers {
    fn add(&mut self, m: Mark) -> String {
        let i = match self.index.get(&m) {
            Some(i) => *i,
            None => {
                self.list.push(m.clone());
                self.index.insert(m, self.list.len() - 1);
                self.list.len() - 1
            }
        };
        format!("{MARK}{i:06}X")
    }

    fn split<'s>(&self, s: &'s str) -> Vec<Part<'s>> {
        let mut out = Vec::new();
        let mut rest = s;
        let mut lit_start = 0usize;
        let base = s;
        while let Some(at) = rest.find(MARK) {
            let abs = base.len() - rest.len() + at;
            let tail = &base[abs + MARK.len()..];
            let digits = tail.get(..6).filter(|d| d.bytes().all(|b| b.is_ascii_digit()));
            match (digits, tail.as_bytes().get(6)) {
                (Some(d), Some(b'X')) if d.parse::<usize>().is_ok_and(|i| i < self.list.len()) => {
                    if abs > lit_start {
                        out.push(Part::Lit(&base[lit_start..abs]));
                    }
                    out.push(Part::Mark(d.parse().unwrap_or(0)));
                    lit_start = abs + MARK.len() + 7;
                    rest = &base[lit_start..];
                }
                _ => rest = &base[abs + MARK.len()..],
            }
        }
        if lit_start < base.len() {
            out.push(Part::Lit(&base[lit_start..]));
        }
        out
    }

    fn has_marks(&self, s: &str) -> bool {
        self.split(s).iter().any(|p| matches!(p, Part::Mark(_)))
    }
}

/// A value of the prepared request with the context its markers are in.
#[derive(Debug, Clone, Default)]
struct Tmpl(Vec<(String, bool)>);

impl Tmpl {
    fn raw(s: impl Into<String>) -> Self {
        Tmpl(vec![(s.into(), false)])
    }

    fn push(&mut self, s: impl Into<String>, encoded: bool) {
        self.0.push((s.into(), encoded));
    }
}

/// Where secret values come from (resolved only for used properties, and
/// only on the secret-export path).
enum SecretSource {
    /// A specific non-literal variable entry in a step's layers, resolved via
    /// that step's own layers and vault without re-looking up by variable name
    /// (so another step's or higher layer's override can never shadow it).
    VariableEntry { step: usize, layer: usize, var: usize },
    /// A whole field's template through the step's own resolver.
    Template { step: usize, template: String },
    /// A vault reference.
    Vault { step: usize, secret: SecretRef },
    /// A literal credential value or fragment that must never be copied into
    /// the JMX.
    Literal(String),
}

struct SecretProp {
    name: String,
    purpose: String,
    source: SecretSource,
}

#[derive(Default)]
struct Secrets {
    props: Vec<SecretProp>,
    by_key: HashMap<String, usize>,
}

fn slug(s: &str) -> String {
    let mut out: String =
        s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c.to_ascii_lowercase() } else { '_' }).take(48).collect();
    if out.is_empty() {
        out.push('x');
    }
    out
}

impl Secrets {
    /// The property for `key` (identity of the value), named after `base`.
    fn add(&mut self, key: String, base: String, purpose: String, source: SecretSource) -> usize {
        if let Some(i) = self.by_key.get(&key) {
            return *i;
        }
        let mut name = format!("anvil.secret.{base}");
        let mut n = 2;
        while self.props.iter().any(|p| p.name == name) {
            name = format!("anvil.secret.{base}.{n}");
            n += 1;
        }
        self.props.push(SecretProp { name, purpose, source });
        self.by_key.insert(key, self.props.len() - 1);
        self.props.len() - 1
    }
}

/// Replace every dynamic helper (`{{$…}}`) in `input` with a marker, tokenized
/// exactly as the resolver tokenizes it (`{{`, the first `}}`, the trimmed
/// expression starting with `$`). A helper JMeter cannot reproduce becomes
/// an [`Mark::Unsupported`] marker, refused only where it is actually used.
fn mask_helpers(input: &str, markers: &mut Markers) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let expr = after[..close].trim();
        match expr.strip_prefix('$') {
            Some(helper) => {
                let mark = match helper_expr(helper) {
                    Ok(e) => Mark::Helper(e),
                    Err((message, anvil_refuses, header_unsafe)) => Mark::Unsupported { message, anvil_refuses, header_unsafe },
                };
                out.push_str(&markers.add(mark));
            }
            None => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// Replace every dynamic helper (`{{$…}}`) in `input` with `replacement` using
/// the same tokenizer as [`mask_helpers`], without evaluating any helper.
fn replace_helpers(input: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let expr = after[..close].trim();
        if expr.starts_with('$') {
            out.push_str(replacement);
        } else {
            out.push_str(&rest[open..open + 2 + close + 2]);
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// The JMeter function for an Anvil dynamic helper, or
/// `(reason, anvil_refuses, header_unsafe)`.
fn helper_expr(helper: &str) -> Result<String, (String, bool, bool)> {
    let mut parts = helper.split_whitespace();
    let name = parts.next().unwrap_or("");
    let args: Vec<&str> = parts.collect();
    Ok(match name {
        "uuid" | "randomUUID" | "guid" => "${__UUID()}".into(),
        "timestamp" => "${__time(/1000,)}".into(),
        "timestampMs" => "${__time(,)}".into(),
        "randomInt" => {
            let Some((lo, hi)) = random_int_range(&args) else {
                return Err((
                    "a {{$randomInt}} dynamic helper has arguments that are not two whole numbers, so Anvil refuses every send".into(),
                    true,
                    false,
                ));
            };
            if hi < lo {
                return Err(("a {{$randomInt}} dynamic helper has an empty range, so Anvil refuses every send".into(), true, false));
            }
            if hi == i64::MAX {
                return Err((
                    format!(
                        "a {{{{$randomInt}}}} dynamic helper uses upper bound {} (i64::MAX); JMeter's __Random adds 1 to the maximum and overflows",
                        i64::MAX
                    ),
                    false,
                    false,
                ));
            }
            format!("${{__Random({lo},{hi},)}}")
        }
        "isoTimestamp" => {
            return Err(("{{$isoTimestamp}} is UTC in Anvil; JMeter's __time formats in the JVM's local time zone".into(), false, false));
        }
        "counter" => return Err(("{{$counter}} restarts for every Anvil send; JMeter has no per-send counter".into(), false, false)),
        "randomFrom" => {
            let joined = args.join(" ");
            let choices: Vec<&str> = joined.split('|').filter(|s| !s.is_empty()).take(1000).collect();
            if choices.is_empty() {
                return Err(("a {{$randomFrom}} dynamic helper has no choices, so Anvil refuses every send".into(), true, true));
            }
            let header_unsafe = choices.iter().any(|c| http::HeaderValue::from_bytes(c.as_bytes()).is_err());
            return Err(("{{$randomFrom}} has no JMeter core function that picks from literal choices".into(), false, header_unsafe));
        }
        _ => return Err(("an unknown dynamic helper is used, which Anvil refuses on every send".into(), true, false)),
    })
}

/// Per-iteration values a step sees (see `anvil_load::executor::run_iteration`).
struct PerRun<'a> {
    dataset_columns: &'a [String],
    dataset_sensitive: &'a [String],
    dataset_col_min_lens: &'a [usize],
    dataset_col_max_lens: &'a [usize],
    with_dataset: bool,
    /// `(variable_name, sensitive, status_only, has_status)` for values extracted
    /// by earlier chain steps (`has_status` is true if any earlier extraction of
    /// that name is `ExtractionSource::Status`, which a later missing extraction
    /// would retain at 3 digits).
    extracted: Vec<(String, bool, bool, bool)>,
}

/// JMeter variable names for extracted values, by Anvil variable name.
#[derive(Default)]
struct Extracted {
    names: Vec<String>,
}

impl Extracted {
    fn var(&mut self, name: &str) -> String {
        let i = match self.names.iter().position(|n| n == name) {
            Some(i) => i,
            None => {
                self.names.push(name.to_string());
                self.names.len() - 1
            }
        };
        format!("anvil_x_{i}")
    }
}

struct Translator<'a> {
    input: &'a ExportInput<'a>,
    opts: &'a ExportOptions,
    markers: Markers,
    secrets: Secrets,
    extracted: Extracted,
    reasons: Vec<Reason>,
    differences: Vec<String>,
    mapping: Vec<Mapping>,
    jmeter_properties: Vec<(String, String)>,
    contexts: Vec<&'a ExecutionContext>,
    cookie_secret_checks: Vec<(String, String, usize)>,
    header_secret_checks: Vec<(String, String, &'static str, String, Option<String>)>,
    basic_user_checks: Vec<(String, String)>,
    path_secret_checks: Vec<(String, String)>,
    overwritten_header_indices: HashMap<usize, Vec<usize>>,
    body_size_checks: Vec<(String, Tmpl, u64, BTreeSet<String>)>,
}

impl Translator<'_> {
    fn note(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !self.differences.contains(&s) {
            self.differences.push(s);
        }
    }

    fn map(&mut self, anvil: &str, jmeter: &str) {
        if !self.mapping.iter().any(|m| m.anvil == anvil) {
            self.mapping.push(Mapping { anvil: anvil.into(), jmeter: jmeter.into() });
        }
    }
}

/// A step ready to become a sampler.
struct StepSpec {
    label: String,
    method: String,
    protocol: String,
    host: String,
    port: u16,
    path: Tmpl,
    body: Option<Tmpl>,
    headers: Vec<(String, Tmpl)>,
    basic: Option<(String, Tmpl, Tmpl)>,
    follow_redirects: bool,
    keepalive: bool,
    connect_timeout: Option<u64>,
    response_timeout: Option<u64>,
    children: Vec<Node>,
}

/// Export the plan, or refuse it with every reason found.
pub fn export(input: &ExportInput<'_>, opts: &ExportOptions) -> Result<Export, ExportRefused> {
    let plan = input.plan;
    let refuse_now = |r: Reason| ExportRefused { reasons: vec![r] };
    anvil_load::validate_plan(plan).map_err(|e| refuse_now(reason(None, "invalid_plan", e.to_string())))?;
    let mix: Vec<(Id, u32)> = plan.mix.iter().filter(|m| m.weight > 0).map(|m| (m.request_id, m.weight)).collect();
    let steps: Vec<Id> = if plan.mix.is_empty() { plan.chain.clone() } else { mix.iter().map(|(id, _)| *id).collect() };
    let mut contexts: Vec<&ExecutionContext> = Vec::new();
    for id in &steps {
        let ctx = input
            .job
            .requests
            .get(id)
            .ok_or_else(|| refuse_now(reason(None, "invalid_plan", format!("request {id} of the plan is missing"))))?;
        contexts.push(ctx);
    }
    // The same unit check as a load run: a plan a run refuses is not exported.
    let mut unique: Vec<(Id, &ExecutionContext)> = Vec::new();
    for (id, ctx) in steps.iter().zip(&contexts) {
        if !unique.iter().any(|(seen, _)| seen == id) {
            unique.push((*id, *ctx));
        }
    }
    match anvil_load::protocol::classify_plan(unique.iter().map(|(id, ctx)| (*id, *ctx)), plan.connection_mode) {
        Err(r) => return Err(refuse_now(reason(name_of(input, r.request_id.as_ref()).as_deref(), "load_refusal", r.message))),
        Ok((LoadUnitKind::HttpRequest, _)) => {}
        Ok((unit, _)) => {
            let label = anvil_load::protocol::label(unit);
            return Err(refuse_now(reason(
                None,
                "unsupported_protocol",
                format!(
                    "the plan's load unit is {label}; the JMeter adapter exports HTTP requests only, and JMeter's core samplers have no equivalent of this unit"
                ),
            )));
        }
    }
    // Default JMeter save settings write XML JTL without the request URL,
    // response message, or assertion results/failure messages, so resolved URL
    // credentials (path secrets or query API keys), missing-Location redirect
    // request lines, and echoed response bodies are never written to the result
    // file while `<httpSample>` still identifies every sample as an HTTP request.
    let mut t = Translator {
        input,
        opts,
        markers: Markers::default(),
        secrets: Secrets::default(),
        extracted: Extracted::default(),
        reasons: Vec::new(),
        differences: Vec::new(),
        mapping: Vec::new(),
        jmeter_properties: vec![
            ("jmeter.save.saveservice.output_format".into(), "xml".into()),
            ("jmeter.save.saveservice.url".into(), "false".into()),
            ("jmeter.save.saveservice.response_message".into(), "false".into()),
            ("jmeter.save.saveservice.assertions".into(), "false".into()),
            ("jmeter.save.saveservice.assertion_results".into(), "none".into()),
            ("jmeter.save.saveservice.assertion_results_failure_message".into(), "false".into()),
            ("jmeter.save.saveservice.response_data".into(), "false".into()),
            ("jmeter.save.saveservice.response_data.on_error".into(), "false".into()),
            ("jmeter.save.saveservice.samplerData".into(), "false".into()),
            ("jmeter.save.saveservice.requestHeaders".into(), "false".into()),
            ("jmeter.save.saveservice.responseHeaders".into(), "false".into()),
            ("jmeter.save.saveservice.timestamp_format".into(), "ms".into()),
            ("sampleresult.timestamp.start".into(), "true".into()),
            ("sample_variables".into(), String::new()),
        ],
        contexts: contexts.clone(),
        cookie_secret_checks: Vec::new(),
        header_secret_checks: Vec::new(),
        basic_user_checks: Vec::new(),
        path_secret_checks: Vec::new(),
        overwritten_header_indices: HashMap::new(),
        body_size_checks: Vec::new(),
    };
    // Markers must be ours alone.
    for (id, ctx) in steps.iter().zip(&contexts) {
        let mut texts = serde_json::to_string(&ctx.spec).unwrap_or_default();
        for (_, a) in &ctx.auth_layers {
            texts.push_str(&serde_json::to_string(a).unwrap_or_default());
        }
        for l in &ctx.var_layers {
            for v in &l.vars {
                texts.push_str(&v.name);
                texts.push_str(&v.value);
            }
        }
        if texts.to_ascii_uppercase().contains(MARK) {
            let n = name_of(input, Some(id));
            t.reasons.push(reason(
                n.as_deref(),
                "reserved_text",
                format!("the request contains the text '{MARK}', which the export reserves"),
            ));
        }
    }
    plan_checks(&mut t, &contexts);

    let dataset = input.job.dataset.as_ref();
    let active_dataset_rows: Option<&[Vec<Option<String>>]> = dataset.and_then(|d| {
        if d.rows.is_empty() {
            return None;
        }
        let used = match &plan.workload {
            Workload::Iterations { iterations, .. } => (*iterations).min(d.rows.len() as u64) as usize,
            Workload::OpenArrivalRate { stages, .. } => open_total_arrivals(stages).min(d.rows.len() as u128) as usize,
            Workload::ClosedVirtualUsers { stages, think_time_ms } => match closed_max_iterations(stages, *think_time_ms) {
                Some(cap) => cap.min(d.rows.len() as u64) as usize,
                None => d.rows.len(),
            },
        };
        (used > 0).then_some(&d.rows[..used])
    });
    let (active_col_min_lens, active_col_max_lens, active_col_header_ok): (Vec<usize>, Vec<usize>, Vec<bool>) =
        match (dataset, active_dataset_rows) {
            (Some(d), Some(rows)) => {
                let n_cols = d.columns.len();
                let mut mins = vec![usize::MAX; n_cols];
                let mut maxes = vec![0usize; n_cols];
                let mut ok = vec![true; n_cols];
                for row in rows {
                    for ci in 0..n_cols {
                        let s = row.get(ci).and_then(|c| c.as_deref()).unwrap_or("");
                        mins[ci] = mins[ci].min(s.len());
                        maxes[ci] = maxes[ci].max(s.len());
                        if ok[ci] && http::HeaderValue::from_bytes(s.as_bytes()).is_err() {
                            ok[ci] = false;
                        }
                    }
                }
                (mins, maxes, ok)
            }
            _ => (Vec::new(), Vec::new(), Vec::new()),
        };
    let chain = plan.mix.is_empty();
    let mut specs = Vec::new();
    for (pos, (id, ctx)) in steps.iter().zip(&contexts).enumerate() {
        let name = name_of(input, Some(id)).unwrap_or_else(|| id.to_string());
        // Values extracted at earlier chain positions of the same scope,
        // preserving sensitivity and status-only metadata for redirect and
        // body-size checks.
        let mut extracted: Vec<(String, bool, bool, bool)> = Vec::new();
        if chain {
            for earlier in &contexts[..pos] {
                if earlier.scope == ctx.scope {
                    for e in &earlier.spec.extractions {
                        let status_only = matches!(e.source, ExtractionSource::Status);
                        if let Some(existing) = extracted.iter_mut().find(|(n, _, _, _)| n == &e.variable) {
                            existing.1 = e.sensitive;
                            existing.2 = status_only;
                            existing.3 |= status_only;
                        } else {
                            extracted.push((e.variable.clone(), e.sensitive, status_only, status_only));
                        }
                    }
                }
            }
        }
        let with_dataset = dataset.is_some() && ctx.scope.is_none();
        let per_run = PerRun {
            dataset_columns: dataset.map(|d| d.columns.as_slice()).unwrap_or(&[]),
            dataset_sensitive: dataset.map(|d| d.sensitive_columns.as_slice()).unwrap_or(&[]),
            dataset_col_min_lens: &active_col_min_lens,
            dataset_col_max_lens: &active_col_max_lens,
            with_dataset,
            extracted,
        };
        let label = if chain { format!("{}. {name}", pos + 1) } else { name.clone() };
        match translate_step(&mut t, pos, ctx, &name, label, &per_run) {
            Ok(spec) => specs.push(spec),
            Err(mut rs) => t.reasons.append(&mut rs),
        }
    }
    let cookies: Vec<bool> = contexts.iter().map(|c| anvil_engine::settings::resolve(&c.settings_layers).cookies).collect();
    let use_cookies = cookies.first().copied().unwrap_or(true);
    if cookies.iter().any(|c| *c != use_cookies) {
        t.reasons.push(reason(
            None,
            "cookies",
            "the plan's requests differ in cookie handling; JMeter's cookie manager applies to every request of a thread",
        ));
    } else if matches!(plan.workload, Workload::OpenArrivalRate { .. }) && use_cookies {
        t.reasons.push(reason(
            None,
            "cookies",
            "an open workload with cookies enabled reuses each slot's cookie jar across arrivals in Anvil even in fresh connection mode, whereas JMeter's open model starts every arrival with a new cookie jar; turn cookies off on the plan's requests to export an open workload",
        ));
    }
    let total_weight: u64 = mix.iter().map(|(_, w)| *w as u64).sum();
    if !chain && total_weight > i32::MAX as u64 {
        t.reasons.push(reason(
            None,
            "mix_weight_range",
            format!(
                "the weighted mix's total weight ({total_weight}) exceeds JMeter's Random Variable maximum ({}); scale the weights down to export it",
                i32::MAX
            ),
        ));
    }
    let groups = thread_groups(&mut t);
    if !t.reasons.is_empty() {
        return Err(ExportRefused { reasons: t.reasons });
    }
    if use_cookies {
        t.map("cookie jar per virtual user", "HTTP Cookie Manager per thread (kept across iterations)");
    }

    // ---- dataset ----
    // Build the CSV Data Set Config up front and attach it inside each load
    // thread group (with `shareMode.all` and the shared filename) rather than
    // at TestPlan scope so the `SetupThreadGroup` secrets check never advances
    // the CSV cursor past row 0 before load traffic starts.
    let mut dataset_report = None;
    let mut dataset_csv = None;
    let mut dataset_node = None;
    if let Some(d) = dataset {
        let csv = dataset_to_csv(d);
        let vars: Vec<String> = (0..d.columns.len()).map(|i| format!("anvil_ds_{i}")).collect();
        // JMeter's CSVDataSet calls `.trim()` on `filename`; prefix relative
        // paths with `./` so a filename with leading whitespace still resolves
        // to the exact sidecar Anvil wrote beside the JMX.
        let jmx_dataset_file = if opts.dataset_file.starts_with("./")
            || opts.dataset_file.starts_with("../")
            || std::path::Path::new(&opts.dataset_file).is_absolute()
        {
            opts.dataset_file.clone()
        } else {
            format!("./{}", opts.dataset_file)
        };
        dataset_node = Some(Node::new(
            "CSVDataSet",
            "TestBeanGUI",
            "Anvil dataset",
            vec![
                Prop::s("delimiter", ","),
                Prop::s("fileEncoding", "UTF-8"),
                Prop::t("filename", &Text::lit(jmx_dataset_file)),
                Prop::Bool("ignoreFirstLine", true),
                Prop::Bool("quotedData", true),
                Prop::Bool("recycle", true),
                Prop::s("shareMode", "shareMode.all"),
                Prop::Bool("stopThread", false),
                Prop::t("variableNames", &Text::lit(vars.join(","))),
            ],
        ));
        dataset_report = Some(DatasetReport {
            file: opts.dataset_file.clone(),
            rows: d.rows.len(),
            columns: d.columns.clone(),
            source_sha256: d.sha256.clone(),
            csv_sha256: hex::encode(Sha256::digest(&csv)),
            sensitive_columns: d.sensitive_columns.clone(),
        });
        dataset_csv = Some(csv);
        t.map(
            "dataset (row = iteration mod rows)",
            "CSV Data Set Config shared by all load thread groups, recycled at the end of the file",
        );
        t.note("Dataset rows: Anvil gives iteration k the row k mod rows; JMeter's CSV Data Set hands the next row to whichever thread asks, so the same rows are used in the same proportions but not by the same iteration numbers.");
        if !d.sensitive_columns.is_empty() {
            t.note("The dataset has sensitive columns. Their values are in the dataset file (secret export only), and JMeter does not redact them in its log or result files.");
        }
    }

    // Render every thread group, recording which markers are used.
    let used: RefCell<BTreeSet<usize>> = RefCell::new(BTreeSet::new());
    let mut group_nodes = Vec::new();
    for (gi, g) in groups.iter().enumerate() {
        let r = Render { markers: &t.markers, secrets: &t.secrets, vu_offset: g.vu_offset, used: &used };
        let body = iteration_body(chain, &specs, &mix, total_weight, &r);
        group_nodes.push(thread_group_node(gi, g, body, use_cookies, dataset_node.clone()));
    }
    let used = used.into_inner();
    let used_marks: Vec<&Mark> = used.iter().map(|i| &t.markers.list[*i]).collect();
    let mut used_secrets: Vec<usize> = used_marks.iter().filter_map(|m| if let Mark::Secret(s) = m { Some(*s) } else { None }).collect();
    used_secrets.sort_unstable();
    used_secrets.dedup();
    let uses_iteration = used_marks.iter().any(|m| matches!(m, Mark::Var(v) if v == ITERATION_VAR));
    let needs_iteration_gate = groups.iter().any(|g| matches!(g.kind, GroupKind::Iterations { gate: Some(_), .. }));
    let uses_vu = used_marks.iter().any(|m| matches!(m, Mark::Vu));

    // Recursively validate every used secret property (both variable entries
    // and whole-field templates, expanding through nested non-literal secret
    // variables too) so no static JMeter property can silently freeze a
    // per-iteration value or dynamic helper.
    let mut template_refusals = Vec::new();
    for i in &used_secrets {
        let p = &t.secrets.props[*i];
        if let Err(r) = validate_static_secret(&t, &p.source, &p.purpose, dataset, chain, !opts.include_secrets) {
            template_refusals.push(r);
        }
    }
    if !template_refusals.is_empty() {
        return Err(ExportRefused { reasons: template_refusals });
    }

    let mut plan_children = Vec::new();
    let secret_properties: Vec<SecretProperty> = used_secrets
        .iter()
        .map(|i| SecretProperty { name: t.secrets.props[*i].name.clone(), purpose: t.secrets.props[*i].purpose.clone() })
        .collect();
    let has_secrets_guard = !secret_properties.is_empty();
    let single_group = group_nodes.len() == 1;
    if uses_iteration || needs_iteration_gate {
        // Scope CounterConfig inside the sole load thread group when there is
        // only one so the SetupThreadGroup secrets check never advances
        // `anvil.iteration` before iteration 0. For multi-stage closed
        // workloads that share one TestPlan-scoped counter across groups,
        // start at -1 when SetupThreadGroup is present so the setup iteration
        // consumes -1 and load traffic starts at 0. Fixed-count workloads with
        // an uneven thread/loop gate also use this single CounterConfig so the
        // gate and `{{anvil.iteration}}` can never diverge across threads.
        let start = if !single_group && has_secrets_guard { "-1" } else { "0" };
        let counter = Node::new(
            "CounterConfig",
            "CounterConfigGui",
            "anvil.iteration",
            vec![
                Prop::s("CounterConfig.start", start),
                Prop::s("CounterConfig.end", ""),
                Prop::s("CounterConfig.incr", "1"),
                Prop::s("CounterConfig.name", ITERATION_VAR),
                Prop::s("CounterConfig.format", ""),
                Prop::Bool("CounterConfig.per_user", false),
                Prop::Bool("CounterConfig.reset_on_tg_iteration", false),
            ],
        );
        if single_group {
            group_nodes[0].children.insert(0, counter);
        } else {
            plan_children.push(counter);
        }
        if uses_iteration {
            t.map("{{anvil.iteration}}", "Counter shared by all threads (from 0, one per iteration)");
        }
    }
    if uses_vu {
        t.map("{{anvil.vu}}", "${__intSum(${__threadNum},offset)}: the thread number from 0 across the thread groups");
        if matches!(plan.workload, Workload::OpenArrivalRate { .. }) {
            t.note("{{anvil.vu}} in an open workload is Anvil's in-flight slot (reused); in JMeter's open model every arrival is a new thread, so the value grows with every arrival.");
        }
    }
    if !chain {
        // Scope RandomVariableConfig inside each load thread group so the
        // SetupThreadGroup secrets check never draws from the mix RNG.
        for (gi, group_node) in group_nodes.iter_mut().enumerate() {
            group_node.children.insert(
                0,
                Node::new(
                    "RandomVariableConfig",
                    "TestBeanGUI",
                    "Anvil weighted mix",
                    vec![
                        Prop::s("variableName", PICK_VAR),
                        Prop::s("outputFormat", ""),
                        Prop::s("minimumValue", "1"),
                        Prop::n("maximumValue", total_weight),
                        Prop::n("randomSeed", plan.seed.wrapping_add(gi as u64) as i64),
                        Prop::Bool("perThread", false),
                    ],
                ),
            );
        }
        t.map("weighted mix", "Random Variable (1 to the total weight, per iteration) and one If Controller per request");
        t.note("Weighted mix: Anvil picks each iteration's request with a seeded function of the iteration number; JMeter draws a random number per iteration. The proportions match the weights in expectation, not iteration by iteration.");
    } else if specs.len() > 1 {
        t.map(
            "sequential chain (stops at a transport failure or timeout)",
            "samplers in order; each later one inside an If Controller that runs only after the previous sample got an HTTP status",
        );
    }
    if has_secrets_guard {
        plan_children.push(secrets_guard(&secret_properties));
        t.map(
            "secrets (vault values, secret variables, credential fields)",
            "JMeter properties ${__P(anvil.secret.…,)}; a setUp thread group stops the test before any traffic when one is not set",
        );
    }
    plan_children.extend(group_nodes);

    // Secret values: only on the explicit path, only for used properties.
    let mut secrets_properties = None;
    let mut resolved_secret_values: HashMap<usize, Zeroizing<String>> = HashMap::new();
    if opts.include_secrets && !used_secrets.is_empty() {
        let mut out = Zeroizing::new(String::from(
            "# Secrets of an Anvil load plan exported to JMeter. Pass with `jmeter -q <this file>`; keep it private and delete it after the run.\n",
        ));
        let mut errors = Vec::new();
        for i in &used_secrets {
            let p = &t.secrets.props[*i];
            match resolve_secret(&t, &p.source, &p.purpose, dataset, chain) {
                Ok(v) => {
                    out.push_str(&p.name);
                    out.push('=');
                    out.push_str(&jmx::properties_value(&v));
                    out.push('\n');
                    resolved_secret_values.insert(*i, v);
                }
                Err(r) => errors.push(r),
            }
        }
        if !errors.is_empty() {
            return Err(ExportRefused { reasons: errors });
        }
        secrets_properties = Some(out);
    }

    // Validate secret-backed cookie API keys (RFC 6265 cookie-octets) and
    // secret-bearing URL path segments (no `?`/`#` delimiters or empty `//`
    // segments that JMeter's HttpClient 4 collapses) without reading the vault
    // unless `include_secrets` is true.
    let mut post_reasons = Vec::new();
    let secret_value_for_check = |idx: usize| -> Option<Zeroizing<String>> {
        if let Some(v) = resolved_secret_values.get(&idx) {
            return Some(v.clone());
        }
        if opts.include_secrets {
            return None;
        }
        resolve_secret_without_vault(&t, &t.secrets.props[idx].source)
    };
    for (rq_name, cookie_name, idx) in &t.cookie_secret_checks {
        match secret_value_for_check(*idx) {
            Some(val) => {
                if let Err(err) = anvil_auth::validate_cookie_value(cookie_name, &val) {
                    post_reasons.push(reason(Some(rq_name), "auth", err.to_string()));
                }
            }
            None => post_reasons.push(reason(
                Some(rq_name),
                "auth",
                format!(
                    "the cookie API key '{cookie_name}' is backed by a vault secret whose RFC 6265 cookie-octet validity cannot be verified without reading the secret; export with secrets included or use a header API key"
                ),
            )),
        }
    }
    enum HeaderValueProblem {
        InvalidChars,
        UnverifiableRuntime,
    }
    let inspect_marked_header = |marked_val: &str| -> Option<HeaderValueProblem> {
        for part in t.markers.split(marked_val) {
            match part {
                Part::Lit(lit) => {
                    if !is_valid_ascii_header_value(lit) {
                        return Some(HeaderValueProblem::InvalidChars);
                    }
                }
                Part::Mark(mi) => match &t.markers.list[mi] {
                    Mark::Vu => {}
                    Mark::Var(v) if v == ITERATION_VAR => {}
                    Mark::Helper(expr) if expr == "${__UUID()}" || expr.starts_with("${__time(") || expr.starts_with("${__Random(") => {}
                    Mark::Secret(idx) => {
                        if secret_has_invalid_header_fragment(&t, *idx, dataset, &resolved_secret_values, opts.include_secrets) {
                            return Some(HeaderValueProblem::InvalidChars);
                        }
                    }
                    Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => {
                        if let Some(col_idx) = v.strip_prefix("anvil_ds_").and_then(|n| n.parse::<usize>().ok())
                            && let Some(ds) = dataset
                            && ds
                                .rows
                                .iter()
                                .filter_map(|row| row.get(col_idx).and_then(|cell| cell.as_deref()))
                                .any(|cell| !is_valid_ascii_header_value(cell))
                        {
                            return Some(HeaderValueProblem::InvalidChars);
                        }
                    }
                    _ => return Some(HeaderValueProblem::UnverifiableRuntime),
                },
            }
        }
        None
    };
    for (rq_name, header_name, reason_code, emitted_val, pre_collapse_expanded) in &t.header_secret_checks {
        // Validate the emitted value first (so `include_secrets: true` checks
        // the resolved emitted property including any vault-backed secrets),
        // then check any pre-collapse template expansion (so
        // `include_secrets: false` still validates locally known fragments and
        // dataset cells alongside deferred vault references), emitting at most
        // one refusal per header.
        let problem = inspect_marked_header(emitted_val).or_else(|| pre_collapse_expanded.as_deref().and_then(inspect_marked_header));
        if let Some(problem) = problem {
            let subject =
                if *reason_code == "auth" { format!("the auth header '{header_name}'") } else { format!("the header '{header_name}'") };
            let msg = match problem {
                HeaderValueProblem::InvalidChars => format!(
                    "{subject} has a value that is not a valid ASCII HTTP header value (it holds a line break, control character, or non-ASCII character that JMeter would alter on the wire)"
                ),
                HeaderValueProblem::UnverifiableRuntime => format!(
                    "{subject} substitutes a runtime value (such as a response extraction) whose ASCII HTTP header-value validity cannot be established at export (JMeter's HttpClient 4 alters non-ASCII header bytes on the wire)"
                ),
            };
            post_reasons.push(reason(Some(rq_name), reason_code, msg));
        }
    }
    let max_iter_digits: u64 = match &plan.workload {
        Workload::Iterations { iterations, .. } => iterations.saturating_sub(1).to_string().len() as u64,
        Workload::OpenArrivalRate { stages, .. } => open_total_arrivals(stages).saturating_sub(1).to_string().len() as u64,
        Workload::ClosedVirtualUsers { stages, think_time_ms } => match closed_max_iterations(stages, *think_time_ms) {
            Some(cap) => cap.saturating_sub(1).to_string().len() as u64,
            None => 20,
        },
    };
    let max_vu_digits: u64 = match &plan.workload {
        Workload::OpenArrivalRate { stages, max_in_flight } => {
            open_total_arrivals(stages).min(u128::from(*max_in_flight)).saturating_sub(1).to_string().len() as u64
        }
        _ => groups
            .iter()
            .map(|g| match g.kind {
                GroupKind::Closed { threads, .. } | GroupKind::Iterations { threads, .. } => {
                    (g.vu_offset.max(0) as u64).saturating_add(threads).saturating_sub(1)
                }
                GroupKind::Open { .. } => 0,
            })
            .max()
            .unwrap_or(0)
            .to_string()
            .len() as u64,
    };
    let total_iterations: Option<u64> = match &plan.workload {
        Workload::Iterations { iterations, .. } => Some(*iterations),
        Workload::OpenArrivalRate { stages, .. } => u64::try_from(open_total_arrivals(stages)).ok(),
        Workload::ClosedVirtualUsers { stages, think_time_ms } => closed_max_iterations(stages, *think_time_ms),
    };
    for (step, (id, ctx)) in steps.iter().zip(&contexts).enumerate() {
        let rq_name = name_of(input, Some(id)).unwrap_or_else(|| id.to_string());
        let ovw_indices = t.overwritten_header_indices.get(&step).map(Vec::as_slice).unwrap_or(&[]);
        let resolver = opts.include_secrets.then(|| Resolver::new(ctx.var_layers.clone(), None).with_secrets(ctx.secrets.clone()));
        let field_mode = SecretWalkMode::RequestField {
            rq_name: &rq_name,
            check_header: false,
            active_rows: active_dataset_rows,
            col_max_lens: &active_col_max_lens,
            col_header_ok: &active_col_header_ok,
            total_iterations,
            max_iter_digits: max_iter_digits as usize,
            max_vu_digits: max_vu_digits as usize,
        };
        let ovw_mode = SecretWalkMode::RequestField {
            rq_name: &rq_name,
            check_header: true,
            active_rows: active_dataset_rows,
            col_max_lens: &active_col_max_lens,
            col_header_ok: &active_col_header_ok,
            total_iterations,
            max_iter_digits: max_iter_digits as usize,
            max_vu_digits: max_vu_digits as usize,
        };
        // Walk every request field in exact `prepare_http` order (`method`, `url`
        // including `#fragment`, enabled `params`, enabled `headers`, and `body`)
        // so `$counter` carries accurately across fields and exact per-row 8 MiB
        // `MAX_OUTPUT` bounds are enforced on every field (including URL fragments
        // and overwritten headers).
        let mut walker = SecretWalker::new(&t, step, dataset, chain, resolver.as_ref(), field_mode);
        let mut check = |mode, raw: &str| {
            walker.mode = mode;
            if let Err(r) = walker.walk_root(raw) {
                post_reasons.push(r);
            }
        };
        check(field_mode, ctx.spec.method.trim());
        check(field_mode, &ctx.spec.url);
        for p in ctx.spec.params.iter().filter(|p| p.enabled) {
            check(field_mode, &p.name);
            check(field_mode, &p.value);
        }
        for (hi, h) in ctx.spec.headers.iter().enumerate() {
            if !h.enabled {
                continue;
            }
            check(field_mode, h.name.trim());
            let mode = if ovw_indices.contains(&hi) { ovw_mode } else { field_mode };
            check(mode, &h.value);
        }
        match &ctx.spec.body {
            Body::Raw { text, .. } | Body::Json { text } | Body::Xml { text } => {
                check(field_mode, text);
            }
            Body::FormUrlEncoded { fields } => {
                for f in fields.iter().filter(|f| f.enabled) {
                    check(field_mode, &f.name);
                    check(field_mode, &f.value);
                }
            }
            _ => {}
        }
    }
    for (rq_name, marked_user) in &t.basic_user_checks {
        let mut has_colon = false;
        let mut non_ascii = false;
        for part in t.markers.split(marked_user) {
            if let Part::Mark(mi) = part
                && let Mark::Secret(idx) = &t.markers.list[mi]
            {
                let (c, na) = secret_basic_user_problems(&t, *idx, dataset, &resolved_secret_values, opts.include_secrets);
                has_colon |= c;
                non_ascii |= na;
            }
        }
        if has_colon {
            post_reasons.push(reason(Some(rq_name), "auth", "the Basic auth user name contains ':', which Anvil refuses on every send"));
        }
        if non_ascii {
            post_reasons.push(reason(
                Some(rq_name),
                "auth",
                "the Basic auth user name is not ASCII; JMeter's HttpClient encodes Basic credentials as ASCII",
            ));
        }
    }
    for (rq_name, marked_path) in &t.path_secret_checks {
        let parts = t.markers.split(marked_path);
        let mut unreadable_secret = false;
        let mut secret_vals: HashMap<usize, Zeroizing<String>> = HashMap::new();
        for part in &parts {
            if let Part::Mark(mi) = part
                && let Mark::Secret(idx) = t.markers.list[*mi]
            {
                match secret_value_for_check(idx) {
                    Some(v) => {
                        secret_vals.insert(idx, v);
                    }
                    None => {
                        unreadable_secret = true;
                        break;
                    }
                }
            }
        }
        if unreadable_secret {
            post_reasons.push(reason(
                Some(rq_name),
                "url_path",
                "a URL path segment is backed by a vault secret whose shape (query '?' or fragment '#' delimiters that Anvil parses before sending, or empty '//' segments that JMeter's HttpClient 4 collapses) cannot be verified without reading the secret; export with secrets included or move the credential out of the path",
            ));
            continue;
        }
        let check_row = |row: Option<&[Option<String>]>| -> bool {
            let mut rendered = String::new();
            for part in &parts {
                match part {
                    Part::Lit(s) => rendered.push_str(s),
                    Part::Mark(mi) => match &t.markers.list[*mi] {
                        Mark::Secret(idx) => {
                            if let Some(v) = secret_vals.get(idx) {
                                rendered.push_str(v);
                            }
                        }
                        Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => {
                            if let Some(ci) = v.strip_prefix("anvil_ds_").and_then(|n| n.parse::<usize>().ok())
                                && let Some(Some(cell)) = row.and_then(|r| r.get(ci))
                            {
                                rendered.push_str(cell);
                            } else {
                                rendered.push('1');
                            }
                        }
                        _ => rendered.push('1'),
                    },
                }
            }
            path_has_httpclient4_rewrite(&rendered)
        };
        let bad = match dataset {
            Some(d) if !d.rows.is_empty() => d.rows.iter().any(|r| check_row(Some(r))),
            _ => check_row(None),
        };
        if bad {
            post_reasons.push(reason(
                Some(rq_name),
                "url_path",
                "a secret or dataset value in the request URL path introduces a query ('?') or fragment ('#') delimiter (which Anvil parses before sending) or produces an empty ('//') segment (which Anvil sends verbatim whereas JMeter's HttpClient 4 sampler collapses)",
            ));
        }
    }
    let form_encoded_len = |s: &str| -> u64 {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_' | b' ') { 1u64 } else { 3u64 }).sum()
    };
    for (rq_name, body_tmpl, max_bytes, status_only_vars) in &t.body_size_checks {
        // Parse the body template and resolve non-dataset components once so
        // large datasets neither rescan static body bytes nor re-resolve secrets.
        let mut fixed_len = 0u64;
        let mut ds_refs: Vec<(usize, bool)> = Vec::new();
        for (s, encoded) in &body_tmpl.0 {
            for part in t.markers.split(s) {
                let add = match part {
                    Part::Lit(lit) => lit.len() as u64,
                    Part::Mark(mi) => match &t.markers.list[mi] {
                        Mark::Secret(idx) => match secret_value_for_check(*idx) {
                            Some(val) => {
                                if *encoded {
                                    form_encoded_len(&val)
                                } else {
                                    val.len() as u64
                                }
                            }
                            // Deferred vault secret when `include_secrets` is false:
                            // bounded by Resolver's 8 MiB MAX_OUTPUT (x3 if form-encoded).
                            None => {
                                if *encoded {
                                    24 * 1024 * 1024
                                } else {
                                    8 * 1024 * 1024
                                }
                            }
                        },
                        Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => {
                            if let Some(ci) = v.strip_prefix("anvil_ds_").and_then(|n| n.parse::<usize>().ok()) {
                                ds_refs.push((ci, *encoded));
                            }
                            0
                        }
                        Mark::Var(v) if v == ITERATION_VAR => max_iter_digits,
                        Mark::Vu => max_vu_digits,
                        Mark::Helper(expr) => {
                            if expr == "${__UUID()}" {
                                36
                            } else if let Some(inner) = expr.strip_prefix("${__Random(").and_then(|r| r.strip_suffix(",)}")) {
                                let mut bounds = inner.split(',');
                                let lo = bounds.next().map(str::len).unwrap_or(1);
                                let hi = bounds.next().map(str::len).unwrap_or(1);
                                lo.max(hi) as u64
                            } else {
                                20
                            }
                        }
                        // Response extraction: 3 digits for status-only extractions,
                        // otherwise bounded by Resolver's 8 MiB MAX_OUTPUT (x3 if form-encoded).
                        Mark::Var(v) | Mark::SensitiveVar(v) => {
                            if status_only_vars.contains(v) {
                                3
                            } else if *encoded {
                                24 * 1024 * 1024
                            } else {
                                8 * 1024 * 1024
                            }
                        }
                        Mark::Unsupported { .. } => 0,
                    },
                };
                fixed_len = fixed_len.saturating_add(add);
            }
        }
        let worst_len = if ds_refs.is_empty() {
            fixed_len
        } else if let Some(rows) = active_dataset_rows {
            rows.iter()
                .map(|row| {
                    let mut row_len = fixed_len;
                    for &(ci, encoded) in &ds_refs {
                        if let Some(Some(cell)) = row.get(ci) {
                            let cell_len = if encoded { form_encoded_len(cell) } else { cell.len() as u64 };
                            row_len = row_len.saturating_add(cell_len);
                        }
                    }
                    row_len
                })
                .max()
                .unwrap_or(fixed_len)
        } else {
            fixed_len
        };
        if worst_len > *max_bytes {
            post_reasons.push(reason(
                Some(rq_name),
                "body",
                format!(
                    "the request body can exceed Anvil's local max_request_body_bytes limit ({max_bytes} bytes); Anvil would reject it locally, whereas JMeter sends it without enforcing that limit"
                ),
            ));
        }
    }
    if !post_reasons.is_empty() {
        return Err(ExportRefused { reasons: post_reasons });
    }

    let test_plan = Node::new(
        "TestPlan",
        "TestPlanGui",
        format!("Anvil: {}", plan.name),
        vec![
            Prop::t("TestPlan.comments", &Text::lit(format!("Exported by Ferrum Anvil from load plan {} ({}).", plan.id, plan.name))),
            Prop::Bool("TestPlan.functional_mode", false),
            Prop::Bool("TestPlan.tearDown_on_shutdown", true),
            Prop::Bool("TestPlan.serialize_threadgroups", false),
            Prop::Element {
                name: "TestPlan.user_defined_variables".into(),
                element_type: "Arguments",
                attrs: vec![
                    ("guiclass", "ArgumentsPanel".into()),
                    ("testclass", "Arguments".into()),
                    ("testname", "User Defined Variables".into()),
                ],
                props: vec![Prop::Collection("Arguments.arguments", vec![])],
            },
        ],
    )
    .with_children(plan_children);
    if let Err(c) = jmx::check_tree(&test_plan) {
        return Err(refuse_now(reason(
            None,
            "xml_character",
            format!("the plan contains the character U+{:04X}, which an XML 1.0 test plan cannot carry", c as u32),
        )));
    }
    let comment = format!(
        "Exported by Ferrum Anvil {} (JMeter adapter, Apache JMeter {JMETER_VERSION}) from load plan {}. Secrets are JMeter properties (anvil.secret.*), never values in this file.",
        env!("CARGO_PKG_VERSION"),
        plan.id
    );
    let jmx = jmx::document(&test_plan, JMETER_VERSION, &comment);
    let expected_samples = match &plan.workload {
        Workload::Iterations { iterations, .. } if chain => iterations.checked_mul(plan.chain.len() as u64),
        Workload::Iterations { iterations, .. } => Some(*iterations),
        _ => None,
    };
    let secrets_written = secrets_properties.is_some();
    Ok(Export {
        jmx,
        dataset_csv,
        secrets_properties,
        report: ExportReport {
            plan_id: plan.id,
            plan_name: plan.name.clone(),
            jmeter_version: JMETER_VERSION.into(),
            adapter_version: crate::adapter_version(),
            mapping: t.mapping,
            differences: t.differences,
            secret_properties,
            jmeter_properties: t.jmeter_properties,
            dataset: dataset_report,
            thread_groups: groups.len(),
            expected_samples,
            secrets_written,
        },
    })
}

fn name_of(input: &ExportInput<'_>, id: Option<&Id>) -> Option<String> {
    id.and_then(|i| input.request_names.get(i).cloned())
}

/// Plan-level checks: abort rule, scopes, dataset, warmup.
fn plan_checks(t: &mut Translator<'_>, contexts: &[&ExecutionContext]) {
    let plan = t.input.plan;
    if plan.abort.is_some() {
        t.reasons.push(reason(
            None,
            "abort_rule",
            "the plan has an abort rule (stop when the failure ratio over a window exceeds a limit); JMeter's core elements cannot express it, and dropping it would remove the protection it gives the target. Remove the abort rule from the plan (or a copy of it) to export",
        ));
    }
    let scope = contexts.first().and_then(|c| c.scope);
    if contexts.iter().any(|c| c.scope != scope) {
        t.reasons.push(reason(
            None,
            "scope",
            "the plan mixes requests of an unopened import root with others; their variable scopes cannot be expressed in JMeter, where every variable is visible to every sampler",
        ));
    }
    if let Some(d) = &t.input.job.dataset {
        if scope.is_some() {
            t.reasons.push(reason(
                None,
                "scope",
                "requests of an unopened import root get no dataset row in Anvil; JMeter would give them one",
            ));
        }
        if let Some((r, c)) = d.rows.iter().enumerate().find_map(|(r, row)| row.iter().position(Option::is_none).map(|c| (r, c))) {
            t.reasons.push(reason(
                None,
                "dataset",
                format!(
                    "dataset row {} has no value for column '{}': Anvil then falls back to the variable's other definitions, JMeter's CSV Data Set would send an empty value",
                    r + 1,
                    d.columns[c]
                ),
            ));
        }
        if d.columns.iter().any(|c| c.contains(['\r', '\n'])) {
            t.reasons.push(reason(
                None,
                "dataset",
                "a dataset column name contains a line break, which JMeter's CSV Data Set splits across header lines",
            ));
        }
        if d.rows.iter().flatten().flatten().any(|v| v.contains(['\r', '\n'])) {
            t.reasons.push(reason(
                None,
                "dataset",
                "a dataset cell contains a line break, which JMeter's CSV Data Set does not read back as one value",
            ));
        }
        if !d.sensitive_columns.is_empty() && !t.opts.include_secrets {
            t.reasons.push(reason(
                None,
                "dataset_secret",
                format!(
                    "the dataset's columns {} are sensitive; their values would have to be written to the dataset file. Export with secrets (the explicit secret-export path) to write them",
                    d.sensitive_columns.join(", ")
                ),
            ));
        }
    }
    if plan.warmup_secs > 0 {
        t.note(format!(
            "Warmup: JMeter records the first {} s like the rest; importing the result file with this plan excludes them again.",
            plan.warmup_secs
        ));
    }
}

/// The resolver a step's fields are prepared with: the step's own layers
/// (secrets and credential variables replaced by markers, dynamic helpers
/// masked), then the per-iteration layers as a load worker adds them.
fn step_layers(t: &mut Translator<'_>, pos: usize, ctx: &ExecutionContext, per_run: &PerRun<'_>) -> Vec<VarLayer> {
    let mut layers = Vec::new();
    for (li, layer) in ctx.var_layers.iter().enumerate() {
        let mut vars = Vec::new();
        for (vi, e) in layer.vars.iter().enumerate() {
            let vault = ctx.secrets.variable_secret(li, vi);
            let credential = anvil_domain::credential_names::is_export_secret_name(&e.name, &ctx.redaction_names)
                && classify_template_value(&e.value, TemplateSyntax::Nunjucks) == TemplateKind::Literal;
            if e.secret || vault.is_some() || e.value == DEFERRED_SECRET_VALUE || credential {
                let key = match &vault {
                    Some(r) if e.literal => format!("vault:{}", r.id),
                    None if e.value != DEFERRED_SECRET_VALUE && (e.literal || !e.value.contains("{{")) => {
                        format!("var:{}:{}:{}", layer.label, e.name, hex::encode(Sha256::digest(e.value.as_bytes())))
                    }
                    _ => format!("var-entry:{pos}:{li}:{vi}"),
                };
                let idx = t.secrets.add(
                    key,
                    format!("var.{}", slug(&e.name)),
                    format!("variable '{}' ({})", e.name, layer.label),
                    SecretSource::VariableEntry { step: pos, layer: li, var: vi },
                );
                vars.push(VarEntry { name: e.name.clone(), value: t.markers.add(Mark::Secret(idx)), secret: false, literal: true });
            } else if e.literal {
                vars.push(e.clone());
            } else {
                vars.push(VarEntry { name: e.name.clone(), value: mask_helpers(&e.value, &mut t.markers), secret: false, literal: false });
            }
        }
        layers.push(VarLayer { label: layer.label.clone(), vars });
    }
    let stand_in = |name: &str, value: String| VarEntry { name: name.into(), value, secret: false, literal: true };
    let iteration = t.markers.add(Mark::Var(ITERATION_VAR.into()));
    let vu = t.markers.add(Mark::Vu);
    layers.push(VarLayer { label: "load".into(), vars: vec![stand_in("anvil.iteration", iteration), stand_in("anvil.vu", vu)] });
    if per_run.with_dataset {
        let vars = per_run
            .dataset_columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let var_name = format!("anvil_ds_{i}");
                let mark =
                    if per_run.dataset_sensitive.iter().any(|s| s == c) { Mark::SensitiveVar(var_name) } else { Mark::Var(var_name) };
                stand_in(c, t.markers.add(mark))
            })
            .collect();
        layers.push(VarLayer { label: "dataset".into(), vars });
    }
    if !per_run.extracted.is_empty() {
        let mut vars = Vec::new();
        for (name, sensitive, _, _) in &per_run.extracted {
            let var = t.extracted.var(name);
            let mark = if *sensitive { Mark::SensitiveVar(var) } else { Mark::Var(var) };
            vars.push(stand_in(name, t.markers.add(mark)));
        }
        layers.push(VarLayer { label: "iteration (extracted)".into(), vars });
    }
    layers
}

/// Recognized HTTP authentication schemes permitted as a delimited prefix in
/// an `Authorization` header (e.g. `Bearer {{token}}`).
fn is_recognized_auth_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "bearer"
            | "basic"
            | "digest"
            | "token"
            | "apikey"
            | "api-key"
            | "oauth"
            | "dpop"
            | "hoba"
            | "mutual"
            | "negotiate"
            | "scram-sha-256"
    )
}

/// Whether a resolved credential value needs a whole-value property: it holds
/// any non-whitespace literal material (except a recognized, space-delimited
/// HTTP auth scheme prefix when `allow_auth_scheme` is true, i.e. an
/// `Authorization` header). `Err` when that literal material is mixed with a
/// per-iteration value, which no constant property can hold.
fn needs_property(markers: &Markers, resolved: &str, allow_auth_scheme: bool) -> Result<bool, ()> {
    let parts = markers.split(resolved);
    let mut has_mark = false;
    let mut per_run = false;
    let mut non_ws_lit_count = 0usize;
    for p in &parts {
        match p {
            Part::Lit(l) => {
                if !l.trim().is_empty() {
                    non_ws_lit_count += 1;
                }
            }
            Part::Mark(i) => {
                has_mark = true;
                per_run |= !matches!(markers.list[*i], Mark::Secret(_));
            }
        }
    }
    if non_ws_lit_count == 0 {
        return Ok(false);
    }
    if allow_auth_scheme
        && has_mark
        && non_ws_lit_count == 1
        && let [Part::Lit(prefix), Part::Mark(_), rest @ ..] = parts.as_slice()
        && rest.iter().all(|p| match p {
            Part::Lit(l) => l.trim().is_empty(),
            Part::Mark(_) => true,
        })
    {
        let trimmed_start = prefix.trim_start();
        if let Some(scheme) = trimmed_start.strip_suffix(|c: char| c == ' ' || c == '\t') {
            let scheme = scheme.trim_end();
            if !scheme.is_empty() && !scheme.chars().any(char::is_whitespace) && is_recognized_auth_scheme(scheme) {
                return Ok(false);
            }
        }
    }
    if per_run { Err(()) } else { Ok(true) }
}

/// The marker text for a credential (a sensitive auth field).
#[allow(clippy::too_many_arguments)]
fn sensitive_value(
    t: &mut Translator<'_>,
    pos: usize,
    ctx: &ExecutionContext,
    resolver: &Resolver,
    request: &str,
    value: &SensitiveValue,
    field: &str,
    base: String,
) -> Result<String, Reason> {
    sensitive_value_with_expanded(t, pos, ctx, resolver, request, value, field, base).map(|(v, _)| v)
}

/// Like [`sensitive_value`], also returning the pre-collapse resolved template
/// string when a static template with literal credential material is collapsed
/// into a single secret property so callers can still validate locally known
/// fragments even when another reference in the template is a deferred vault
/// secret.
#[allow(clippy::too_many_arguments)]
fn sensitive_value_with_expanded(
    t: &mut Translator<'_>,
    pos: usize,
    ctx: &ExecutionContext,
    resolver: &Resolver,
    request: &str,
    value: &SensitiveValue,
    field: &str,
    base: String,
) -> Result<(String, Option<String>), Reason> {
    match value {
        SensitiveValue::Secret { secret } => {
            // Key explicit auth vault references by request scope so template
            // expansion in `resolve_secret` (matching `http_exec::resolve_auth`)
            // never aliases a literal vault-backed variable or another step's
            // variable scope.
            let key = format!(
                "vault_field:{pos}:{}:{field}:{}",
                ctx.request_id.map(|i| i.to_string()).unwrap_or_else(|| pos.to_string()),
                secret.id
            );
            let idx = t.secrets.add(
                key,
                base,
                format!("{field} of request '{request}' (vault secret '{}')", secret.label),
                SecretSource::Vault { step: pos, secret: secret.clone() },
            );
            Ok((t.markers.add(Mark::Secret(idx)), None))
        }
        SensitiveValue::Template { value } => {
            let masked = mask_helpers(value, &mut t.markers);
            let out = resolver.resolve(&masked, field).map_err(|_| {
                reason(Some(request), "does_not_prepare", format!("could not resolve {field}; check the vault and active variables"))
            })?;
            match needs_property(&t.markers, &out, false) {
                Ok(false) => Ok((out, None)),
                Ok(true) => {
                    let key = format!("field:{pos}:{}:{field}", ctx.request_id.map(|i| i.to_string()).unwrap_or_else(|| pos.to_string()));
                    let idx = t.secrets.add(
                        key,
                        base,
                        format!("{field} of request '{request}'"),
                        SecretSource::Template { step: pos, template: value.clone() },
                    );
                    Ok((t.markers.add(Mark::Secret(idx)), Some(out)))
                }
                Err(()) => Err(reason(
                    Some(request),
                    "secret_mixed",
                    format!("{field} mixes literal credential text with a per-iteration value; JMeter cannot keep the literal part secret"),
                )),
            }
        }
    }
}

/// A credential-named or sensitive header, query or form field whose value
/// holds literal material becomes a whole-value property: the replacement
/// value (a marker), or `None` to keep the field as it is.
#[allow(clippy::too_many_arguments)]
fn credential_field(
    t: &mut Translator<'_>,
    pos: usize,
    ctx: &ExecutionContext,
    layers: &[VarLayer],
    request: &str,
    kind: &str,
    index: usize,
    name: &str,
    masked_value: &str,
    original_value: &str,
    sensitive: bool,
) -> Result<Option<String>, Reason> {
    let Ok(resolved_name) = Resolver::new(layers.to_vec(), None).resolve(name.trim(), kind) else {
        return Err(reason(
            Some(request),
            "does_not_prepare",
            format!("could not resolve a {kind} name; check the vault and active variables"),
        ));
    };
    let name_is_dynamic = t.markers.has_marks(&resolved_name);
    if !(sensitive || name_is_dynamic || anvil_domain::credential_names::is_export_secret_name(&resolved_name, &ctx.redaction_names)) {
        return Ok(None);
    }
    let allow_auth_scheme = !name_is_dynamic && kind == "header" && resolved_name.eq_ignore_ascii_case("authorization");
    let display_name = if name_is_dynamic { name.trim() } else { resolved_name.as_str() };
    let Ok(out) = Resolver::new(layers.to_vec(), None).resolve(masked_value, kind) else {
        let label = if name_is_dynamic { format!("a {kind} field") } else { format!("the {kind} '{display_name}'") };
        return Err(reason(Some(request), "does_not_prepare", format!("could not resolve {label}; check the vault and active variables")));
    };
    match needs_property(&t.markers, &out, allow_auth_scheme) {
        Ok(false) => Ok(None),
        Ok(true) => {
            // The step and field position too: repeated requests in a chain
            // see different extracted variables, and two fields of one name
            // hold two values.
            let key = format!(
                "field:{pos}:{}:{kind}:{index}:{display_name}",
                ctx.request_id.map(|i| i.to_string()).unwrap_or_else(|| pos.to_string())
            );
            let idx = t.secrets.add(
                key,
                format!("{kind}.{}.{}", slug(request), slug(display_name)),
                format!("{kind} '{display_name}' of request '{request}'"),
                SecretSource::Template { step: pos, template: original_value.to_string() },
            );
            Ok(Some(t.markers.add(Mark::Secret(idx))))
        }
        Err(()) => Err(reason(
            Some(request),
            "secret_mixed",
            format!(
                "the {kind} '{display_name}' mixes literal credential text with a per-iteration value; JMeter cannot keep the literal part secret"
            ),
        )),
    }
}

/// Translate one step, or every reason it cannot be.
fn translate_step(
    t: &mut Translator<'_>,
    pos: usize,
    ctx: &ExecutionContext,
    name: &str,
    label: String,
    per_run: &PerRun<'_>,
) -> Result<StepSpec, Vec<Reason>> {
    let rq = Some(name);
    let mut rs: Vec<Reason> = Vec::new();
    let settings = anvil_engine::settings::resolve(&ctx.settings_layers);
    match settings.http_version {
        HttpVersionPolicy::Auto | HttpVersionPolicy::Http1Only => {}
        other => rs.push(reason(
            rq,
            "http_version",
            format!("the request's HTTP version policy is {other:?}; JMeter's HttpClient 4 sampler speaks HTTP/1.1 only"),
        )),
    }
    if settings.proxy_profile_id.is_some() {
        rs.push(reason(rq, "proxy", "the request goes through a proxy profile; its routing (NO_PROXY, HTTPS, SOCKS5, HBONE proxies, proxy TLS) has no faithful per-sampler JMeter equivalent"));
    }
    if !settings.dns_overrides.is_empty()
        || !matches!(settings.resolver, ResolverMode::System)
        || settings.ip_preference != IpPreference::System
    {
        rs.push(reason(rq, "dns", "the request uses DNS overrides, a custom resolver or an IP-family preference, which JMeter's HTTP sampler does not apply per request"));
    }
    if settings.retries.max_retries > 0 {
        rs.push(reason(rq, "retries", "the request retries automatically; JMeter's retry setting is a global HttpClient property without Anvil's never-replay-a-possibly-processed-request rule"));
    }
    if ctx.spec.proxy_protocol.is_some() {
        rs.push(reason(rq, "proxy_protocol", "the request writes a PROXY protocol header, which JMeter cannot send"));
    }
    match &ctx.spec.body {
        Body::None | Body::Raw { .. } | Body::Json { .. } | Body::Xml { .. } | Body::FormUrlEncoded { .. } => {}
        Body::GraphQl { .. } | Body::Soap { .. } => rs.push(reason(
            rq,
            "body",
            "Anvil judges a GraphQL or SOAP request's outcome from the response body (GraphQL errors, SOAP faults); JMeter's HTTP sampler judges by the status code, so the two would count different successes",
        )),
        Body::Multipart { .. } | Body::Binary { .. } => rs.push(reason(
            rq,
            "body",
            "the body uses stored or linked files; the export writes no attachment out of Anvil's encrypted storage",
        )),
    }
    let layers = step_layers(t, pos, ctx, per_run);
    let fresh_resolver = || Resolver::new(layers.clone(), None);
    let mut basic_user: Option<(String, bool)> = None;
    let mut basic_user_masked: Option<String> = None;
    let mut basic_user_rs: Vec<Reason> = Vec::new();
    let (_, auth) = ctx.effective_auth();
    match &auth {
        AuthConfig::None | AuthConfig::Inherit | AuthConfig::Bearer { .. } | AuthConfig::ApiKey { .. } => {}
        AuthConfig::Basic { username, .. } => {
            let masked_user = mask_helpers(username, &mut t.markers);
            let user = match fresh_resolver().resolve(&masked_user, "auth.username") {
                Ok(u) => u,
                Err(_) => {
                    basic_user_rs.push(reason(
                        rq,
                        "does_not_prepare",
                        "could not resolve auth.username; check the vault and active variables",
                    ));
                    String::new()
                }
            };
            basic_user_masked = Some(masked_user);
            // Validate all locally verifiable Basic username fragments (literals,
            // dataset cells, and runtime substitution safety) before any early
            // step return so Basic auth refusals are reported alongside early
            // refusals (e.g. proxy or body), while keeping them separate from
            // `rs` until after the early-return gate so an invalid Basic
            // username alone does not suppress later refusals (e.g. redirects).
            let mut has_colon = false;
            let mut non_ascii = false;
            let mut unverifiable = false;
            let mut has_secret_mark = false;
            for part in t.markers.split(&user) {
                match part {
                    Part::Lit(lit) => {
                        has_colon |= lit.contains(':');
                        non_ascii |= !lit.is_ascii();
                    }
                    Part::Mark(mi) => match &t.markers.list[mi] {
                        Mark::Vu => {}
                        Mark::Var(v) if v == ITERATION_VAR => {}
                        Mark::Helper(expr) if expr == "${__UUID()}" || expr.starts_with("${__time(") || expr.starts_with("${__Random(") => {
                        }
                        Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => {
                            if let Some(col_idx) = v.strip_prefix("anvil_ds_").and_then(|n| n.parse::<usize>().ok())
                                && let Some(ds) = t.input.job.dataset.as_ref()
                            {
                                for cell in ds.rows.iter().filter_map(|row| row.get(col_idx).and_then(|c| c.as_deref())) {
                                    has_colon |= cell.contains(':');
                                    non_ascii |= !cell.is_ascii();
                                }
                            }
                        }
                        Mark::Secret(_) => has_secret_mark = true,
                        _ => unverifiable = true,
                    },
                }
            }
            if has_colon {
                basic_user_rs.push(reason(rq, "auth", "the Basic auth user name contains ':', which Anvil refuses on every send"));
            }
            if non_ascii {
                basic_user_rs.push(reason(
                    rq,
                    "auth",
                    "the Basic auth user name is not ASCII; JMeter's HttpClient encodes Basic credentials as ASCII",
                ));
            }
            if unverifiable {
                basic_user_rs.push(reason(
                    rq,
                    "auth",
                    "the Basic auth user name substitutes a runtime value whose colon-free ASCII validity cannot be established at export",
                ));
            }
            basic_user = Some((user, has_secret_mark));
        }
        other => rs.push(reason(
            rq,
            "auth",
            format!(
                "the request's auth ({}) is generated or acquired per send by Anvil (signatures, tokens, proofs); JMeter's core elements cannot do that without scripts",
                auth_kind(other)
            ),
        )),
    }
    if !rs.is_empty() {
        rs.extend(basic_user_rs);
        return Err(rs);
    }
    rs.extend(basic_user_rs);

    // The step's own fields, with dynamic helpers masked and credential
    // fields with literal material replaced by property markers. Share one
    // `prepare_resolver` across replaced credential fields, `prepare_http`, and
    // auth so the exporter enforces the exact same 16,384-reference budget as
    // native HTTP execution.
    let prepare_resolver = fresh_resolver();
    let mut spec = ctx.spec.clone();
    spec.method = mask_helpers(&spec.method, &mut t.markers);
    spec.url = mask_helpers(strip_literal_url_fragment(&spec.url), &mut t.markers);
    for (i, p) in spec.params.iter_mut().enumerate().filter(|(_, p)| p.enabled) {
        let original = p.value.clone();
        p.name = mask_helpers(&p.name, &mut t.markers);
        p.value = mask_helpers(&p.value, &mut t.markers);
        match credential_field(t, pos, ctx, &layers, name, "query", i, &p.name, &p.value, &original, p.sensitive) {
            Ok(Some(m)) => {
                if prepare_resolver.resolve(&p.value, "query").is_err() {
                    rs.push(reason(
                        rq,
                        "does_not_prepare",
                        "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
                    ));
                }
                p.value = m;
            }
            Ok(None) => {}
            Err(r) => {
                p.value.clear();
                rs.push(r);
            }
        }
    }
    let auth_overridden_header: Option<String> = match &auth {
        AuthConfig::Basic { .. } | AuthConfig::Bearer { .. } => Some("authorization".into()),
        AuthConfig::ApiKey { name: key, location: KeyLocation::Header, .. } => fresh_resolver()
            .resolve(&mask_helpers(key, &mut t.markers), "auth.name")
            .ok()
            .filter(|k| !k.trim().is_empty() && !t.markers.has_marks(k)),
        AuthConfig::ApiKey { location: KeyLocation::Cookie, .. } => Some("cookie".into()),
        _ => None,
    };
    let is_form = anvil_engine::prepare::is_form_media_type;
    let mut form_text = matches!(&spec.body, Body::Raw { content_type: Some(c), .. } if is_form(c));
    for (i, h) in spec.headers.iter_mut().enumerate().filter(|(_, h)| h.enabled) {
        let original = h.value.clone();
        h.name = mask_helpers(&h.name, &mut t.markers);
        h.value = mask_helpers(&h.value, &mut t.markers);
        // Read before a sensitive value becomes a marker.
        let resolved = |s: &str| fresh_resolver().resolve(s, "header").unwrap_or_default();
        form_text |= resolved(h.name.trim()).eq_ignore_ascii_case("content-type") && is_form(&resolved(&h.value));
        let overridden_auth = auth_overridden_header
            .as_deref()
            .is_some_and(|overridden| fresh_resolver().resolve(h.name.trim(), "header").is_ok_and(|n| n.eq_ignore_ascii_case(overridden)));
        if overridden_auth {
            // Auth replaces this header and both `verify_native_preparation` and
            // `SecretWalker` validate the unmodified `ctx.spec.headers[i].value`,
            // so clear the marker-substituted copy to avoid false 15-byte marker
            // overflow during `prepare_http`.
            h.value.clear();
        } else {
            match credential_field(t, pos, ctx, &layers, name, "header", i, &h.name, &h.value, &original, h.sensitive) {
                Ok(Some(m)) => {
                    if prepare_resolver.resolve(&h.value, "header").is_err() {
                        rs.push(reason(
                            rq,
                            "does_not_prepare",
                            "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
                        ));
                    }
                    h.value = m;
                }
                Ok(None) => {}
                Err(r) => {
                    h.value.clear();
                    rs.push(r);
                }
            }
        }
    }
    match &mut spec.body {
        Body::Raw { text, .. } | Body::Json { text } | Body::Xml { text } => *text = mask_helpers(text, &mut t.markers),
        Body::FormUrlEncoded { fields } => {
            for (i, f) in fields.iter_mut().enumerate().filter(|(_, f)| f.enabled) {
                let original = f.value.clone();
                f.name = mask_helpers(&f.name, &mut t.markers);
                f.value = mask_helpers(&f.value, &mut t.markers);
                match credential_field(t, pos, ctx, &layers, name, "form", i, &f.name, &f.value, &original, f.sensitive) {
                    Ok(Some(m)) => {
                        if prepare_resolver.resolve(&f.value, "form").is_err() {
                            rs.push(reason(
                                rq,
                                "does_not_prepare",
                                "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
                            ));
                        }
                        f.value = m;
                    }
                    Ok(None) => {}
                    Err(r) => {
                        f.value.clear();
                        rs.push(r);
                    }
                }
            }
        }
        _ => {}
    }
    let schemes = anvil_load::protocol::send_schemes(Protocol::Http);
    // Defer `max_request_body_bytes` until after preparation so 15-byte marker
    // stand-ins neither cause false rejections on shorter runtime values nor
    // mask larger secrets; static and marked bodies are checked against the
    // real limit below.
    let mut prepare_settings = settings.clone();
    prepare_settings.limits.max_request_body_bytes = u64::MAX;
    let prepared = match anvil_engine::prepare::prepare_http(&spec, &prepare_resolver, &*ctx.attachments, &prepare_settings, true, schemes)
    {
        Ok(p) => p,
        Err(_) => {
            rs.push(reason(
                rq,
                "does_not_prepare",
                "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
            ));
            return Err(rs);
        }
    };
    let target = &prepared.target;
    if target.host.to_ascii_uppercase().contains(MARK) || target.authority.to_ascii_uppercase().contains(MARK) {
        rs.push(reason(
            rq,
            "url",
            "a per-iteration value or a secret is part of the URL's host; Anvil's load preflight refuses such a plan too",
        ));
        return Err(rs);
    }
    if !anvil_transport::destination::permitted_literal(&target.host) {
        rs.push(reason(
            rq,
            "destination_policy",
            format!(
                "the target host '{}' is an unspecified, multicast, or reserved IP literal that Anvil's destination policy refuses; JMeter does not enforce Anvil's destination network-zone checks",
                target.host
            ),
        ));
    }
    t.note("Destination policy: Anvil checks resolved IP addresses against its destination network-zone policy before connecting; JMeter uses the JVM's own DNS resolution without Anvil's destination-zone checks.");

    // ---- TLS (LOAD-012) ----
    let profile = settings.tls_profile_id.and_then(|id| ctx.tls_profiles.iter().find(|p| p.id == id));
    // Whether an https connection would behave as in Anvil: verification
    // off (JMeter never verifies), nothing JMeter cannot set, HTTP/1.1.
    let https_like_jmeter = profile.is_some_and(|p| {
        !p.verify
            && p.client_identity.is_none()
            && p.min_version != TlsMinVersion::Tls13
            && p.server_name_override.is_none()
            && p.server_spiffe.is_none()
    }) && settings.http_version == HttpVersionPolicy::Http1Only;
    if target.scheme == "https" {
        match profile {
            Some(p) if !p.verify => {
                if p.client_identity.is_some() {
                    rs.push(reason(rq, "tls_setting", format!("the TLS profile '{}' presents a client certificate; JMeter takes a client keystore only as a JVM-wide setting, not per request", p.name)));
                }
                if p.min_version == TlsMinVersion::Tls13 {
                    rs.push(reason(rq, "tls_setting", format!("the TLS profile '{}' requires TLS 1.3; JMeter negotiates with the JVM's default protocol versions", p.name)));
                }
                if p.server_name_override.is_some() || p.server_spiffe.is_some() {
                    rs.push(reason(rq, "tls_setting", format!("the TLS profile '{}' overrides the server name or expects a SPIFFE identity, which JMeter cannot set", p.name)));
                }
                t.note(format!(
                    "TLS: the TLS profile '{}' turns certificate verification off, and JMeter's HTTP sampler never verifies certificates, so both accept any server certificate; the connection stays encrypted. JMeter negotiates with the JVM's default TLS versions (1.2 and 1.3).",
                    p.name
                ));
                t.map("TLS profile with verification off", "JMeter's default HTTPS handling (no certificate verification)");
            }
            _ => rs.push(reason(
                rq,
                "strict_tls",
                "Anvil verifies this https request's server certificate and host name; JMeter's HTTP samplers accept any certificate, trusted or not, so a JMeter run would silently accept an untrusted certificate. Load test it with Anvil's native engine, or (only for a test system whose certificate you deliberately do not verify) select a TLS profile with verification turned off",
            )),
        }
        if settings.http_version == HttpVersionPolicy::Auto {
            rs.push(reason(
                rq,
                "http_version",
                "over https Anvil negotiates HTTP/2 or HTTP/1.1 by ALPN; JMeter's HttpClient 4 sampler sends HTTP/1.1 only. Set the request's HTTP version to HTTP/1.1 only to export it",
            ));
        }
    }

    // ---- method and body ----
    let method = prepared.method.clone();
    if t.markers.has_marks(&method) {
        rs.push(reason(rq, "method", "the method comes from a per-iteration value"));
    } else if !METHODS.contains(&method.as_str()) {
        rs.push(reason(rq, "method", format!("JMeter's HTTP sampler does not send the method {method}")));
    }
    let body = if prepared.body.is_empty() {
        None
    } else {
        match String::from_utf8(prepared.body.to_vec()) {
            Ok(text) => {
                if !BODY_METHODS.contains(&method.as_str()) {
                    rs.push(reason(
                        rq,
                        "body",
                        format!(
                            "the request sends a body with {method}; the exported sampler sends a body only with POST, PUT, PATCH or DELETE"
                        ),
                    ));
                }
                let encoded = matches!(spec.body, Body::FormUrlEncoded { .. });
                Some(Tmpl(vec![(text, encoded)]))
            }
            Err(_) => {
                rs.push(reason(rq, "body", "the body is not UTF-8 text"));
                None
            }
        }
    };
    let marked_body = body.as_ref().is_some_and(|b| b.0.iter().any(|(s, _)| t.markers.has_marks(s)));
    if !marked_body {
        if prepared.body.len() as u64 > settings.limits.max_request_body_bytes {
            rs.push(reason(
                rq,
                "does_not_prepare",
                format!(
                    "the request body is {} bytes, above Anvil's local limit of {} bytes",
                    prepared.body.len(),
                    settings.limits.max_request_body_bytes
                ),
            ));
        }
    } else if let Some(b) = &body {
        let status_only_vars: BTreeSet<String> =
            per_run.extracted.iter().filter(|(_, _, status_only, _)| *status_only).map(|(n, _, _, _)| t.extracted.var(n)).collect();
        t.body_size_checks.push((name.to_string(), b.clone(), settings.limits.max_request_body_bytes, status_only_vars));
    }
    let linted = matches!(ctx.spec.body, Body::Json { .. } | Body::Xml { .. }) && ctx.spec.lint_policy != LintSendPolicy::Off;
    if linted && ctx.spec.lint_policy == LintSendPolicy::Block && marked_body {
        // Anvil lints the body after each iteration's values are filled in
        // and does not send it when that fails; JMeter cannot lint.
        rs.push(reason(
            rq,
            "lint",
            "the JSON or XML body takes per-iteration values or secrets, and the request's lint policy blocks a body that fails lint: Anvil checks every iteration's body and does not send an invalid one, JMeter would send it. Set the request's lint policy to warn or off to export it",
        ));
    } else if let Some(msg) = &prepared.lint_bypassed
        && ctx.spec.lint_policy == LintSendPolicy::Block
    {
        rs.push(reason(
            rq,
            "lint",
            format!("the body fails Anvil's lint ({msg}) and the request's lint policy blocks it, so Anvil never sends it"),
        ));
    }

    // Form text follows the rule of the URL's own query below: literal
    // material under a credential name is never copied into the test plan.
    // One refusal is enough for a request.
    let form_text = body.iter().filter(|_| form_text && matches!(spec.body, Body::Raw { .. })).flat_map(|b| &b.0);
    let credential = form_text.flat_map(|(text, _)| text.split('&')).find_map(|pair| {
        // Decoding can take the start of a marker into an escape before it.
        let dynamic = t.markers.has_marks(pair.split('=').next().unwrap_or(""));
        let (n, value) = anvil_engine::prepare::form_text_pairs(pair, |n| {
            dynamic || t.markers.has_marks(n) || anvil_domain::credential_names::is_export_secret_name(n, &ctx.redaction_names)
        })
        .next()?;
        let literal = t.markers.split(value).iter().any(|p| matches!(p, Part::Lit(l) if !percent_decode(l).trim().is_empty()));
        literal.then(|| if dynamic || t.markers.has_marks(&n) { "a dynamic name".to_string() } else { format!("the credential '{n}'") })
    });
    if let Some(what) = credential {
        rs.push(reason(
            rq,
            "body_credential",
            format!(
                "the body's form text holds a literal value for {what}; the export would copy it into the test plan. Make the body form fields, or the value a secret variable, so that it becomes a JMeter property"
            ),
        ));
    }

    // ---- URL ----
    let Ok(resolved_url) = fresh_resolver().resolve(&spec.url, "url") else {
        rs.push(reason(
            rq,
            "does_not_prepare",
            "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
        ));
        return Err(rs);
    };
    let base_query = anvil_engine::prepare::parse_target(&resolved_url, schemes, &mut Vec::new()).map(|b| b.query.len()).unwrap_or(0);
    // JMeter 5.6.3's HttpClient 4 sampler rewrites direct request paths via
    // `URIUtils.rewriteURI` with `DROP_FRAGMENT_AND_NORMALIZE`, collapsing
    // empty segments (`//`) that Anvil sends verbatim (while preserving `.`
    // and `..` segments on direct requests). Validate static paths, every
    // rendered dataset row, and any secret/dynamic path segments whose runtime
    // shape could produce a rewritten path.
    if target.port == 0 {
        rs.push(reason(
            rq,
            "url_port",
            "the request URL targets port 0; JMeter interprets port 0 as the scheme's default port (80 or 443) and would send traffic to a different port",
        ));
    }
    if path_has_httpclient4_rewrite(&target.path) {
        rs.push(reason(
            rq,
            "url_path",
            "the request URL path contains a query ('?') or fragment ('#') delimiter (which Anvil parses before sending) or an empty ('//') segment (which Anvil sends verbatim whereas JMeter's HttpClient 4 sampler collapses)",
        ));
    } else if t.markers.has_marks(&target.path) {
        let parts = t.markers.split(&target.path);
        let mut has_unverifiable = false;
        let mut has_secret_mark = false;
        let mut has_dataset_mark = false;
        for part in &parts {
            if let Part::Mark(mi) = part {
                match &t.markers.list[*mi] {
                    Mark::Vu => {}
                    Mark::Var(v) if v == ITERATION_VAR => {}
                    Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => has_dataset_mark = true,
                    Mark::Helper(expr) if expr == "${__UUID()}" || expr.starts_with("${__time(") || expr.starts_with("${__Random(") => {}
                    Mark::Secret(_) => has_secret_mark = true,
                    // Already refused as `dynamic_helper` below; do not also report a redundant `url_path` reason.
                    Mark::Unsupported { .. } => {}
                    _ => has_unverifiable = true,
                }
            }
        }
        if has_unverifiable {
            rs.push(reason(
                rq,
                "url_path",
                "the request URL path substitutes a runtime value whose shape cannot be verified against query ('?') or fragment ('#') delimiters (which Anvil parses before sending) or empty ('//') segments that JMeter's HttpClient 4 sampler collapses",
            ));
        } else if has_secret_mark {
            t.path_secret_checks.push((name.to_string(), target.path.clone()));
        } else if has_dataset_mark
            && let Some(d) = t.input.job.dataset.as_ref()
            && d.rows.iter().any(|row| {
                let mut rendered = String::new();
                for part in &parts {
                    match part {
                        Part::Lit(s) => rendered.push_str(s),
                        Part::Mark(mi) => match &t.markers.list[*mi] {
                            Mark::Var(v) | Mark::SensitiveVar(v) if v.starts_with("anvil_ds_") => {
                                if let Some(ci) = v.strip_prefix("anvil_ds_").and_then(|n| n.parse::<usize>().ok())
                                    && let Some(Some(cell)) = row.get(ci)
                                {
                                    rendered.push_str(cell);
                                }
                            }
                            _ => rendered.push('1'),
                        },
                    }
                }
                path_has_httpclient4_rewrite(&rendered)
            })
        {
            rs.push(reason(
                rq,
                "url_path",
                "a dataset row introduces a query ('?') or fragment ('#') delimiter (which Anvil parses before sending) or produces an empty ('//') segment in the request URL path (which Anvil sends verbatim whereas JMeter's HttpClient 4 sampler collapses)",
            ));
        }
    }
    let mut path = Tmpl::raw(target.path.clone());
    let mut has_query = false;
    if !target.query.is_empty() {
        has_query = true;
        let split = base_query.min(target.query.len());
        path.push(format!("?{}", &target.query[..split]), false);
        path.push(&target.query[split..], true);
    }
    // Credentials written into the URL's own query (not as query
    // parameters) follow the same rule as fields: literal material is never
    // copied into the test plan. A dynamic query name paired with a literal
    // value is refused conservatively because it may resolve to a credential
    // name at runtime.
    for pair in target.query[..base_query.min(target.query.len())].split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let qname = percent_decode(raw_name);
        let name_is_dynamic = t.markers.has_marks(raw_name) || t.markers.has_marks(&qname);
        if (name_is_dynamic || anvil_domain::credential_names::is_export_secret_name(&qname, &ctx.redaction_names))
            && needs_property(&t.markers, value, false) != Ok(false)
        {
            let msg = if name_is_dynamic {
                "the URL's query pairs a dynamic parameter name with a literal value; if that name resolves to a credential parameter, the export would copy the value into the test plan. Move it to the request's query parameters so the literal value becomes a JMeter property".to_string()
            } else {
                format!(
                    "the URL's query holds a value for the credential '{}'; the export would copy it into the test plan. Move it to the request's query parameters or an API key auth, where it becomes a JMeter property",
                    qname
                )
            };
            rs.push(reason(rq, "url_credential", msg));
        }
    }
    if t.markers.has_marks(&target.path) || t.markers.has_marks(&target.query[..base_query.min(target.query.len())]) {
        t.note("A per-iteration value in the URL path or in the URL's own query is inserted as it is by JMeter; Anvil percent-encodes the characters a request target cannot carry (space, quotes, braces, non-ASCII).");
    }

    // ---- headers and auth ----
    let mut headers: Vec<(String, Tmpl)> = Vec::new();
    for (n, v) in &prepared.headers {
        if t.markers.has_marks(n) {
            rs.push(reason(rq, "header", "a header name comes from a per-iteration value or a secret"));
            continue;
        }
        headers.push((n.clone(), Tmpl::raw(v.clone())));
    }
    // Accept-Encoding: JMeter 5.6.3 (HttpClient 4) decodes gzip, deflate and
    // Brotli. Anvil's inferred header also offers zstd, which JMeter would
    // receive and could not decode; the inferred header is sent without it.
    // An explicit header JMeter cannot honour the same way is refused.
    let explicit_ae = spec
        .headers
        .iter()
        .filter(|h| h.enabled)
        .any(|h| fresh_resolver().resolve(h.name.trim(), "header").is_ok_and(|n| n.trim().eq_ignore_ascii_case("accept-encoding")));
    if !settings.decompress {
        rs.push(reason(
            rq,
            "accept_encoding",
            "automatic decompression is off: Anvil keeps compressed responses encoded, whereas JMeter's HttpClient 4 sampler automatically decompresses gzip, deflate and br responses even without an explicit Accept-Encoding header. Turn automatic decompression on to export it",
        ));
    }
    let mut noted_inferred_ae = false;
    for (_, v) in headers.iter_mut().filter(|(n, _)| n.eq_ignore_ascii_case("accept-encoding")) {
        let text = v.0.iter().map(|(s, _)| s.as_str()).collect::<String>();
        if !explicit_ae {
            *v = Tmpl::raw("gzip, deflate, br");
            if !noted_inferred_ae {
                t.note("Accept-Encoding: Anvil's inferred header offers gzip, deflate, br and zstd; JMeter 5.6.3 cannot decode zstd, so the test plan offers gzip, deflate and br.");
                noted_inferred_ae = true;
            }
        } else if t.markers.has_marks(&text) {
            rs.push(reason(rq, "accept_encoding", "the Accept-Encoding header comes from a per-iteration value or a secret"));
        } else {
            let codings: Vec<String> =
                text.split(',').map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase()).filter(|c| !c.is_empty()).collect();
            if let Some(c) = codings.iter().find(|c| !matches!(c.as_str(), "gzip" | "x-gzip" | "deflate" | "br" | "identity")) {
                rs.push(reason(
                    rq,
                    "accept_encoding",
                    format!("the Accept-Encoding header offers '{c}', which JMeter 5.6.3 cannot decode (it decodes gzip, deflate and br)"),
                ));
            }
        }
    }
    let mut overwritten_headers: Vec<String> = Vec::new();
    let take_overwritten = |headers: &mut Vec<(String, Tmpl)>, name: &str, out: &mut Vec<String>| {
        headers.retain(|(h, _)| !h.eq_ignore_ascii_case(name));
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(name)) {
            out.push(name.to_string());
        }
    };
    let request_slug = slug(name);
    let mut basic = None;
    let mut credential_headers = false;
    let mut encoded_query_value = false;
    let mut auth_header_override: Option<(String, Option<String>)> = None;
    match &auth {
        AuthConfig::Basic { password, .. } => {
            let (user, has_secret_mark) = basic_user.take().unwrap_or_default();
            if let Some(masked_user) = basic_user_masked.take()
                && prepare_resolver.resolve(&masked_user, "auth.username").is_err()
                && !rs.iter().any(|r| r.code == "does_not_prepare")
            {
                rs.push(reason(rq, "does_not_prepare", "could not resolve auth.username; check the vault and active variables"));
            }
            if has_secret_mark {
                t.basic_user_checks.push((name.to_string(), user.clone()));
            }
            match sensitive_value(t, pos, ctx, &prepare_resolver, name, password, "auth.password", format!("auth.{request_slug}.password"))
            {
                Ok(pass) => {
                    let host = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
                    let default = (target.scheme == "https" && target.port == 443) || (target.scheme == "http" && target.port == 80);
                    let url = if default {
                        format!("{}://{host}/", target.scheme)
                    } else {
                        format!("{}://{host}:{}/", target.scheme, target.port)
                    };
                    take_overwritten(&mut headers, "authorization", &mut overwritten_headers);
                    basic = Some((url, Tmpl::raw(user), Tmpl::raw(pass)));
                    t.map("Basic auth", "HTTP Authorization Manager (Basic, preemptive), scoped to the sampler and its origin");
                    t.note("Basic auth: JMeter's HttpClient encodes the user name and password as ASCII; Anvil encodes them as UTF-8 (identical for ASCII values).");
                }
                Err(r) => rs.push(r),
            }
        }
        AuthConfig::Bearer { token, prefix } => {
            match sensitive_value_with_expanded(
                t,
                pos,
                ctx,
                &prepare_resolver,
                name,
                token,
                "auth.token",
                format!("auth.{request_slug}.token"),
            ) {
                Ok((tok, expanded)) => {
                    let v = if prefix.is_empty() {
                        tok
                    } else if !prefix.chars().any(char::is_whitespace) && is_recognized_auth_scheme(prefix) {
                        format!("{prefix} {tok}")
                    } else {
                        let key = format!("field:{}:auth.prefix", ctx.request_id.map(|i| i.to_string()).unwrap_or_else(|| pos.to_string()));
                        let idx = t.secrets.add(
                            key,
                            format!("auth.{request_slug}.prefix"),
                            format!("auth.prefix of request '{name}'"),
                            SecretSource::Literal(prefix.clone()),
                        );
                        format!("{} {tok}", t.markers.add(Mark::Secret(idx)))
                    };
                    let expanded_check = expanded.map(|exp| if prefix.is_empty() { exp } else { format!("{prefix} {exp}") });
                    auth_header_override = Some(("Authorization".to_string(), expanded_check));
                    take_overwritten(&mut headers, "authorization", &mut overwritten_headers);
                    headers.push(("Authorization".to_string(), Tmpl::raw(v)));
                    credential_headers = true;
                    t.map("Bearer auth", "Authorization header in the sampler's HTTP Header Manager");
                }
                Err(r) => rs.push(r),
            }
        }
        AuthConfig::ApiKey { name: key, value, location } => {
            let key = match prepare_resolver.resolve(&mask_helpers(key, &mut t.markers), "auth.name") {
                Ok(key) => {
                    if key.trim().is_empty() || t.markers.has_marks(&key) {
                        rs.push(reason(rq, "auth", "the API key name is empty or comes from a per-iteration value or a secret"));
                    } else if matches!(location, KeyLocation::Header) {
                        if http::HeaderName::from_bytes(key.as_bytes()).is_err() {
                            rs.push(reason(rq, "auth", format!("the API key header name '{key}' is not a valid HTTP header name")));
                        } else if key.eq_ignore_ascii_case("accept-encoding") {
                            rs.push(reason(
                                rq,
                                "accept_encoding",
                                "the Accept-Encoding header comes from a per-iteration value or a secret",
                            ));
                        }
                    }
                    key
                }
                Err(_) => {
                    rs.push(reason(rq, "does_not_prepare", "could not resolve auth.name; check the vault and active variables"));
                    String::new()
                }
            };
            match sensitive_value_with_expanded(
                t,
                pos,
                ctx,
                &prepare_resolver,
                name,
                value,
                "auth.api_key",
                format!("auth.{request_slug}.api_key"),
            ) {
                Ok((v, expanded)) => match location {
                    KeyLocation::Header => {
                        auth_header_override = Some((key.clone(), expanded));
                        take_overwritten(&mut headers, &key, &mut overwritten_headers);
                        headers.push((key.clone(), Tmpl::raw(v)));
                        credential_headers = true;
                        t.map("API key in a header", "header in the sampler's HTTP Header Manager");
                    }
                    KeyLocation::Query => {
                        path.push(
                            format!("{}{}=", if has_query { "&" } else { "?" }, anvil_engine::prepare::encode_component(&key)),
                            false,
                        );
                        path.push(v, true);
                        encoded_query_value = true;
                        t.map("API key in the query", "query parameter in the sampler's path (value through ${__urlencode()})");
                    }
                    KeyLocation::Cookie => {
                        if headers.iter().any(|(h, _)| h.eq_ignore_ascii_case("cookie")) {
                            rs.push(reason(rq, "auth", "a cookie API key would be merged into the request's own Cookie header, which the export does not reproduce"));
                        }
                        if !key.trim().is_empty() && !t.markers.has_marks(&key) {
                            if let Err(err) = anvil_auth::validate_cookie_name(&key) {
                                rs.push(reason(rq, "auth", err.to_string()));
                            }
                            let parts = t.markers.split(&v);
                            let non_secret_mark =
                                parts.iter().any(|p| matches!(p, Part::Mark(mi) if !matches!(t.markers.list[*mi], Mark::Secret(_))));
                            if non_secret_mark {
                                rs.push(reason(
                                    rq,
                                    "auth",
                                    format!(
                                        "the cookie API key '{key}' uses a dynamic value whose RFC 6265 cookie-octet validity cannot be verified at export"
                                    ),
                                ));
                            } else if !t.markers.has_marks(&v) {
                                if let Err(err) = anvil_auth::validate_cookie_value(&key, &v) {
                                    rs.push(reason(rq, "auth", err.to_string()));
                                }
                            } else if let [Part::Mark(mi)] = parts.as_slice()
                                && let Mark::Secret(idx) = t.markers.list[*mi]
                            {
                                t.cookie_secret_checks.push((name.to_string(), key.clone(), idx));
                            } else {
                                rs.push(reason(
                                    rq,
                                    "auth",
                                    format!(
                                        "the cookie API key '{key}' combines multiple parts whose RFC 6265 cookie-octet validity cannot be verified at export"
                                    ),
                                ));
                            }
                        }
                        take_overwritten(&mut headers, "Cookie", &mut overwritten_headers);
                        headers.push(("Cookie".to_string(), Tmpl::raw(format!("{key}={v}"))));
                        credential_headers = true;
                    }
                },
                Err(r) => rs.push(r),
            }
        }
        _ => {}
    }
    // Validate every surviving header (configured headers, Bearer auth, and
    // header API keys) through one unified ASCII HTTP header-value check so
    // non-ASCII / control-character values (including dataset cells and known
    // fragments mixed with deferred vault secrets) are refused consistently.
    let cookie_api_key = matches!(&auth, AuthConfig::ApiKey { location: KeyLocation::Cookie, .. });
    for (h_name, h_tmpl) in &headers {
        if cookie_api_key && h_name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        let emitted = h_tmpl.0.iter().map(|(s, _)| s.as_str()).collect::<String>();
        if let Some((auth_name, auth_expanded)) = &auth_header_override
            && h_name.eq_ignore_ascii_case(auth_name)
        {
            t.header_secret_checks.push((name.to_string(), h_name.clone(), "auth", emitted, auth_expanded.clone()));
        } else {
            t.header_secret_checks.push((name.to_string(), h_name.clone(), "header", emitted, None));
        }
    }
    let query_tail_marked = path.0.iter().any(|(s, enc)| *enc && t.markers.has_marks(s));
    if query_tail_marked || encoded_query_value {
        t.note("Query parameter values that come from a per-iteration value or a secret are encoded by JMeter's __urlencode (application/x-www-form-urlencoded: spaces become '+', '*' stays literal, and '~' becomes %7E); Anvil uses RFC 3986 percent-encoding (spaces become %20, '*' becomes %2A, and '~' stays literal). Other characters are encoded alike.");
    }
    if settings.cookies && headers.iter().any(|(h, _)| h.eq_ignore_ascii_case("cookie")) {
        rs.push(reason(rq, "cookies", "the request sets a Cookie header while cookies are on; Anvil merges the jar's cookies into it, JMeter's cookie manager handles them separately"));
    }

    // ---- redirects ----
    let tr: &Translator<'_> = &*t;
    let secret_in = |s: &str| {
        tr.markers
            .split(s)
            .iter()
            .any(|p| matches!(p, Part::Mark(i) if matches!(tr.markers.list[*i], Mark::Secret(_) | Mark::SensitiveVar(_))))
    };
    let carries_credentials = credential_headers
        || prepared.body_uses_secret
        || headers.iter().any(|(n, v)| {
            anvil_domain::credential_names::is_export_secret_name(n, &ctx.redaction_names)
                || prepared.sensitive_headers.contains(&n.to_ascii_lowercase())
                || v.0.iter().any(|(s, _)| secret_in(s))
        })
        || body.as_ref().is_some_and(|b| b.0.iter().any(|(s, _)| secret_in(s)));
    if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("content-length")) {
        rs.push(reason(
            rq,
            "content_length_header",
            "the request sets an explicit Content-Length header; JMeter's HttpClient 4 sampler discards Content-Length from the HTTP Header Manager and computes it from the request body. Remove the explicit Content-Length header to export it",
        ));
    }
    if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")) {
        rs.push(reason(
            rq,
            "transfer_encoding_header",
            "the request sets an explicit Transfer-Encoding header; JMeter's HttpClient 4 sampler manages transfer framing itself and rejects or rewrites an explicit Transfer-Encoding header. Remove the explicit Transfer-Encoding header to export it",
        ));
    }
    if headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("host")
            && (v.0.iter().any(|(s, _)| t.markers.has_marks(s))
                || host_header_rewritten_by_hc4(&v.0.iter().map(|(s, _)| s.as_str()).collect::<String>(), &target.scheme, target.port))
    }) {
        rs.push(reason(
            rq,
            "host_header",
            "the request sets an explicit Host header whose wire form JMeter's HttpClient 4 sampler would rewrite (appending a non-default sampler port to a portless Host, stripping an explicit default port, or resolving a dynamic template). Remove the Host header or match the sampler's port rule to export it",
        ));
    }
    let follow = settings.redirects.follow;
    if follow && !settings.redirects.forward_credentials_cross_origin && carries_credentials {
        rs.push(reason(
            rq,
            "redirect_credentials",
            "the request follows redirects and carries credentials; Anvil never forwards them to another origin, but JMeter's header manager sends its headers to every redirect target. Turn off following redirects for this request to export it",
        ));
    }
    if follow {
        rs.push(reason(
            rq,
            "redirect_destination_policy",
            "the request follows redirects; Anvil enforces its per-hop destination network-zone policy on every redirect (preventing redirects into private, loopback, or other unapproved network zones), whereas JMeter follows redirects to any host without network-zone enforcement. Turn off following redirects for this request to export it",
        ));
        if matches!(auth, AuthConfig::Basic { .. }) {
            rs.push(reason(
                rq,
                "redirect_basic_auth",
                "the request follows redirects and uses Basic auth; JMeter scopes its HTTP Authorization Manager to the initial origin (withholding Basic auth cross-origin and resuming it on return), whereas Anvil either forwards it cross-origin when enabled or strips it for the rest of the chain after leaving the origin. Turn off following redirects for this request to export it",
            ));
        }
        if matches!(auth, AuthConfig::ApiKey { location: KeyLocation::Query, .. }) {
            rs.push(reason(
                rq,
                "redirect_query_auth",
                "the request follows redirects and sends its API key in the query string; Anvil reapplies query authentication on same-origin redirect hops, whereas JMeter follows the Location URL without re-appending the key. Turn off following redirects for this request to export it",
            ));
        }
        if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
            rs.push(reason(
                rq,
                "redirect_host_header",
                "the request follows redirects and sets an explicit Host header; Anvil clears Host on every redirect hop, whereas JMeter's header manager sends it to every redirect target. Remove the Host header or turn off following redirects for this request to export it",
            ));
        }
        if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("mcp-session-id")) {
            rs.push(reason(
                rq,
                "redirect_mcp_session",
                "the request follows redirects and sets an Mcp-Session-Id header; Anvil withholds Mcp-Session-Id on cross-origin redirects even when credential forwarding is enabled, whereas JMeter's header manager sends it to every redirect target. Turn off following redirects for this request to export it",
            ));
        }
        if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("content-type")) {
            rs.push(reason(
                rq,
                "redirect_content_type",
                "the request follows redirects and sends a Content-Type header (explicit or inferred from its body); Anvil strips Content-Type on bodyless redirect hops, whereas JMeter's header manager sends it to every redirect target. Remove the Content-Type header or turn off following redirects for this request to export it",
            ));
        }
        // JMeter 5.6.3 turns every redirected method except HEAD into GET
        // and drops the body (HTTPSamplerBase), where Anvil keeps a 307/308's
        // method and body.
        if !matches!(method.as_str(), "GET" | "HEAD") {
            rs.push(reason(
                rq,
                "redirect_method",
                format!("the request follows redirects with {method}; JMeter re-sends a redirected {method} as GET without its body, Anvil keeps the method and body of a 307 or 308. Turn off following redirects for this request to export it"),
            ));
        }
        // A redirect can lead to an https URL, where Anvil enforces its TLS
        // profile (certificate verification, client identity, TLS 1.3 minimum,
        // server-name override, SPIFFE identity) and HTTP version policy,
        // whereas JMeter accepts any certificate over HTTP/1.1.
        if target.scheme != "https" && !https_like_jmeter {
            let detail = match profile {
                Some(p) if !p.verify => {
                    let mut diffs = Vec::new();
                    if p.client_identity.is_some() {
                        diffs.push("presents a client certificate");
                    }
                    if p.min_version == TlsMinVersion::Tls13 {
                        diffs.push("requires TLS 1.3");
                    }
                    if p.server_name_override.is_some() || p.server_spiffe.is_some() {
                        diffs.push("overrides the server name or expects a SPIFFE identity");
                    }
                    if settings.http_version != HttpVersionPolicy::Http1Only {
                        diffs.push("may negotiate HTTP/2");
                    }
                    format!(
                        "the request follows redirects, and a redirect can lead to an https URL: its TLS/HTTP settings ({}) differ from JMeter's HTTP/1.1 unverified HTTPS handling. Turn off following redirects for this request to export it",
                        diffs.join(", ")
                    )
                }
                _ => "the request follows redirects, and a redirect can lead to an https URL: Anvil verifies that certificate (and enforces any TLS profile settings and HTTP version policy), whereas JMeter accepts any certificate over HTTP/1.1. Turn off following redirects for this request to export it".into(),
            };
            rs.push(reason(rq, "redirect_tls", detail));
        }
        let max = settings.redirects.max.to_string();
        match t.jmeter_properties.iter().find(|(k, _)| k == "httpsampler.max_redirects") {
            Some((_, v)) if *v != max => rs.push(reason(
                rq,
                "redirects",
                "the plan's requests follow different numbers of redirects; JMeter's limit is one global property",
            )),
            Some(_) => {}
            None => t.jmeter_properties.push(("httpsampler.max_redirects".into(), max)),
        }
    }

    // ---- timeouts and limits ----
    let to = settings.timeouts;
    for (field, val) in [("connect", to.connect_ms), ("response-headers", to.response_headers_ms), ("body-idle", to.body_idle_ms)] {
        if let Some(ms) = val
            && (ms == 0 || ms > i32::MAX as u64)
        {
            rs.push(reason(
                rq,
                "timeout",
                format!(
                    "the {field} timeout ({ms} ms) is outside JMeter's supported positive 32-bit millisecond range (1..={} ms; JMeter treats 0 as no timeout)",
                    i32::MAX
                ),
            ));
        }
    }
    let response_timeout = match (to.response_headers_ms, to.body_idle_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    if to.dns_ms.is_some() || to.tls_handshake_ms.is_some() || to.request_write_ms.is_some() || to.total_ms.is_some() {
        t.note("Timeouts: JMeter applies a connect timeout and a socket read timeout (the larger of Anvil's response-headers and body-idle timeouts); Anvil's DNS, TLS handshake, request-write and total deadlines have no per-sample JMeter equivalent.");
    }
    t.note("Limits: Anvil's response size, decoded size and header size limits are not enforced by JMeter.");
    t.note(
        "Redirect responses without Location (301, 302, 303, 308, and 307 on GET/HEAD): Anvil keeps the completed response, whereas JMeter's HttpClient 4 sampler records a transport failure (and skips later steps in an exported chain) even when Follow Redirects is off.",
    );
    if !ctx.integrations.is_empty() {
        t.note("Ferrum gateway profiles: Anvil's gateway diagnostics are not performed by JMeter (they never change what is sent).");
    }
    let keepalive = t.input.plan.connection_mode == ConnectionMode::Persistent;
    if !keepalive {
        t.note("Fresh connection mode: JMeter closes the connection after each sample by sending `Connection: close`; Anvil opens a new connection without that header.");
    }

    // ---- assertions and extractions ----
    let mut children = Vec::new();
    let mut reads_body = false;
    for a in ctx.spec.assertions.iter().filter(|a| a.enabled) {
        match assertion_node(t, a) {
            Ok((n, body_read)) => {
                reads_body |= body_read;
                children.push(n);
            }
            Err(m) => rs.push(reason(rq, "assertion", m)),
        }
    }
    for e in &ctx.spec.extractions {
        match extraction_node(t, e) {
            Ok((n, body_read)) => {
                reads_body |= body_read;
                children.push(n);
            }
            Err(m) => rs.push(reason(rq, "extraction", m)),
        }
    }
    if reads_body {
        t.note("Anvil evaluates body assertions and extractions in a load run only when the body fits its 1 MiB capture (larger bodies are not evaluated); JMeter evaluates the whole body.");
    }

    // Headers overwritten by Basic/Bearer/ApiKey auth are still prepared by
    // Anvil before auth replaces them, so validate each full raw header value
    // template with `SecretWalker` (checking invalid `http::HeaderValue` bytes,
    // Anvil-refused helpers, and exact 8 MiB `MAX_OUTPUT` bounds across sibling
    // substitutions, dataset rows, and `$counter` calls) without rejecting
    // valid per-iteration helpers or adding unused secret properties.
    if !overwritten_headers.is_empty() {
        let mut ovw_indices = Vec::new();
        for (hi, (raw_h, masked_h)) in ctx.spec.headers.iter().zip(&spec.headers).enumerate() {
            if raw_h.enabled
                && let Ok(resolved_name) = fresh_resolver().resolve(masked_h.name.trim(), "header")
                && overwritten_headers.iter().any(|ov| resolved_name.trim().eq_ignore_ascii_case(ov))
            {
                ovw_indices.push(hi);
            }
        }
        if !ovw_indices.is_empty() {
            t.overwritten_header_indices.insert(pos, ovw_indices);
        }
    }

    // ---- dynamic helpers JMeter cannot reproduce, where used ----
    let mut texts: Vec<&str> = vec![method.as_str()];
    texts.extend(path.0.iter().map(|(s, _)| s.as_str()));
    texts.extend(headers.iter().flat_map(|(_, v)| v.0.iter().map(|(s, _)| s.as_str())));
    if let Some(b) = &body {
        texts.extend(b.0.iter().map(|(s, _)| s.as_str()));
    }
    if let Some((_, u, p)) = &basic {
        texts.extend(u.0.iter().chain(&p.0).map(|(s, _)| s.as_str()));
    }
    let mut seen_unsupported = BTreeSet::new();
    for s in texts {
        for p in t.markers.split(s) {
            if let Part::Mark(i) = p
                && let Mark::Unsupported { message, .. } = &t.markers.list[i]
                && seen_unsupported.insert(i)
            {
                rs.push(reason(rq, "dynamic_helper", message.clone()));
            }
        }
    }
    if !rs.is_empty() {
        return Err(rs);
    }
    // Verify native preparation, auth expansion budget, and absence of forged
    // reserved markers on the unmodified request with non-literal secrets
    // expanded (vault entries remain deferred stand-ins when `!include_secrets`),
    // matching Anvil's single per-send 16,384-reference budget.
    if let Err((code, msg)) = verify_native_preparation(ctx, &auth, &settings, schemes, per_run, t.opts.include_secrets) {
        rs.push(reason(rq, code, msg));
        return Err(rs);
    }
    if t.markers.list.iter().any(|m| matches!(m, Mark::Helper(_))) {
        t.note("Dynamic helpers ({{$uuid}}, {{$timestamp}}, {{$timestampMs}}, {{$randomInt}}) become JMeter functions; Anvil seeds its random values per iteration, JMeter does not.");
    }
    t.map("HTTP request (HTTP/1.1)", "HTTP Request sampler (HttpClient4), method, URL, body and headers as Anvil prepares them");
    Ok(StepSpec {
        label,
        method,
        protocol: target.scheme.clone(),
        host: if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() },
        port: target.port,
        path,
        body,
        headers,
        basic,
        follow_redirects: follow,
        keepalive,
        connect_timeout: to.connect_ms,
        response_timeout,
        children,
    })
}

/// Percent-decode a query component (`+` is a space), for comparing names.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn auth_kind(a: &AuthConfig) -> &'static str {
    match a {
        AuthConfig::Inherit => "inherit",
        AuthConfig::None => "none",
        AuthConfig::ApiKey { .. } => "API key",
        AuthConfig::Basic { .. } => "Basic",
        AuthConfig::Bearer { .. } => "Bearer",
        AuthConfig::Jwt { .. } => "JWT",
        AuthConfig::OAuth2 { .. } => "OAuth 2",
        AuthConfig::Hmac { .. } => "HMAC",
        AuthConfig::Dpop { .. } => "DPoP",
        AuthConfig::Wsse { .. } => "WS-Security",
        AuthConfig::JwtSvid { .. } => "JWT-SVID",
        AuthConfig::Multi { .. } => "multiple profiles",
    }
}

/// A JSONPath JMeter (Jayway) and Anvil (RFC 9535) both read as one node:
/// `$` followed by `.name`, `['name']` or `[index]` steps.
fn simple_json_path(p: &str) -> bool {
    let Some(mut rest) = p.strip_prefix('$') else { return false };
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('.') {
            let end = r.find(['.', '[']).unwrap_or(r.len());
            let ident = &r[..end];
            let mut chars = ident.chars();
            if !chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return false;
            }
            rest = &r[end..];
        } else if let Some(r) = rest.strip_prefix("['") {
            let Some(end) = r.find("']") else { return false };
            let key = &r[..end];
            if key.is_empty() || key.contains(['\'', '\\', '"']) || !key.is_ascii() {
                return false;
            }
            rest = &r[end + 2..];
        } else if let Some(r) = rest.strip_prefix('[') {
            let Some(end) = r.find(']') else { return false };
            if end == 0 || !r[..end].bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            rest = &r[end + 1..];
        } else {
            return false;
        }
    }
    true
}

fn response_assertion(name: &str, field: &'static str, test_type: i64, strings: &[String]) -> Node {
    Node::new(
        "ResponseAssertion",
        "AssertionGui",
        name,
        vec![
            Prop::Collection(
                "Asserion.test_strings",
                strings.iter().enumerate().map(|(i, s)| Prop::NamedStr(i.to_string(), Text::lit(s.clone()).to_jmeter())).collect(),
            ),
            Prop::s("Assertion.custom_message", ""),
            Prop::s("Assertion.test_field", field),
            Prop::Bool("Assertion.assume_success", false),
            Prop::Int("Assertion.test_type", test_type),
        ],
    )
}

const RA_MATCH_CONTAINS: i64 = 2;
const RA_NOT: i64 = 4;
const RA_EQUALS: i64 = 8;
const RA_SUBSTRING: i64 = 16;
const RA_OR: i64 = 32;

/// The JMeter assertion for an Anvil assertion, and whether it reads the
/// body; `Err` says why it cannot be reproduced.
fn assertion_node(t: &mut Translator<'_>, a: &anvil_domain::assertions::Assertion) -> Result<(Node, bool), String> {
    let label = if a.label.is_empty() { None } else { Some(a.label.clone()) };
    let name = |default: String| label.clone().unwrap_or(default);
    let refuse = |what: &str| format!("the assertion '{what}' has no JMeter core equivalent that judges the same way");
    Ok(match &a.kind {
        AssertionKind::Status { comparison, value } => {
            let tt = match comparison {
                Comparison::Equals => RA_EQUALS,
                Comparison::NotEquals => RA_NOT | RA_EQUALS,
                _ => return Err(refuse(&format!("status {comparison:?} {value}"))),
            };
            t.map("status assertion", "Response Assertion on the response code");
            (
                response_assertion(
                    &name(format!("status {comparison:?} {value}")),
                    "Assertion.response_code",
                    tt,
                    std::slice::from_ref(value),
                ),
                false,
            )
        }
        AssertionKind::StatusIn { values } => {
            if values.is_empty() {
                return Err("the status-in assertion lists no status, so it never passes in Anvil".into());
            }
            let strings: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            t.map("status assertion", "Response Assertion on the response code");
            (
                response_assertion(
                    &name(format!("status in {}", strings.join(","))),
                    "Assertion.response_code",
                    RA_EQUALS | RA_OR,
                    &strings,
                ),
                false,
            )
        }
        AssertionKind::Header { name: header, comparison, value } => {
            if !header.is_ascii() || !value.is_ascii() || header.trim().is_empty() {
                return Err(refuse(&format!("header {header}")));
            }
            let n = jmx::regex_header_name(header.trim());
            let v = jmx::regex_literal(value);
            let (tt, pattern) = match comparison {
                Comparison::Exists => (RA_MATCH_CONTAINS, format!("\\n{n}:")),
                Comparison::NotExists => (RA_NOT | RA_MATCH_CONTAINS, format!("\\n{n}:")),
                Comparison::Equals => (RA_MATCH_CONTAINS, format!("\\n{n}:[ \\t]*{v}[ \\t]*\\r?\\n")),
                Comparison::Contains => (RA_MATCH_CONTAINS, format!("\\n{n}:[^\\n]*{v}")),
                _ => return Err(refuse(&format!("header {header} {comparison:?}"))),
            };
            if matches!(comparison, Comparison::Equals | Comparison::Contains) {
                t.note("Header assertions: Anvil compares the first value of the header; JMeter's assertion passes when any header line of that name matches.");
            }
            t.map("header assertion", "Response Assertion on the response headers (pattern)");
            (response_assertion(&name(format!("header {header} {comparison:?}")), "Assertion.response_headers", tt, &[pattern]), false)
        }
        AssertionKind::Body { comparison, value } => {
            if !value.is_ascii() {
                return Err("a body assertion with non-ASCII text depends on how JMeter decodes the response (its default charset), so it is not exported".into());
            }
            if value.is_empty() {
                return Err(
                    "a body assertion with an empty expected value cannot be reproduced faithfully: JMeter's Response Assertion short-circuits empty responses before comparing patterns (failing non-negated assertions and passing negated ones), whereas Anvil compares the empty body directly"
                        .into(),
                );
            }
            let tt = match comparison {
                Comparison::Contains => RA_SUBSTRING,
                Comparison::NotContains => RA_NOT | RA_SUBSTRING,
                Comparison::Equals => RA_EQUALS,
                Comparison::NotEquals => RA_NOT | RA_EQUALS,
                _ => return Err(refuse(&format!("body {comparison:?}"))),
            };
            t.map("body assertion", "Response Assertion on the response text (substring or equality, not a pattern)");
            t.note("Body assertion charset: Anvil evaluates body assertions on UTF-8 (lossy-decoded) bytes, whereas JMeter decodes the response using the response's declared charset (e.g. UTF-16) before comparing text.");
            (response_assertion(&name(format!("body {comparison:?}")), "Assertion.response_data", tt, std::slice::from_ref(value)), true)
        }
        AssertionKind::JsonPath { path, comparison, value } => {
            if !simple_json_path(path) {
                return Err(format!(
                    "the JSONPath '{path}' is not a simple path ($ with .name, ['name'] or [index] steps) that JMeter and Anvil read alike"
                ));
            }
            let (validate, invert, expected, regex) = match comparison {
                Comparison::Exists => (false, false, String::new(), false),
                Comparison::NotExists => {
                    return Err(format!(
                        "JSONPath NotExists ('{path}') cannot be reproduced faithfully: JMeter's inverted JSON Assertion treats malformed JSON parse errors as success, whereas Anvil fails on invalid JSON"
                    ));
                }
                Comparison::Equals if value.is_ascii() => (true, false, jmx::regex_literal(value), true),
                _ => return Err(refuse(&format!("JSONPath {path} {comparison:?}"))),
            };
            if matches!(comparison, Comparison::Equals) {
                t.note("JSONPath equality: both compare the value's text (a string as itself, other values as JSON); JMeter also passes when the value is an array with an equal element, and formats decimals its own way.");
            }
            t.map("JSONPath assertion", "JSON Assertion");
            let node = Node::new(
                "JSONPathAssertion",
                "JSONPathAssertionGui",
                name(format!("JSONPath {path} {comparison:?}")),
                vec![
                    Prop::t("JSON_PATH", &Text::lit(path.clone())),
                    Prop::t("EXPECTED_VALUE", &Text::lit(expected)),
                    Prop::Bool("JSONVALIDATION", validate),
                    Prop::Bool("EXPECT_NULL", false),
                    Prop::Bool("INVERT", invert),
                    Prop::Bool("ISREGEX", regex),
                ],
            );
            (node, true)
        }
        AssertionKind::LatencyMs { max } => {
            t.map("latency assertion", "Duration Assertion");
            t.note("Latency assertions: JMeter compares its elapsed time (in whole milliseconds) with the limit; Anvil compares the sum of its attempt durations.");
            (
                Node::new(
                    "DurationAssertion",
                    "DurationAssertionGui",
                    name(format!("latency ≤ {max} ms")),
                    vec![Prop::n("DurationAssertion.duration", *max)],
                ),
                false,
            )
        }
        other => {
            let kind = serde_json::to_value(other)
                .ok()
                .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
                .unwrap_or_default();
            return Err(refuse(&kind));
        }
    })
}

fn regex_extractor(name: &str, var: &str, field: &'static str, regex: String, default: &'static str) -> Node {
    Node::new(
        "RegexExtractor",
        "RegexExtractorGui",
        name,
        vec![
            Prop::s("RegexExtractor.useHeaders", field),
            Prop::t("RegexExtractor.refname", &Text::lit(var)),
            Prop::t("RegexExtractor.regex", &Text::lit(regex)),
            Prop::s("RegexExtractor.template", "$1$"),
            Prop::s("RegexExtractor.default", default),
            Prop::Bool("RegexExtractor.default_empty_value", default.is_empty()),
            Prop::s("RegexExtractor.match_number", "1"),
        ],
    )
}

/// The JMeter post-processor for an extraction, and whether it reads the body.
fn extraction_node(t: &mut Translator<'_>, e: &anvil_domain::assertions::Extraction) -> Result<(Node, bool), String> {
    let var = t.extracted.var(&e.variable);
    if e.sensitive {
        t.note(format!("The extracted value '{}' is sensitive in Anvil (redacted); JMeter keeps it as an ordinary variable.", e.variable));
    }
    t.note("When an extraction matches nothing, Anvil leaves the variable unset (a later step that uses it fails to prepare and is not sent); JMeter sets it to an empty value.");
    let name = format!("extract {}", e.variable);
    Ok(match &e.source {
        ExtractionSource::JsonPath { path } if simple_json_path(path) && !path.contains(';') => {
            t.map("JSONPath extraction", "JSON Extractor");
            let node = Node::new(
                "JSONPostProcessor",
                "JSONPostProcessorGui",
                name,
                vec![
                    Prop::t("JSONPostProcessor.referenceNames", &Text::lit(var)),
                    Prop::t("JSONPostProcessor.jsonPathExprs", &Text::lit(path.clone())),
                    Prop::s("JSONPostProcessor.match_numbers", "1"),
                    Prop::s("JSONPostProcessor.defaultValues", ""),
                    Prop::Bool("JSONPostProcessor.compute_concat", false),
                ],
            );
            (node, true)
        }
        ExtractionSource::Header { name: header } if header.is_ascii() && !header.trim().is_empty() => {
            t.map("header extraction", "Regular Expression Extractor on the response headers (first header of that name)");
            let regex = format!("\\n{}:[ \\t]*([^\\r\\n]*?)[ \\t]*\\r?\\n", jmx::regex_header_name(header.trim()));
            (regex_extractor(&name, &var, "true", regex, ""), false)
        }
        ExtractionSource::Status => {
            t.map("status extraction", "Regular Expression Extractor on the response code");
            (regex_extractor(&name, &var, "code", "^(\\d{3})$".into(), ""), false)
        }
        ExtractionSource::JsonPath { path } => {
            return Err(format!(
                "the JSONPath '{path}' is not a simple path ($ with .name, ['name'] or [index] steps) that JMeter and Anvil read alike"
            ));
        }
        ExtractionSource::Header { name } => return Err(format!("the header name '{name}' is empty or not ASCII")),
        ExtractionSource::Regex { .. } => {
            return Err(
                "Anvil's regular expressions (Rust syntax) and JMeter's (Perl 5 / Java) differ, so a regex extraction is not exported"
                    .into(),
            );
        }
        ExtractionSource::XPath { .. } => {
            return Err(
                "Anvil's XPath subset and JMeter's XPath extractors select differently, so an XPath extraction is not exported".into()
            );
        }
    })
}

// ---------------------------------------------------------------- thread groups

enum GroupKind {
    Closed { threads: u64, ramp: u64, delay: u64, duration: u64, think_ms: u64 },
    Iterations { threads: u64, loops: u64, gate: Option<u64> },
    Open { schedule: String },
}

struct Group {
    kind: GroupKind,
    vu_offset: i64,
}

fn thread_groups(t: &mut Translator<'_>) -> Vec<Group> {
    let plan = t.input.plan;
    match &plan.workload {
        Workload::ClosedVirtualUsers { stages, think_time_ms } => {
            let total: u64 = stages.iter().map(|s| s.duration_secs).sum();
            let (mut cur, mut time) = (0u64, 0u64);
            let mut groups = Vec::new();
            for s in stages {
                if s.target < cur {
                    t.reasons.push(reason(
                        None,
                        "workload",
                        format!(
                            "the closed workload lowers its virtual users from {cur} to {} at {time} s; JMeter's core thread groups stop all their threads together at the end of their duration, so a ramp-down or step-down cannot be expressed. Export a plan whose targets never decrease, or use Anvil's native engine",
                            s.target
                        ),
                    ));
                } else if s.target > cur && total > time {
                    groups.push(Group {
                        kind: GroupKind::Closed {
                            threads: s.target - cur,
                            ramp: s.duration_secs,
                            delay: time,
                            duration: total - time,
                            think_ms: *think_time_ms,
                        },
                        vu_offset: cur as i64,
                    });
                }
                cur = cur.max(s.target);
                time += s.duration_secs;
            }
            if groups.is_empty() {
                t.reasons.push(reason(
                    None,
                    "workload",
                    "the closed workload has no active virtual users before the end of its schedule, so JMeter would send 0 requests",
                ));
            }
            t.map(
                "closed workload (virtual users, stages)",
                "one Thread Group per increase: its threads, ramp-up, start delay and duration to the end of the schedule",
            );
            if groups.iter().any(|g| matches!(g.kind, GroupKind::Closed { ramp, .. } if ramp > 0)) {
                t.note("Ramps: JMeter starts a ramp's first thread at the ramp's start and the others evenly over it; Anvil activates virtual user k of n after k/n of the ramp, so JMeter leads each ramp by one step (the ramp duration divided by the users it adds).");
            }
            if *think_time_ms > 0 {
                t.map("think time", "Flow Control Action (pause) at the end of each iteration");
            }
            t.note("End of schedule: Anvil lets in-flight iterations finish for up to 5 s and then cancels them; JMeter's scheduler checks the end time after each sampler completes rather than cancelling mid-request, so a slow in-flight response can extend past Anvil's 5 s drain window.");
            groups
        }
        Workload::Iterations { iterations, concurrency } => {
            let threads = (*concurrency).min(*iterations).max(1);
            let loops = iterations.div_ceil(threads);
            let gate = (iterations % threads != 0).then_some(*iterations);
            t.map(
                "iteration workload (count, concurrency)",
                "Thread Group with min(concurrency, iterations) threads and loops; a shared counter stops the iterations beyond the count",
            );
            vec![Group { kind: GroupKind::Iterations { threads, loops, gate }, vu_offset: 0 }]
        }
        Workload::OpenArrivalRate { stages, max_in_flight } => {
            // JMeter's open model has no in-flight cap and its socket read
            // timeout is an idle timeout (not a total request deadline), so a
            // slow-streaming response can outlive Anvil's `total_ms`. Export
            // only when `max_in_flight` covers the schedule's total possible
            // arrivals, so Anvil's cap can never bind regardless of response
            // duration.
            let mut prev_rate = 0u128;
            let mut total_area_twice = 0u128;
            let mut jmeter_arrivals = 0u128;
            for s in stages {
                let target = u128::from(s.target);
                let dur = u128::from(s.duration_secs);
                if dur > 0 {
                    let area_twice = prev_rate.saturating_add(target).saturating_mul(dur);
                    total_area_twice = total_area_twice.saturating_add(area_twice);
                    jmeter_arrivals = jmeter_arrivals.saturating_add(area_twice / 2);
                }
                prev_rate = target;
            }
            let total_arrivals = total_area_twice.div_ceil(2);
            if jmeter_arrivals == 0 {
                t.reasons.push(reason(
                    None,
                    "workload",
                    "JMeter's Open Model Thread Group rounds each stage's arrivals down to a whole number, so this schedule would start 0 arrivals in JMeter (empty JTL). Raise a stage's rate or duration so at least one whole arrival is scheduled",
                ));
            }
            if u128::from(*max_in_flight) < total_arrivals {
                t.reasons.push(reason(
                    None,
                    "open_cap",
                    format!(
                        "the open workload caps in-flight iterations at {max_in_flight}, and Anvil drops arrivals beyond it; JMeter's open model has no cap and its socket timeout does not bound a slow-streaming response. Raise max_in_flight to at least the schedule's total possible arrivals ({total_arrivals}) for the export to behave the same"
                    ),
                ));
            }
            if plan.connection_mode == ConnectionMode::Persistent {
                t.reasons.push(reason(
                    None,
                    "open_connections",
                    "an open workload in the persistent connection mode reuses connections across arrivals in Anvil; JMeter's open model starts every arrival as a new thread with its own connections. Choose the fresh connection mode to export it",
                ));
            }
            let mut schedule = String::from("rate(0/s)");
            for s in stages {
                if s.duration_secs > 0 {
                    schedule.push_str(&format!(" even_arrivals({} s)", s.duration_secs));
                }
                schedule.push_str(&format!(" rate({}/s)", s.target));
            }
            // Anvil's graceful stop: in-flight iterations get 5 s.
            schedule.push_str(" pause(5 s)");
            t.map(
                "open workload (arrival rate, stages)",
                "Open Model Thread Group: even_arrivals between the stages' rates, one new thread per arrival",
            );
            t.note(format!(
                "Open workload: the in-flight cap ({max_in_flight}) covers all {total_arrivals} scheduled arrivals, so Anvil never drops an arrival due to concurrency limits (with cookies disabled so Anvil's per-slot cookie jars do not carry state across arrivals)."
            ));
            t.note("Arrival counts: Anvil schedules arrivals on the integral of the rate across stages; JMeter rounds each stage's arrivals down separately, so per-stage rounding can change the arrival count even for a single stage (and by up to one arrival per stage in multi-stage schedules).");
            vec![Group { kind: GroupKind::Open { schedule }, vu_offset: 0 }]
        }
    }
}

struct Render<'a> {
    markers: &'a Markers,
    secrets: &'a Secrets,
    vu_offset: i64,
    used: &'a RefCell<BTreeSet<usize>>,
}

impl Render<'_> {
    fn text(&self, tmpl: &Tmpl) -> Text {
        let mut out = Text::default();
        for (s, encoded) in &tmpl.0 {
            for p in self.markers.split(s) {
                match p {
                    Part::Lit(l) => out.push_lit(l),
                    Part::Mark(i) => {
                        self.used.borrow_mut().insert(i);
                        let e = self.expr(i);
                        out.push_expr(if *encoded { format!("${{__urlencode({e})}}") } else { e });
                    }
                }
            }
        }
        out
    }

    fn expr(&self, i: usize) -> String {
        match &self.markers.list[i] {
            Mark::Var(v) | Mark::SensitiveVar(v) => format!("${{{v}}}"),
            Mark::Secret(s) => format!("${{__P({},)}}", self.secrets.props[*s].name),
            Mark::Helper(e) => e.clone(),
            Mark::Vu => format!("${{__intSum(${{__threadNum}},{})}}", self.vu_offset - 1),
            // Refused before rendering.
            Mark::Unsupported { .. } => String::new(),
        }
    }
}

/// An If Controller on an expression the exporter wrote (its own variable
/// names and numbers only, never text from the plan).
fn if_node(name: String, condition: String, children: Vec<Node>) -> Node {
    Node::new(
        "IfController",
        "IfControllerPanel",
        name,
        vec![
            Prop::t("IfController.condition", &Text::expr(condition)),
            Prop::Bool("IfController.evaluateAll", false),
            Prop::Bool("IfController.useExpression", true),
        ],
    )
    .with_children(children)
}

fn test_action(name: &str, action: i64, target: i64, duration_ms: u64) -> Node {
    Node::new(
        "TestAction",
        "TestActionGui",
        name,
        vec![
            Prop::Int("ActionProcessor.action", action),
            Prop::Int("ActionProcessor.target", target),
            Prop::n("ActionProcessor.duration", duration_ms),
        ],
    )
}

fn iteration_body(chain: bool, specs: &[StepSpec], mix: &[(Id, u32)], total_weight: u64, r: &Render<'_>) -> Vec<Node> {
    let mut out = Vec::new();
    if chain {
        let gated = specs.len() > 1;
        for (i, s) in specs.iter().enumerate() {
            let node = sampler_node(s, r, gated);
            if i == 0 {
                out.push(node);
            } else {
                out.push(if_node(
                    format!("Step {}: only after a complete response", i + 1),
                    format!("${{__jexl3(\"${{{RC_VAR}}}\" != \"none\")}}"),
                    vec![node],
                ));
            }
        }
    } else {
        let mut lo = 0u64;
        for ((_, w), s) in mix.iter().zip(specs) {
            let hi = lo + *w as u64;
            out.push(if_node(
                format!("Weight {w} of {total_weight}"),
                format!("${{__jexl3(${{{PICK_VAR}}} > {lo} && ${{{PICK_VAR}}} <= {hi})}}"),
                vec![sampler_node(s, r, false)],
            ));
            lo = hi;
        }
    }
    out
}

fn sampler_node(s: &StepSpec, r: &Render<'_>, chain_gate: bool) -> Node {
    let mut args = Vec::new();
    if let Some(b) = &s.body {
        args.push(Prop::Element {
            name: String::new(),
            element_type: "HTTPArgument",
            attrs: vec![],
            props: vec![
                Prop::Bool("HTTPArgument.always_encode", false),
                Prop::t("Argument.value", &r.text(b)),
                Prop::s("Argument.metadata", "="),
            ],
        });
    }
    let mut props = vec![
        Prop::Element {
            name: "HTTPsampler.Arguments".into(),
            element_type: "Arguments",
            attrs: vec![
                ("guiclass", "HTTPArgumentsPanel".into()),
                ("testclass", "Arguments".into()),
                ("testname", "User Defined Variables".into()),
            ],
            props: vec![Prop::Collection("Arguments.arguments", args)],
        },
        Prop::t("HTTPSampler.domain", &Text::lit(s.host.clone())),
        Prop::n("HTTPSampler.port", s.port),
        Prop::t("HTTPSampler.protocol", &Text::lit(s.protocol.clone())),
        Prop::s("HTTPSampler.contentEncoding", "UTF-8"),
        Prop::t("HTTPSampler.path", &r.text(&s.path)),
        Prop::t("HTTPSampler.method", &Text::lit(s.method.clone())),
        Prop::Bool("HTTPSampler.follow_redirects", s.follow_redirects),
        Prop::Bool("HTTPSampler.auto_redirects", false),
        Prop::Bool("HTTPSampler.use_keepalive", s.keepalive),
        Prop::Bool("HTTPSampler.DO_MULTIPART_POST", false),
        Prop::s("HTTPSampler.embedded_url_re", ""),
        Prop::opt_n("HTTPSampler.connect_timeout", s.connect_timeout),
        Prop::opt_n("HTTPSampler.response_timeout", s.response_timeout),
        Prop::s("HTTPSampler.implementation", "HttpClient4"),
    ];
    if s.body.is_some() {
        props.push(Prop::Bool("HTTPSampler.postBodyRaw", true));
    }
    let mut children = Vec::new();
    if !s.headers.is_empty() {
        let headers = s
            .headers
            .iter()
            .map(|(n, v)| Prop::Element {
                name: String::new(),
                element_type: "Header",
                attrs: vec![],
                props: vec![Prop::t("Header.name", &Text::lit(n.clone())), Prop::t("Header.value", &r.text(v))],
            })
            .collect();
        children.push(Node::new(
            "HeaderManager",
            "HeaderPanel",
            "HTTP Header Manager",
            vec![Prop::Collection("HeaderManager.headers", headers)],
        ));
    }
    if let Some((url, user, pass)) = &s.basic {
        children.push(Node::new(
            "AuthManager",
            "AuthPanel",
            "HTTP Authorization Manager",
            vec![
                Prop::Collection(
                    "AuthManager.auth_list",
                    vec![Prop::Element {
                        name: String::new(),
                        element_type: "Authorization",
                        attrs: vec![],
                        props: vec![
                            Prop::t("Authorization.url", &Text::lit(url.clone())),
                            Prop::t("Authorization.username", &r.text(user)),
                            Prop::t("Authorization.password", &r.text(pass)),
                            Prop::s("Authorization.domain", ""),
                            Prop::s("Authorization.realm", ""),
                        ],
                    }],
                ),
                Prop::Bool("AuthManager.controlledByThreadGroup", false),
            ],
        ));
    }
    children.extend(s.children.iter().cloned());
    if chain_gate {
        // A transport failure or timeout leaves no 3-digit code: `none`.
        children.push(regex_extractor("Anvil chain: response status", RC_VAR, "code", "^(\\d{3})$".into(), "none"));
    }
    Node::new("HTTPSamplerProxy", "HttpTestSampleGui", s.label.clone(), props).with_children(children)
}

fn cookie_manager() -> Node {
    Node::new(
        "CookieManager",
        "CookiePanel",
        "HTTP Cookie Manager",
        vec![
            Prop::Collection("CookieManager.cookies", vec![]),
            Prop::Bool("CookieManager.clearEachIteration", false),
            Prop::Bool("CookieManager.controlledByThreadGroup", false),
        ],
    )
}

fn thread_group_props(threads: u64, ramp: u64, loops: i64, scheduler: bool, duration: Option<u64>, delay: Option<u64>) -> Vec<Prop> {
    vec![
        Prop::s("ThreadGroup.on_sample_error", "continue"),
        Prop::Element {
            name: "ThreadGroup.main_controller".into(),
            element_type: "LoopController",
            attrs: vec![
                ("guiclass", "LoopControlPanel".into()),
                ("testclass", "LoopController".into()),
                ("testname", "Loop Controller".into()),
            ],
            props: vec![Prop::Bool("LoopController.continue_forever", false), Prop::n("LoopController.loops", loops)],
        },
        Prop::n("ThreadGroup.num_threads", threads),
        Prop::n("ThreadGroup.ramp_time", ramp),
        Prop::Bool("ThreadGroup.scheduler", scheduler),
        Prop::opt_n("ThreadGroup.duration", duration),
        Prop::opt_n("ThreadGroup.delay", delay),
        Prop::Bool("ThreadGroup.same_user_on_next_iteration", true),
    ]
}

fn thread_group_node(index: usize, g: &Group, body: Vec<Node>, cookies: bool, dataset: Option<Node>) -> Node {
    let mut children = Vec::new();
    if cookies {
        children.push(cookie_manager());
    }
    let mut body = body;
    match &g.kind {
        GroupKind::Closed { think_ms, .. } => {
            if let Some(ds) = dataset {
                children.push(ds);
            }
            if *think_ms > 0 {
                body.push(test_action("Anvil think time", 1, 0, *think_ms));
            }
        }
        GroupKind::Iterations { gate: Some(n), .. } => {
            // Place CSVDataSet inside a 1-loop LoopController underneath the
            // iteration gate so discarded excess iterations never advance the
            // CSV cursor (JMeter attaches CSVDataSet to its enclosing
            // LoopController).
            let gated_children = if let Some(ds) = dataset {
                let mut inner = Vec::with_capacity(body.len() + 1);
                inner.push(ds);
                inner.extend(body);
                vec![
                    Node::new(
                        "LoopController",
                        "LoopControlPanel",
                        "Anvil gated dataset iteration",
                        vec![Prop::Bool("LoopController.continue_forever", true), Prop::s("LoopController.loops", "1")],
                    )
                    .with_children(inner),
                ]
            } else {
                body
            };
            body = vec![if_node(
                format!("Anvil: stop after {n} iterations"),
                format!("${{__jexl3(${{{ITERATION_VAR}}} < {n})}}"),
                gated_children,
            )];
        }
        _ => {
            if let Some(ds) = dataset {
                children.push(ds);
            }
        }
    }
    children.extend(body);
    let name = format!("Anvil group {}", index + 1);
    let node = match &g.kind {
        GroupKind::Closed { threads, ramp, delay, duration, .. } => {
            Node::new("ThreadGroup", "ThreadGroupGui", name, thread_group_props(*threads, *ramp, -1, true, Some(*duration), Some(*delay)))
        }
        GroupKind::Iterations { threads, loops, .. } => {
            Node::new("ThreadGroup", "ThreadGroupGui", name, thread_group_props(*threads, 0, *loops as i64, false, None, None))
        }
        GroupKind::Open { schedule } => Node::new(
            "OpenModelThreadGroup",
            "OpenModelThreadGroupGui",
            name,
            vec![
                Prop::Element {
                    name: "ThreadGroup.main_controller".into(),
                    element_type: "OpenModelThreadGroupController",
                    attrs: vec![],
                    props: vec![],
                },
                Prop::s("ThreadGroup.on_sample_error", "continue"),
                Prop::t("OpenModelThreadGroup.schedule", &Text::lit(schedule.clone())),
                Prop::s("OpenModelThreadGroup.random_seed", ""),
            ],
        ),
    };
    node.with_children(children)
}

/// A setUp thread group that stops the test before any traffic when a
/// secret property is not set (it never reads a value: `__isPropDefined`).
fn secrets_guard(props: &[SecretProperty]) -> Node {
    let cond = props.iter().map(|p| format!("!${{__isPropDefined({})}}", p.name)).collect::<Vec<_>>().join(" || ");
    let stop = test_action(
        "Anvil: a required anvil.secret.* property is not set (pass the secrets file with -q); stopping before any traffic",
        2,
        2,
        0,
    );
    let check = if_node("Anvil: any secret property missing?".into(), format!("${{__jexl3({cond})}}"), vec![stop]);
    Node::new("SetupThreadGroup", "SetupThreadGroupGui", "Anvil secrets check", thread_group_props(1, 0, 1, false, None, None))
        .with_children(vec![check])
}

#[derive(Clone, Copy)]
enum SecretWalkMode<'a> {
    /// Static JMeter property: refuses per-iteration values and dynamic helpers.
    /// When `check_unexpanded_vault_limit` is `false` (i.e. `include_secrets`
    /// is enabled and `resolve_secret` will immediately re-walk with the real
    /// vault resolver), defer the exact-8 MiB unexpanded-vault refusal so an
    /// empty vault secret can succeed.
    StaticProperty { purpose: &'a str, check_unexpanded_vault_limit: bool },
    /// Per-send request field check: enforces exact per-row 8 MiB `MAX_OUTPUT`
    /// bounds and advances `$counter` in `prepare_http` order; when
    /// `check_header` is true (overwritten request headers), also enforces
    /// `http::HeaderValue` validity and refuses unverifiable runtime values.
    RequestField {
        rq_name: &'a str,
        check_header: bool,
        active_rows: Option<&'a [Vec<Option<String>>]>,
        col_max_lens: &'a [usize],
        col_header_ok: &'a [bool],
        total_iterations: Option<u64>,
        max_iter_digits: usize,
        max_vu_digits: usize,
    },
}

#[derive(Default)]
struct FrameSize {
    fixed: usize,
    iter_refs: usize,
    /// Dataset column index -> occurrence count in this frame.
    ds_cols: HashMap<usize, usize>,
    /// True when this frame (or a child frame) skipped an unexpanded deferred
    /// vault variable (`vault_resolver.is_none()`).
    has_unexpanded_vault: bool,
}

impl FrameSize {
    fn add_fixed(&mut self, n: usize) {
        self.fixed = self.fixed.saturating_add(n);
    }

    fn add_iter_ref(&mut self) {
        self.iter_refs = self.iter_refs.saturating_add(1);
    }

    fn add_ds_col(&mut self, col_idx: usize) {
        let entry = self.ds_cols.entry(col_idx).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn merge(&mut self, child: FrameSize) {
        self.fixed = self.fixed.saturating_add(child.fixed);
        self.iter_refs = self.iter_refs.saturating_add(child.iter_refs);
        self.has_unexpanded_vault |= child.has_unexpanded_vault;
        for (col, count) in child.ds_cols {
            let entry = self.ds_cols.entry(col).or_insert(0);
            *entry = entry.saturating_add(count);
        }
    }
}

fn helper_max_len(helper: &str, counter: &mut u64) -> usize {
    let mut parts = helper.split_whitespace();
    let name = parts.next().unwrap_or("");
    let args: Vec<&str> = parts.collect();
    match name {
        "uuid" | "randomUUID" | "guid" => 36,
        "timestamp" => 10,
        "timestampMs" => 13,
        "isoTimestamp" => 24,
        "counter" => {
            *counter = counter.saturating_add(1);
            counter.to_string().len()
        }
        "randomInt" => {
            let (lo, hi) = match args.as_slice() {
                [a, b] => (a.parse::<i64>().unwrap_or(0), b.parse::<i64>().unwrap_or(1000)),
                _ => (0, 1000),
            };
            lo.to_string().len().max(hi.to_string().len())
        }
        "randomFrom" => {
            let joined = args.join(" ");
            joined.split('|').filter(|s| !s.is_empty()).take(1000).map(str::len).max().unwrap_or(0)
        }
        _ => 0,
    }
}

/// Zero-marker recursive template walker matching `anvil_engine::vars::Resolver`
/// lookup precedence, depth, expansion-budget, and output-size rules without
/// string markers or output assembly. When `vault_resolver` is `Some(r)`, vault
/// variables are read and cached through `r` so validation and subsequent
/// resolution observe the exact same vault values.
struct SecretWalker<'a, 'ctx> {
    t: &'a Translator<'ctx>,
    step: usize,
    dataset: Option<&'a anvil_load::Dataset>,
    chain: bool,
    vault_resolver: Option<&'a Resolver>,
    mode: SecretWalkMode<'a>,
    expansions: usize,
    counter: u64,
    saw_unexpanded_nonliteral_vault: bool,
}

impl<'a, 'ctx> SecretWalker<'a, 'ctx> {
    const MAX_DEPTH: usize = 16;
    const MAX_EXPANSIONS: usize = 16_384;
    const MAX_OUTPUT: usize = 8 * 1024 * 1024;

    fn new(
        t: &'a Translator<'ctx>,
        step: usize,
        dataset: Option<&'a anvil_load::Dataset>,
        chain: bool,
        vault_resolver: Option<&'a Resolver>,
        mode: SecretWalkMode<'a>,
    ) -> Self {
        Self { t, step, dataset, chain, vault_resolver, mode, expansions: 0, counter: 0, saw_unexpanded_nonliteral_vault: false }
    }

    fn header_prepare_err(rq_name: &str) -> Reason {
        reason(
            Some(rq_name),
            "does_not_prepare",
            "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables",
        )
    }

    fn fail_prepare(&self) -> Reason {
        match self.mode {
            SecretWalkMode::StaticProperty { purpose, .. } => reason(
                None,
                "does_not_prepare",
                format!("{purpose}: could not resolve a secret variable; check the vault and active variables"),
            ),
            SecretWalkMode::RequestField { rq_name, .. } => Self::header_prepare_err(rq_name),
        }
    }

    fn fail_vault(&self) -> Reason {
        match self.mode {
            SecretWalkMode::StaticProperty { purpose, .. } => reason(
                None,
                "secret_unavailable",
                format!("{purpose}: could not resolve a secret variable; check the vault and active variables"),
            ),
            SecretWalkMode::RequestField { rq_name, .. } => Self::header_prepare_err(rq_name),
        }
    }

    fn bump_expansions(&mut self) -> Result<(), Reason> {
        if self.expansions >= Self::MAX_EXPANSIONS {
            return Err(self.fail_prepare());
        }
        self.expansions += 1;
        Ok(())
    }

    fn check_header_lit(&self, s: &str) -> Result<(), Reason> {
        if matches!(self.mode, SecretWalkMode::RequestField { check_header: true, .. })
            && http::HeaderValue::from_bytes(s.as_bytes()).is_err()
        {
            return Err(self.fail_prepare());
        }
        Ok(())
    }

    fn fail_vault_at_limit(&self) -> Reason {
        match self.mode {
            SecretWalkMode::StaticProperty { purpose, .. } => reason(
                None,
                "secret_unavailable",
                format!(
                    "{purpose}: reaches Anvil's 8 MiB variable-expansion limit with a deferred vault variable whose length cannot be verified without reading the secret; export with secrets included"
                ),
            ),
            SecretWalkMode::RequestField { rq_name, .. } => reason(
                Some(rq_name),
                "secret_unavailable",
                "a request field at Anvil's 8 MiB variable-expansion limit references a deferred vault variable whose length cannot be verified without reading the secret; export with secrets included",
            ),
        }
    }

    fn check_frame_output(&self, frame: &FrameSize) -> Result<(), Reason> {
        if self.exceeds_limit(frame, Self::MAX_OUTPUT) {
            return Err(self.fail_prepare());
        }
        let check_vault_limit = !matches!(self.mode, SecretWalkMode::StaticProperty { check_unexpanded_vault_limit: false, .. });
        if check_vault_limit && frame.has_unexpanded_vault && self.exceeds_limit(frame, Self::MAX_OUTPUT - 1) {
            return Err(self.fail_vault_at_limit());
        }
        Ok(())
    }

    fn exceeds_max_output(&self, frame: &FrameSize) -> bool {
        self.exceeds_limit(frame, Self::MAX_OUTPUT)
    }

    fn exceeds_limit(&self, frame: &FrameSize, limit: usize) -> bool {
        if frame.fixed > limit {
            return true;
        }
        if frame.ds_cols.is_empty() && frame.iter_refs == 0 {
            return false;
        }
        let SecretWalkMode::RequestField { active_rows, col_max_lens, total_iterations, max_iter_digits, .. } = self.mode else {
            return false;
        };
        let max_upper =
            frame.ds_cols.iter().fold(frame.fixed.saturating_add(max_iter_digits.saturating_mul(frame.iter_refs)), |acc, (&ci, &cnt)| {
                let col_max = col_max_lens.get(ci).copied().unwrap_or(0);
                acc.saturating_add(col_max.saturating_mul(cnt))
            });
        if max_upper <= limit {
            return false;
        }
        if frame.ds_cols.is_empty() {
            return true;
        }
        let Some(rows) = active_rows else {
            return frame.fixed.saturating_add(max_iter_digits.saturating_mul(frame.iter_refs)) > limit;
        };
        #[cfg(test)]
        OVERWRITTEN_ROW_SCANS.with(|c| c.set(c.get() + 1));
        let n = rows.len() as u64;
        rows.iter().enumerate().any(|(r, row)| {
            let row_iter_digits = match total_iterations {
                Some(total_iters) if frame.iter_refs > 0 && n > 0 => {
                    let last_k = r as u64 + ((total_iters - 1 - r as u64) / n) * n;
                    last_k.to_string().len()
                }
                _ => max_iter_digits,
            };
            let base = frame.fixed.saturating_add(row_iter_digits.saturating_mul(frame.iter_refs));
            let total = frame.ds_cols.iter().fold(base, |acc, (&ci, &cnt)| {
                let cell_len = row.get(ci).and_then(|c| c.as_deref()).map_or(0, str::len);
                acc.saturating_add(cell_len.saturating_mul(cnt))
            });
            total > limit
        })
    }

    fn resolve_vault_var(&self, li: usize, vi: usize) -> Result<Zeroizing<String>, Reason> {
        let r = self.vault_resolver.ok_or_else(|| self.fail_vault())?;
        r.variable_value(li, vi).map(Zeroizing::new).map_err(|_| self.fail_vault())
    }

    fn walk_root(&mut self, template: &str) -> Result<(), Reason> {
        let mut stack = Vec::new();
        self.walk_inner(template, &mut stack, 0).map(|_| ())
    }

    fn walk_entry(&mut self, layer: usize, var: usize) -> Result<(), Reason> {
        let ctx = self.t.contexts[self.step];
        let entry = &ctx.var_layers[layer].vars[var];
        if ctx.secrets.variable_secret(layer, var).is_none() && entry.value == DEFERRED_SECRET_VALUE {
            return Err(self.fail_prepare());
        }
        if entry.literal && matches!(self.mode, SecretWalkMode::StaticProperty { .. }) {
            return Ok(());
        }
        let raw_owned: Option<Zeroizing<String>> = if ctx.secrets.variable_secret(layer, var).is_some() {
            if self.vault_resolver.is_none() {
                return Ok(());
            }
            Some(self.resolve_vault_var(layer, var)?)
        } else {
            None
        };
        let raw = raw_owned.as_deref().map(String::as_str).unwrap_or(&entry.value);
        if entry.literal {
            return self.check_header_lit(raw);
        }
        let mut stack = vec![entry.name.clone()];
        self.walk_inner(raw, &mut stack, 1).map(|_| ())
    }

    fn walk_inner(&mut self, input: &str, stack: &mut Vec<String>, depth: usize) -> Result<FrameSize, Reason> {
        if !input.contains("{{") {
            self.check_header_lit(input)?;
            return Ok(FrameSize { fixed: input.len(), iter_refs: 0, ds_cols: HashMap::new(), has_unexpanded_vault: false });
        }
        if depth > Self::MAX_DEPTH {
            return Err(self.fail_prepare());
        }
        let ctx = self.t.contexts[self.step];
        let mut frame = FrameSize::default();
        let mut had_substitution = false;
        let mut rest = input;
        while let Some(open) = rest.find("{{") {
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                // Unterminated braces are trailing literal text appended without
                // re-triggering the per-substitution `MAX_OUTPUT` check (matching
                // `Resolver::resolve_inner`).
                break;
            };
            let lit = &rest[..open];
            self.check_header_lit(lit)?;
            frame.add_fixed(lit.len());
            had_substitution = true;
            let expr = after[..close].trim();
            rest = &after[close + 2..];
            if let Some(dynamic) = expr.strip_prefix('$') {
                match self.mode {
                    SecretWalkMode::StaticProperty { purpose, .. } => {
                        if matches!(helper_expr(dynamic), Err((_, true, _))) {
                            return Err(self.fail_prepare());
                        }
                        return Err(reason(
                            None,
                            "secret_mixed",
                            format!(
                                "{purpose} depends on a per-iteration value or dynamic helper; JMeter cannot represent it as a static property"
                            ),
                        ));
                    }
                    SecretWalkMode::RequestField { rq_name, check_header, .. } => match helper_expr(dynamic) {
                        Ok(_) | Err((_, false, false)) => {
                            let w = if dynamic.split_whitespace().next() == Some("counter") && self.saw_unexpanded_nonliteral_vault {
                                // A preceding non-literal vault entry was not expanded, so
                                // `$counter` may have advanced arbitrarily; bound by u64::MAX width.
                                20
                            } else {
                                helper_max_len(dynamic, &mut self.counter)
                            };
                            frame.add_fixed(w);
                        }
                        Err((msg, true, _)) => return Err(reason(Some(rq_name), "does_not_prepare", msg)),
                        Err((_, false, true)) => {
                            if check_header {
                                if self.exceeds_max_output(&frame) {
                                    return Err(self.fail_prepare());
                                }
                                return Err(reason(
                                    Some(rq_name),
                                    "header",
                                    "an overwritten request header uses a dynamic helper whose choices include invalid HTTP header bytes; Anvil validates the header before auth replaces it",
                                ));
                            }
                            let w = helper_max_len(dynamic, &mut self.counter);
                            frame.add_fixed(w);
                        }
                    },
                }
            } else {
                if expr.is_empty() || stack.iter().any(|s| s == expr) {
                    return Err(self.fail_prepare());
                }
                // Precedence matches `step_layers` / `anvil_load::executor::run_iteration`:
                // 1. iteration (extracted)  2. dataset  3. load  4. ctx.var_layers (top-down)
                let (is_extracted, has_status) = if self.chain {
                    let mut found = false;
                    let mut status = false;
                    for earlier in &self.t.contexts[..self.step] {
                        if earlier.scope == ctx.scope {
                            for ex in &earlier.spec.extractions {
                                if ex.variable == expr {
                                    found = true;
                                    if matches!(ex.source, ExtractionSource::Status) {
                                        status = true;
                                    }
                                }
                            }
                        }
                    }
                    (found, status)
                } else {
                    (false, false)
                };
                if is_extracted {
                    self.bump_expansions()?;
                    match self.mode {
                        SecretWalkMode::StaticProperty { purpose, .. } => {
                            return Err(reason(
                                None,
                                "secret_mixed",
                                format!(
                                    "{purpose} depends on a per-iteration value or dynamic helper; JMeter cannot represent it as a static property"
                                ),
                            ));
                        }
                        SecretWalkMode::RequestField { rq_name, check_header: true, .. } => {
                            if self.exceeds_max_output(&frame) {
                                return Err(self.fail_prepare());
                            }
                            return Err(reason(
                                Some(rq_name),
                                "header",
                                "an overwritten request header substitutes a runtime value (such as a response extraction) whose HTTP header-value validity cannot be established at export; Anvil validates the header before auth replaces it",
                            ));
                        }
                        SecretWalkMode::RequestField { check_header: false, .. } => {
                            frame.add_fixed(if has_status { 3 } else { 1 });
                        }
                    }
                } else if let Some(ds) = self.dataset.filter(|_| ctx.scope.is_none())
                    && let Some(col_idx) = ds.columns.iter().rposition(|c| c == expr)
                {
                    self.bump_expansions()?;
                    match self.mode {
                        SecretWalkMode::StaticProperty { purpose, .. } => {
                            return Err(reason(
                                None,
                                "secret_mixed",
                                format!(
                                    "{purpose} depends on a per-iteration value or dynamic helper; JMeter cannot represent it as a static property"
                                ),
                            ));
                        }
                        SecretWalkMode::RequestField { rq_name, check_header, col_max_lens, col_header_ok, .. } => {
                            if check_header && !col_header_ok.get(col_idx).copied().unwrap_or(true) {
                                return Err(reason(
                                    Some(rq_name),
                                    "does_not_prepare",
                                    "an overwritten request header substitutes a dataset value containing invalid HTTP header bytes; Anvil rejects those sends locally before auth replaces the header",
                                ));
                            }
                            if col_max_lens.get(col_idx).copied().unwrap_or(0) > 0 {
                                frame.add_ds_col(col_idx);
                            }
                        }
                    }
                } else if expr == "anvil.iteration" || expr == "anvil.vu" {
                    self.bump_expansions()?;
                    match self.mode {
                        SecretWalkMode::StaticProperty { purpose, .. } => {
                            return Err(reason(
                                None,
                                "secret_mixed",
                                format!(
                                    "{purpose} depends on a per-iteration value or dynamic helper; JMeter cannot represent it as a static property"
                                ),
                            ));
                        }
                        SecretWalkMode::RequestField { max_vu_digits, .. } => {
                            if expr == "anvil.iteration" {
                                frame.add_iter_ref();
                            } else {
                                frame.add_fixed(max_vu_digits);
                            }
                        }
                    }
                } else if let Some((li, vi, entry)) =
                    ctx.var_layers.iter().enumerate().rev().find_map(|(li, layer)| {
                        layer.vars.iter().enumerate().rev().find(|(_, v)| v.name == expr).map(|(vi, v)| (li, vi, v))
                    })
                {
                    self.bump_expansions()?;
                    if ctx.secrets.variable_secret(li, vi).is_some() {
                        if self.vault_resolver.is_some() {
                            let raw = self.resolve_vault_var(li, vi)?;
                            if entry.literal {
                                self.check_header_lit(&raw)?;
                                frame.add_fixed(raw.len());
                            } else {
                                stack.push(expr.to_string());
                                let res = self.walk_inner(&raw, stack, depth + 1);
                                stack.pop();
                                match res {
                                    Ok(child) => frame.merge(child),
                                    Err(err) => {
                                        if err.code != "does_not_prepare" && self.exceeds_max_output(&frame) {
                                            return Err(self.fail_prepare());
                                        }
                                        return Err(err);
                                    }
                                }
                            }
                        } else {
                            frame.has_unexpanded_vault = true;
                            if !entry.literal {
                                self.saw_unexpanded_nonliteral_vault = true;
                            }
                        }
                    } else if entry.value == DEFERRED_SECRET_VALUE {
                        return Err(self.fail_prepare());
                    } else if entry.literal {
                        self.check_header_lit(&entry.value)?;
                        frame.add_fixed(entry.value.len());
                    } else {
                        stack.push(expr.to_string());
                        let res = self.walk_inner(&entry.value, stack, depth + 1);
                        stack.pop();
                        match res {
                            Ok(child) => frame.merge(child),
                            Err(err) => {
                                if err.code != "does_not_prepare" && self.exceeds_max_output(&frame) {
                                    return Err(self.fail_prepare());
                                }
                                return Err(err);
                            }
                        }
                    }
                } else {
                    return Err(self.fail_prepare());
                }
            }
            if frame.fixed > Self::MAX_OUTPUT {
                return Err(self.fail_prepare());
            }
        }
        // Frame sizes are monotonically non-decreasing across substitutions, so
        // one per-frame `exceeds_max_output` check after the last substitution
        // (before trailing literal text or unterminated `{{`) matches
        // `Resolver::resolve_inner` without rescanning dataset rows per token.
        if had_substitution {
            self.check_frame_output(&frame)?;
        }
        self.check_header_lit(rest)?;
        frame.add_fixed(rest.len());
        Ok(frame)
    }
}

/// Probe `source` recursively through its step's variable layers without
/// touching the vault, verifying it depends on no per-iteration value or
/// dynamic helper before exporting it as a static JMeter property.
fn validate_static_secret(
    t: &Translator<'_>,
    source: &SecretSource,
    purpose: &str,
    dataset: Option<&anvil_load::Dataset>,
    chain: bool,
    check_unexpanded_vault_limit: bool,
) -> Result<(), Reason> {
    let mode = SecretWalkMode::StaticProperty { purpose, check_unexpanded_vault_limit };
    match source {
        SecretSource::Literal(_) | SecretSource::Vault { .. } => Ok(()),
        SecretSource::VariableEntry { step, layer, var } => {
            SecretWalker::new(t, *step, dataset, chain, None, mode).walk_entry(*layer, *var)
        }
        SecretSource::Template { step, template } => SecretWalker::new(t, *step, dataset, chain, None, mode).walk_root(template),
    }
}

fn verify_native_preparation(
    ctx: &ExecutionContext,
    auth: &AuthConfig,
    settings: &anvil_domain::settings::EffectiveSettings,
    schemes: &[&str],
    per_run: &PerRun<'_>,
    include_secrets: bool,
) -> Result<(), (&'static str, String)> {
    let prepare_err = || {
        (
            "does_not_prepare",
            "Anvil cannot prepare this request cleanly for every send; check the URL, headers, body, dataset, and active variables"
                .to_string(),
        )
    };
    let reserved_err = || ("reserved_text", format!("the request expands to the text '{MARK}', which the export reserves"));
    let has_reserved = |s: &str| s.to_ascii_uppercase().contains(MARK);
    let stand_in = |name: &str| VarEntry { name: name.into(), value: "1".into(), secret: false, literal: true };

    // First verify that expanding non-secret static variables (with dynamic
    // helpers stripped and secrets/vaults/per-run entries replaced by a
    // separator stand-in, falling back to an empty stand-in at the 8 MiB
    // resolver output boundary) cannot synthesize the reserved `MARK` prefix in
    // any raw field before URL fragment stripping or encoding, without
    // rejecting valid vault credential bytes destined only for
    // `secrets.properties`.
    let build_non_secret_layers = |placeholder: &str| -> Vec<VarLayer> {
        let placeholder_var = |name: &str| VarEntry { name: name.into(), value: placeholder.into(), secret: false, literal: true };
        let mut out = Vec::with_capacity(ctx.var_layers.len() + 3);
        for (li, l) in ctx.var_layers.iter().enumerate() {
            let mut vars = Vec::with_capacity(l.vars.len());
            for (vi, e) in l.vars.iter().enumerate() {
                let vault = ctx.secrets.variable_secret(li, vi).is_some();
                let credential = anvil_domain::credential_names::is_export_secret_name(&e.name, &ctx.redaction_names)
                    && classify_template_value(&e.value, TemplateSyntax::Nunjucks) == TemplateKind::Literal;
                if e.secret || vault || e.value == DEFERRED_SECRET_VALUE || credential {
                    vars.push(placeholder_var(&e.name));
                } else if e.literal || !e.value.contains("{{") {
                    vars.push(e.clone());
                } else {
                    vars.push(VarEntry {
                        name: e.name.clone(),
                        value: replace_helpers(&e.value, placeholder),
                        secret: false,
                        literal: false,
                    });
                }
            }
            out.push(VarLayer { label: l.label.clone(), vars });
        }
        out.push(VarLayer { label: "load".into(), vars: vec![placeholder_var("anvil.iteration"), placeholder_var("anvil.vu")] });
        if per_run.with_dataset {
            out.push(VarLayer { label: "dataset".into(), vars: per_run.dataset_columns.iter().map(|c| placeholder_var(c)).collect() });
        }
        if !per_run.extracted.is_empty() {
            out.push(VarLayer {
                label: "iteration (extracted)".into(),
                vars: per_run.extracted.iter().map(|(n, _, _, _)| placeholder_var(n)).collect(),
            });
        }
        out
    };
    let non_secret_layers_sep = build_non_secret_layers("\x1f");
    let non_secret_layers_empty = build_non_secret_layers("");
    let check_reserved = |text: &str, field: &str| -> Result<(), (&'static str, String)> {
        let expanded = Resolver::new(non_secret_layers_sep.clone(), Some(0))
            .resolve(&replace_helpers(text, "\x1f"), field)
            .or_else(|_| Resolver::new(non_secret_layers_empty.clone(), Some(0)).resolve(&replace_helpers(text, ""), field))
            .map_err(|_| prepare_err())?;
        if has_reserved(&expanded) {
            return Err(reserved_err());
        }
        Ok(())
    };
    check_reserved(&ctx.spec.method, "method")?;
    check_reserved(&ctx.spec.url, "url")?;
    for p in ctx.spec.params.iter().filter(|p| p.enabled) {
        check_reserved(&p.name, "query")?;
        check_reserved(&p.value, "query")?;
    }
    for h in ctx.spec.headers.iter().filter(|h| h.enabled) {
        check_reserved(&h.name, "header")?;
        check_reserved(&h.value, "header")?;
    }
    match &ctx.spec.body {
        Body::Raw { text, .. } | Body::Json { text } | Body::Xml { text } => check_reserved(text, "body")?,
        Body::FormUrlEncoded { fields } => {
            for f in fields.iter().filter(|f| f.enabled) {
                check_reserved(&f.name, "form")?;
                check_reserved(&f.value, "form")?;
            }
        }
        _ => {}
    }
    match auth {
        AuthConfig::Basic { username, password } => {
            check_reserved(username, "auth.username")?;
            if let SensitiveValue::Template { value } = password {
                check_reserved(value, "auth.password")?;
            }
        }
        AuthConfig::Bearer { token: SensitiveValue::Template { value }, .. } => {
            check_reserved(value, "auth.token")?;
        }
        AuthConfig::ApiKey { name, value, .. } => {
            check_reserved(name, "auth.name")?;
            if let SensitiveValue::Template { value } = value {
                check_reserved(value, "auth.api_key")?;
            }
        }
        _ => {}
    }

    let is_var_cycle = |f: anvil_domain::execution::TransportFailure| f.kind == anvil_domain::execution::FailureKind::VariableCycle;
    let run_probe = |use_min_stand_in: bool| -> Result<(), bool> {
        let mut layers = Vec::with_capacity(ctx.var_layers.len() + 3);
        let optional_val = if use_min_stand_in { "" } else { "1" };
        let optional_stand_in = |name: &str| VarEntry { name: name.into(), value: optional_val.into(), secret: false, literal: true };
        for (li, l) in ctx.var_layers.iter().enumerate() {
            let mut vars = Vec::with_capacity(l.vars.len());
            for (vi, e) in l.vars.iter().enumerate() {
                if !include_secrets && ctx.secrets.variable_secret(li, vi).is_some() {
                    vars.push(optional_stand_in(&e.name));
                } else {
                    vars.push(e.clone());
                }
            }
            layers.push(VarLayer { label: l.label.clone(), vars });
        }
        layers.push(VarLayer { label: "load".into(), vars: vec![stand_in("anvil.iteration"), stand_in("anvil.vu")] });
        if per_run.with_dataset {
            let vars = per_run
                .dataset_columns
                .iter()
                .enumerate()
                .map(|(ci, c)| {
                    let is_empty = if use_min_stand_in {
                        per_run.dataset_col_min_lens.get(ci).copied().unwrap_or(1) == 0
                    } else {
                        per_run.dataset_col_max_lens.get(ci).copied().unwrap_or(1) == 0
                    };
                    let val = if is_empty { "" } else { "1" };
                    VarEntry { name: c.clone(), value: val.into(), secret: false, literal: true }
                })
                .collect();
            layers.push(VarLayer { label: "dataset".into(), vars });
        }
        if !per_run.extracted.is_empty() {
            layers.push(VarLayer {
                label: "iteration (extracted)".into(),
                vars: per_run
                    .extracted
                    .iter()
                    .map(|(n, _, _, has_status)| {
                        if *has_status {
                            VarEntry { name: n.into(), value: "200".into(), secret: false, literal: true }
                        } else {
                            stand_in(n)
                        }
                    })
                    .collect(),
            });
        }
        let resolver =
            if include_secrets { Resolver::new(layers, Some(0)).with_secrets(ctx.secrets.clone()) } else { Resolver::new(layers, Some(0)) };
        let mut budget_settings = settings.clone();
        budget_settings.limits.max_request_body_bytes = u64::MAX;
        anvil_engine::prepare::prepare_http(&ctx.spec, &resolver, &*ctx.attachments, &budget_settings, true, schemes)
            .map_err(is_var_cycle)?;
        let resolve_sensitive = |val: &SensitiveValue, field: &str| -> Result<(), bool> {
            match val {
                SensitiveValue::Template { value } => {
                    resolver.resolve(value, field).map_err(is_var_cycle)?;
                }
                SensitiveValue::Secret { secret } => {
                    if !include_secrets {
                        return Ok(());
                    }
                    let raw = ctx.secrets.resolve(secret).map_err(|_| false)?;
                    resolver.resolve(&raw, field).map_err(is_var_cycle)?;
                }
            }
            Ok(())
        };
        match auth {
            AuthConfig::Basic { username, password } => {
                resolver.resolve(username, "auth.username").map_err(is_var_cycle)?;
                resolve_sensitive(password, "auth.password")?;
            }
            AuthConfig::Bearer { token, .. } => {
                resolve_sensitive(token, "auth.token")?;
            }
            AuthConfig::ApiKey { name, value, .. } => {
                resolver.resolve(name, "auth.name").map_err(is_var_cycle)?;
                resolve_sensitive(value, "auth.api_key")?;
            }
            _ => {}
        }
        Ok(())
    };
    if let Err(may_be_output_cap) = run_probe(false) {
        // If synthetic 1-byte stand-ins for dataset columns or deferred vaults
        // that can be empty tripped the 8 MiB `MAX_OUTPUT` cap (even when
        // redacted by a secret variable wrapper, which preserves
        // `FailureKind::VariableCycle`), retry with exact minimum stand-ins and
        // let `SecretWalker` enforce exact per-row 8 MiB limits across all
        // active rows.
        if !may_be_output_cap || run_probe(true).is_err() {
            return Err(prepare_err());
        }
    }
    Ok(())
}

fn path_has_httpclient4_rewrite(path: &str) -> bool {
    path.contains(['?', '#']) || path.contains("//")
}

/// Walk locally known literal text and dataset cell fragments reachable from
/// `source` without touching the vault or using string markers.
fn walk_offline_secret_source(
    t: &Translator<'_>,
    source: &SecretSource,
    dataset: Option<&anvil_load::Dataset>,
    visit: &mut impl FnMut(&str),
) {
    struct OfflineWalker<'a, F> {
        ctx: &'a ExecutionContext,
        dataset: Option<&'a anvil_load::Dataset>,
        expansions: usize,
        visit: F,
    }

    impl<F: FnMut(&str)> OfflineWalker<'_, F> {
        fn walk_inner(&mut self, input: &str, stack: &mut Vec<String>, depth: usize) {
            if !input.contains("{{") {
                (self.visit)(input);
                return;
            }
            if depth > SecretWalker::MAX_DEPTH {
                return;
            }
            let mut rest = input;
            while let Some(open) = rest.find("{{") {
                (self.visit)(&rest[..open]);
                let after = &rest[open + 2..];
                let Some(close) = after.find("}}") else {
                    (self.visit)(&rest[open..]);
                    return;
                };
                let expr = after[..close].trim();
                rest = &after[close + 2..];
                if expr.starts_with('$') || expr.is_empty() || stack.iter().any(|s| s == expr) {
                    continue;
                }
                if self.expansions >= SecretWalker::MAX_EXPANSIONS {
                    return;
                }
                self.expansions += 1;
                if let Some(ds) = self.dataset.filter(|_| self.ctx.scope.is_none())
                    && let Some(col_idx) = ds.columns.iter().rposition(|c| c == expr)
                {
                    for cell in ds.rows.iter().filter_map(|row| row.get(col_idx).and_then(|c| c.as_deref())) {
                        (self.visit)(cell);
                    }
                } else if expr == "anvil.iteration" || expr == "anvil.vu" {
                    continue;
                } else if let Some((li, vi, entry)) =
                    self.ctx.var_layers.iter().enumerate().rev().find_map(|(li, layer)| {
                        layer.vars.iter().enumerate().rev().find(|(_, v)| v.name == expr).map(|(vi, v)| (li, vi, v))
                    })
                {
                    if self.ctx.secrets.variable_secret(li, vi).is_some() || entry.value == DEFERRED_SECRET_VALUE {
                        continue;
                    }
                    if entry.literal {
                        (self.visit)(&entry.value);
                    } else {
                        stack.push(expr.to_string());
                        self.walk_inner(&entry.value, stack, depth + 1);
                        stack.pop();
                    }
                }
            }
            (self.visit)(rest);
        }
    }

    match source {
        SecretSource::Literal(s) => visit(s),
        SecretSource::Vault { .. } => {}
        SecretSource::VariableEntry { step, layer, var } => {
            let ctx = t.contexts[*step];
            let entry = &ctx.var_layers[*layer].vars[*var];
            if ctx.secrets.variable_secret(*layer, *var).is_some() || entry.value == DEFERRED_SECRET_VALUE {
                return;
            }
            if entry.literal {
                visit(&entry.value);
            } else {
                let mut stack = vec![entry.name.clone()];
                OfflineWalker { ctx, dataset, expansions: 0, visit }.walk_inner(&entry.value, &mut stack, 1);
            }
        }
        SecretSource::Template { step, template } => {
            let ctx = t.contexts[*step];
            let mut stack = Vec::new();
            OfflineWalker { ctx, dataset, expansions: 0, visit }.walk_inner(template, &mut stack, 0);
        }
    }
}

/// Validate a secret property used in an HTTP header value without touching
/// the vault when `include_secrets` is `false`. Recursively inspects locally
/// known fragments and dataset references inside secret variable/template
/// chains even when those chains also reference deferred vault secrets.
fn secret_has_invalid_header_fragment(
    t: &Translator<'_>,
    idx: usize,
    dataset: Option<&anvil_load::Dataset>,
    resolved_secret_values: &HashMap<usize, Zeroizing<String>>,
    include_secrets: bool,
) -> bool {
    if let Some(val) = resolved_secret_values.get(&idx) {
        return !is_valid_ascii_header_value(val);
    }
    if include_secrets {
        return false;
    }
    let mut invalid = false;
    walk_offline_secret_source(t, &t.secrets.props[idx].source, dataset, &mut |lit| {
        if !invalid && !is_valid_ascii_header_value(lit) {
            invalid = true;
        }
    });
    invalid
}

/// Validate a secret property used in a Basic auth username without touching
/// the vault when `include_secrets` is `false`. Returns `(has_colon, non_ascii)`.
fn secret_basic_user_problems(
    t: &Translator<'_>,
    idx: usize,
    dataset: Option<&anvil_load::Dataset>,
    resolved_secret_values: &HashMap<usize, Zeroizing<String>>,
    include_secrets: bool,
) -> (bool, bool) {
    if let Some(val) = resolved_secret_values.get(&idx) {
        return (val.contains(':'), !val.is_ascii());
    }
    if include_secrets {
        return (false, false);
    }
    let mut has_colon = false;
    let mut non_ascii = false;
    walk_offline_secret_source(t, &t.secrets.props[idx].source, dataset, &mut |lit| {
        has_colon |= lit.contains(':');
        non_ascii |= !lit.is_ascii();
    });
    (has_colon, non_ascii)
}

/// Resolve a secret source without touching the vault (used for export-time
/// validation when `include_secrets` is `false`). Returns `None` if resolving
/// the source would require reading any vault-backed secret.
fn resolve_secret_without_vault(t: &Translator<'_>, source: &SecretSource) -> Option<Zeroizing<String>> {
    match source {
        SecretSource::Literal(s) => Some(Zeroizing::new(s.clone())),
        SecretSource::Vault { .. } => None,
        SecretSource::VariableEntry { step, layer, var } => {
            let ctx = t.contexts[*step];
            if ctx.secrets.variable_secret(*layer, *var).is_some() {
                return None;
            }
            let r = Resolver::new(ctx.var_layers.clone(), None);
            let val = r.resolve_entry(*layer, *var, "variables").ok()?;
            if val.contains(DEFERRED_SECRET_VALUE) {
                return None;
            }
            Some(Zeroizing::new(val))
        }
        SecretSource::Template { step, template } => {
            let ctx = t.contexts[*step];
            let r = Resolver::new(ctx.var_layers.clone(), None);
            let val = r.resolve(template, "variables").ok()?;
            if val.contains(DEFERRED_SECRET_VALUE) {
                return None;
            }
            Some(Zeroizing::new(val))
        }
    }
}

fn resolve_secret(
    t: &Translator<'_>,
    source: &SecretSource,
    purpose: &str,
    dataset: Option<&anvil_load::Dataset>,
    chain: bool,
) -> Result<Zeroizing<String>, Reason> {
    let real = |ctx: &ExecutionContext| Resolver::new(ctx.var_layers.clone(), None).with_secrets(ctx.secrets.clone());
    let mode = SecretWalkMode::StaticProperty { purpose, check_unexpanded_vault_limit: true };
    match source {
        SecretSource::VariableEntry { step, layer, var } => {
            let ctx = t.contexts[*step];
            let r = real(ctx);
            SecretWalker::new(t, *step, dataset, chain, Some(&r), mode).walk_entry(*layer, *var)?;
            r.resolve_entry(*layer, *var, "variables").map(Zeroizing::new).map_err(|_| {
                reason(
                    None,
                    "secret_unavailable",
                    format!("{purpose}: could not resolve a secret value; check the vault and active variables"),
                )
            })
        }
        SecretSource::Template { step, template } => {
            let ctx = t.contexts[*step];
            let r = real(ctx);
            SecretWalker::new(t, *step, dataset, chain, Some(&r), mode).walk_root(template)?;
            r.resolve(template, "credential").map(Zeroizing::new).map_err(|_| {
                reason(
                    None,
                    "secret_unavailable",
                    format!("{purpose}: could not resolve a secret value; check the vault and active variables"),
                )
            })
        }
        SecretSource::Vault { step, secret } => {
            let ctx = t.contexts[*step];
            let raw = ctx.secrets.resolve(secret).map_err(|e| reason(None, "secret_unavailable", format!("{purpose}: {e}")))?;
            // Match `anvil_engine::http_exec::resolve_auth`, which expands
            // resolved `SensitiveValue::Secret` strings as templates in the
            // request's variable scope.
            if raw.contains("{{") {
                let r = real(ctx);
                SecretWalker::new(t, *step, dataset, chain, Some(&r), mode).walk_root(&raw)?;
                r.resolve(&raw, "credential").map(Zeroizing::new).map_err(|_| {
                    reason(
                        None,
                        "secret_unavailable",
                        format!("{purpose}: could not resolve a secret value; check the vault and active variables"),
                    )
                })
            } else {
                Ok(raw)
            }
        }
        SecretSource::Literal(value) => Ok(Zeroizing::new(value.clone())),
    }
}

/// Whether JMeter's HttpClient 4 sampler would rewrite an explicit static
/// `Host` header value (appending a non-default sampler port when the header
/// has no port, stripping an explicit default port `:80`/`:443`, or
/// normalizing non-canonical port text such as `:08080` or `:+8080`).
fn host_header_rewritten_by_hc4(raw: &str, scheme: &str, target_port: u16) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return true;
    }
    let parse_canonical_port = |p: &str| -> Option<u16> {
        let port = p.parse::<u16>().ok()?;
        (port.to_string() == p).then_some(port)
    };
    let explicit_port: Option<u16> = if let Some(rest) = s.strip_prefix('[') {
        let Some((_, after)) = rest.split_once(']') else { return true };
        if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            let Some(port) = parse_canonical_port(p) else { return true };
            Some(port)
        } else {
            return true;
        }
    } else if let Some((_, p)) = s.split_once(':') {
        let Some(port) = parse_canonical_port(p) else { return true };
        Some(port)
    } else {
        None
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    match explicit_port {
        None => target_port != default_port,
        Some(p) => p == default_port,
    }
}

/// Native `http::HeaderValue` validity restricted to ASCII because JMeter's
/// HttpClient 4 header serializer truncates non-ASCII `char`s to low bytes.
fn is_valid_ascii_header_value(s: &str) -> bool {
    s.is_ascii() && http::HeaderValue::from_str(s).is_ok()
}

/// Strip a literal `#fragment` body (everything after the first `#` outside
/// `{{...}}`) from a raw URL template, keeping the `#` delimiter itself so
/// `parse_target`'s leading `.trim()` still stops before any whitespace
/// immediately preceding `#`. `parse_target` always discards fragments, so
/// omitting the literal fragment body from the marker-substituted copy avoids
/// 15-byte marker bloat while `verify_native_preparation` and `SecretWalker`
/// still validate the full URL.
fn strip_literal_url_fragment(url: &str) -> &str {
    enum State {
        Outer,
        Open1,
        Inner { first_hash: Option<usize> },
        Close1 { first_hash: Option<usize> },
    }
    let mut state = State::Outer;
    for (i, &b) in url.as_bytes().iter().enumerate() {
        state = match (state, b) {
            (State::Outer | State::Open1, b'#') => return &url[..i + 1],
            (State::Outer, b'{') => State::Open1,
            (State::Outer, _) => State::Outer,
            (State::Open1, b'{') => State::Inner { first_hash: None },
            (State::Open1, _) => State::Outer,
            (State::Inner { first_hash }, b'}') => State::Close1 { first_hash },
            (State::Inner { first_hash }, b'#') => State::Inner { first_hash: first_hash.or(Some(i)) },
            (State::Inner { first_hash }, _) => State::Inner { first_hash },
            (State::Close1 { .. }, b'}') => State::Outer,
            (State::Close1 { first_hash }, b'#') => State::Inner { first_hash: first_hash.or(Some(i)) },
            (State::Close1 { first_hash }, _) => State::Inner { first_hash },
        };
    }
    match state {
        State::Inner { first_hash: Some(h) } | State::Close1 { first_hash: Some(h) } => &url[..h + 1],
        _ => url,
    }
}

fn closed_max_iterations(stages: &[anvil_domain::load::Stage], think_time_ms: u64) -> Option<u64> {
    if think_time_ms == 0 {
        return None;
    }
    let total_secs: u128 = stages.iter().map(|s| u128::from(s.duration_secs)).sum();
    let (mut cur, mut time, mut max_iters) = (0u64, 0u128, 0u128);
    for s in stages {
        if s.target > cur && total_secs > time {
            let active_ms = total_secs.saturating_sub(time).saturating_mul(1000);
            let per_vu = active_ms.div_ceil(u128::from(think_time_ms));
            max_iters = max_iters.saturating_add(u128::from(s.target - cur).saturating_mul(per_vu));
            cur = s.target;
        }
        time = time.saturating_add(u128::from(s.duration_secs));
    }
    u64::try_from(max_iters).ok()
}

fn open_total_arrivals(stages: &[anvil_domain::load::Stage]) -> u128 {
    let mut prev_rate = 0u128;
    let mut total_area_twice = 0u128;
    for s in stages {
        let target = u128::from(s.target);
        let dur = u128::from(s.duration_secs);
        if dur > 0 {
            total_area_twice = total_area_twice.saturating_add(prev_rate.saturating_add(target).saturating_mul(dur));
        }
        prev_rate = target;
    }
    total_area_twice.div_ceil(2)
}

/// The dataset as CSV: a header row of the column names, every cell quoted.
fn dataset_to_csv(d: &anvil_load::Dataset) -> Vec<u8> {
    fn cell(s: &str) -> String {
        format!("\"{}\"", s.replace('"', "\"\""))
    }
    let mut out = String::new();
    out.push_str(&d.columns.iter().map(|c| cell(c)).collect::<Vec<_>>().join(","));
    out.push('\n');
    for row in &d.rows {
        out.push_str(&row.iter().map(|v| cell(v.as_deref().unwrap_or(""))).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out.into_bytes()
}

#[cfg(test)]
thread_local! {
    static OVERWRITTEN_ROW_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod secret_walker_tests {
    use super::*;
    use anvil_domain::Timestamp;
    use anvil_domain::request::{KeyValue, RequestSpec};
    use anvil_domain::settings::RedirectPolicy;
    use anvil_load::{Dataset, DatasetFormat};

    #[test]
    fn overwritten_header_per_row_fallback_runs_once_per_frame_with_empty_refs_and_zero_width_columns() {
        let mut spec = RequestSpec::http("GET", "http://example.test/items");
        spec.headers.push(KeyValue::new(
            "Authorization",
            format!("{{{{pad}}}}{{{{col}}}}{{{{anvil.iteration}}}}{}{}", "{{empty}}".repeat(200), "{{empty_col}}".repeat(200)),
        ));
        spec.auth = AuthConfig::Bearer { token: SensitiveValue::template("real-token"), prefix: "Bearer".into() };
        spec.settings.redirects = Some(RedirectPolicy { follow: false, max: 0, forward_credentials_cross_origin: false });

        let id = Id::new();
        let mut ctx = ExecutionContext::standalone(spec);
        ctx.request_id = Some(id);
        ctx.isolation = "ws-unit-test".into();
        ctx.var_layers = vec![VarLayer {
            label: "workspace".into(),
            vars: vec![
                VarEntry { name: "pad".into(), value: "a".repeat(8 * 1024 * 1024 - 8), secret: true, literal: true },
                VarEntry { name: "empty".into(), value: String::new(), secret: false, literal: true },
            ],
        }];

        let csv = format!("col,empty_col\n1234567,\n{}", "ab,\n".repeat(999));
        let ds = Dataset::parse(DatasetFormat::Csv, csv.as_bytes().to_vec()).expect("valid dataset");
        let plan = LoadPlan {
            id: Id::new(),
            workspace_id: Id::new(),
            name: "row-scan-plan".into(),
            workload: Workload::Iterations { iterations: 1000, concurrency: 1 },
            chain: vec![id],
            mix: vec![],
            dataset_id: None,
            environment_id: None,
            connection_mode: ConnectionMode::Persistent,
            warmup_secs: 0,
            abort: None,
            seed: 1,
            trusted: true,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        let mut requests = HashMap::new();
        requests.insert(id, ctx);
        let mut request_names = HashMap::new();
        request_names.insert(id, "row-scan".into());
        let job = LoadJob { requests, dataset: Some(ds) };

        OVERWRITTEN_ROW_SCANS.with(|c| c.set(0));
        let res = export(&ExportInput { plan: &plan, job: &job, request_names: &request_names }, &ExportOptions::default());
        assert!(res.is_ok(), "near-boundary overwritten header with empty refs and zero-width column must succeed");
        assert_eq!(
            OVERWRITTEN_ROW_SCANS.with(|c| c.get()),
            1,
            "per-row fallback must run exactly once for the frame rather than per substitution"
        );
    }

    #[test]
    fn strip_literal_url_fragment_handles_utf8_trailing_space_and_unterminated_braces() {
        assert_eq!(strip_literal_url_fragment("http://example.test/café#anchor"), "http://example.test/café#");
        assert_eq!(strip_literal_url_fragment("http://example.test/café"), "http://example.test/café");
        assert_eq!(strip_literal_url_fragment("http://example.test/items #anchor"), "http://example.test/items #");
        assert_eq!(strip_literal_url_fragment("http://example.test/{{a#b}}#frag"), "http://example.test/{{a#b}}#");
        assert_eq!(strip_literal_url_fragment("http://example.test/{{x}}{{y}}#frag"), "http://example.test/{{x}}{{y}}#");
        assert_eq!(strip_literal_url_fragment("http://example.test/{{unterminated#frag"), "http://example.test/{{unterminated#");
        assert_eq!(strip_literal_url_fragment("http://example.test/{{unterminated"), "http://example.test/{{unterminated");
        assert_eq!(strip_literal_url_fragment("http://example.test/{#frag"), "http://example.test/{#");
        assert_eq!(strip_literal_url_fragment("http://example.test/{{}#frag"), "http://example.test/{{}#");
    }
}
