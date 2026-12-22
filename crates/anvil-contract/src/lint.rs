//! Running a [`RuleSet`] over a [`Spec`].

use crate::checks::excerpt;
use crate::checks::show;
use crate::json_path::{TooMuch, Work};
use crate::locate::ptr;
use crate::model::{Direction, Media, Model, Target, TargetKind};
use crate::ruleset::{Assertion, FieldToken, Given, Rule, RuleSet, RulesetSummary, Severity};
use crate::schema::{self, Scanned};
use crate::spec::{Meter, Reach, Spec};
use anvil_import::Dialect;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::BuildHasher as _;

/// Examples validated per lint (each compiles a validator).
pub const MAX_EXAMPLE_CHECKS: usize = 1_000;
/// Schema members and items scanned by all the example checks of a lint
/// together (each compile scans, bundles and builds its schema).
pub const MAX_EXAMPLE_SCAN_STEPS: usize = 20 * schema::MAX_SCAN_STEPS;
/// Bytes of schema member names and strings scanned, and so copied, by all
/// the example checks of a lint together: in the same ratio to
/// [`MAX_EXAMPLE_SCAN_STEPS`] as one compile's limits.
pub const MAX_EXAMPLE_SCAN_BYTES: usize = 20 * schema::MAX_SCAN_BYTES;
/// Both of those.
pub const MAX_EXAMPLE_SCAN: Scanned = Scanned { steps: MAX_EXAMPLE_SCAN_STEPS, bytes: MAX_EXAMPLE_SCAN_BYTES };
/// Bytes that following the `$ref`s of named examples may cost in all (see
/// [`Spec::resolve_within`]); examples past it are counted, not checked.
const MAX_EXAMPLE_REF_BYTES: usize = crate::model::MAX_MODEL_VIEW_BYTES;
/// Steps the JSONPaths of all the rules of a lint may take together,
/// including the copy of each selected node that a rule looks at.
pub const MAX_JSON_PATH_STEPS: u64 = 2 * crate::json_path::MAX_STEPS;
/// Findings collected before sorting; later ones are only counted.
const MAX_COLLECTED: usize = 100_000;
/// Text of those findings together, which includes a copy of the rule's
/// texts in each; findings past it are only counted.
const MAX_COLLECTED_BYTES: usize = 128 * 1024 * 1024;
/// Characters of a finding's message.
pub const MAX_MESSAGE_CHARS: usize = 8_000;
/// Characters a placeholder of a rule's `message` inserts.
pub const MAX_INSERTED_CHARS: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintOptions {
    /// Findings kept; the rest are counted but dropped.
    pub max_findings: usize,
    /// Check `example`/`examples` of bodies against their schemas (the
    /// `example_errors` field). Off, that field is always empty.
    pub validate_examples: bool,
}

impl Default for LintOptions {
    fn default() -> Self {
        LintOptions { max_findings: 5_000, validate_examples: true }
    }
}

/// Where a finding is, in the document and in its source text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintFinding {
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    /// RFC 6901 JSON Pointer of the object to change.
    pub pointer: String,
    /// 1-based line and column in the source, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub target: TargetKind,
    /// What the finding is about: `GET /pets`, `schema Pet`, …
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_fix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
    /// Name of the ruleset that defined the rule.
    pub ruleset: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SeverityCounts {
    pub error: usize,
    pub warn: usize,
    pub info: usize,
    pub hint: usize,
}

impl SeverityCounts {
    fn add(&mut self, s: Severity) {
        match s {
            Severity::Error => self.error += 1,
            Severity::Warn => self.warn += 1,
            Severity::Info => self.info += 1,
            Severity::Hint => self.hint += 1,
        }
    }

    /// Findings at `threshold` or above.
    pub fn at_least(&self, threshold: Severity) -> usize {
        [(Severity::Error, self.error), (Severity::Warn, self.warn), (Severity::Info, self.info), (Severity::Hint, self.hint)]
            .iter()
            .filter(|(s, _)| *s >= threshold)
            .map(|(_, n)| n)
            .sum()
    }
}

/// The linted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub dialect: Dialect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_version: Option<String>,
    pub sha256: String,
    pub size_bytes: u64,
    pub operations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintReport {
    pub spec: SpecSummary,
    pub rulesets: Vec<RulesetSummary>,
    /// Rules that applied to this dialect and ran.
    pub rules_run: usize,
    /// Rules skipped because of their `formats`.
    pub rules_skipped: usize,
    /// Counts of every finding, including any dropped past the limit.
    pub counts: SeverityCounts,
    /// Most severe first, then in document order.
    pub findings: Vec<LintFinding>,
    /// Findings dropped past [`LintOptions::max_findings`].
    pub dropped: usize,
    /// Locations of `$ref`s that could not be followed (external, dangling,
    /// cyclic or too deep; at most 1,000). The objects behind them were not
    /// checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_refs: Vec<String>,
    #[serde(default)]
    pub unresolved_ref_count: usize,
    /// Body examples not checked: their schemas use unsupported features,
    /// cannot be compiled, or exceed the validation/scanning work limits.
    #[serde(default)]
    pub examples_not_checked: usize,
    /// Operations left out because the description is too large to lint
    /// completely (see `model::MAX_MODEL_WORK`).
    #[serde(default)]
    pub skipped_operations: usize,
    /// The description or a custom schema instance exceeded a work limit;
    /// some operations, fields, or rule checks were not completed.
    #[serde(default)]
    pub incomplete: bool,
}

impl LintReport {
    /// Whether no finding reaches `threshold` (`None`: always passes).
    /// What was left out (`skipped_operations`, `incomplete`) is not
    /// considered: the CLI refuses such a report unless told to accept it.
    pub fn passes(&self, threshold: Option<Severity>) -> bool {
        threshold.is_none_or(|t| self.counts.at_least(t) == 0)
    }
}

/// Lint `spec` with `rules`.
pub fn lint(spec: &Spec, rules: &RuleSet, opts: &LintOptions) -> LintReport {
    lint_within(spec, rules, opts, MAX_JSON_PATH_STEPS)
}

/// [`lint`] with `json_path_steps` in place of [`MAX_JSON_PATH_STEPS`].
fn lint_within(spec: &Spec, rules: &RuleSet, opts: &LintOptions, json_path_steps: u64) -> LintReport {
    let mut paths = Work::new(json_path_steps);
    let mut checker = ExampleChecker {
        budget: if opts.validate_examples { MAX_EXAMPLE_CHECKS } else { 0 },
        not_checked: 0,
        compiled: HashMap::new(),
        compiles: 0,
        scanned: Scanned::default(),
        scan_budget: MAX_EXAMPLE_SCAN,
        refs: Meter::new(MAX_EXAMPLE_REF_BYTES),
    };
    let mut examples = |m: &Media<'_>, dir: Direction| checker.check(spec, m, dir);
    let model = Model::build(spec, &mut examples);
    let mut out = Collector::new(spec, MAX_COLLECTED_BYTES);
    let (mut run, mut skipped) = (0, 0);
    for rule in &rules.rules {
        if !rule.applies_to(spec.dialect) {
            skipped += 1;
            continue;
        }
        run += 1;
        match &rule.given {
            Given::Targets(kinds) => {
                for kind in kinds {
                    for t in model.of_kind(*kind) {
                        apply(spec, rule, t, &mut out);
                    }
                }
            }
            Given::JsonPath { path, source } => {
                // The view, and what each check reads of it.
                let copies = 1 + rule.conditions.len() as u64 + rule.then.len() as u64;
                let checked = path.for_each(&spec.root, &mut paths, |pointer, node, paths| {
                    paths.text(pointer.len())?;
                    charge_copies(node, copies, paths)?;
                    let view = match node {
                        Value::Object(o) => o.clone(),
                        other => {
                            let mut m = Map::new();
                            m.insert("value".into(), other.clone());
                            m
                        }
                    };
                    let t = Target { kind: TargetKind::Node, label: pointer_label(pointer), pointer: pointer.to_string(), view };
                    apply(spec, rule, &t, &mut out);
                    Ok(())
                });
                if let Err(e) = checked {
                    out.incomplete = true;
                    let t = Target { kind: TargetKind::Node, label: pointer_label(""), pointer: String::new(), view: Map::new() };
                    out.push(rule, &t, String::new(), format!("the rule was not checked everywhere: `given: {source}`: {e}"));
                }
            }
        }
    }
    let mut findings = out.findings;
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.line.unwrap_or(u32::MAX).cmp(&b.line.unwrap_or(u32::MAX)))
            .then(a.column.cmp(&b.column))
            .then(a.rule.cmp(&b.rule))
            .then(a.message.cmp(&b.message))
    });
    let skipped_operations = model.skipped_operations;
    let incomplete = model.incomplete || out.incomplete;
    let examples_not_checked = checker.not_checked;
    let (unresolved_refs, unresolved_ref_count) = spec.unresolved();
    let mut dropped = out.dropped;
    if findings.len() > opts.max_findings {
        dropped += findings.len() - opts.max_findings;
        findings.truncate(opts.max_findings);
    }
    LintReport {
        spec: SpecSummary {
            title: spec.title().map(str::to_string),
            version: spec.version(),
            dialect: spec.dialect,
            declared_version: spec.declared_version.clone(),
            sha256: spec.sha256.clone(),
            size_bytes: spec.size_bytes,
            operations: model.of_kind(TargetKind::Operation).count(),
        },
        rulesets: rules.sources.clone(),
        rules_run: run,
        rules_skipped: skipped,
        counts: out.counts,
        findings,
        dropped,
        unresolved_refs,
        unresolved_ref_count,
        examples_not_checked,
        skipped_operations,
        incomplete,
    }
}

/// Charge `copies` copies of `v`: a copied value takes longer than one that
/// is only looked at.
fn charge_copies(v: &Value, copies: u64, work: &mut Work) -> Result<(), TooMuch> {
    work.charge(4 * copies)?;
    match v {
        Value::String(s) => work.text(s.len().saturating_mul(copies as usize)),
        Value::Array(items) => items.iter().try_for_each(|v| charge_copies(v, copies, work)),
        Value::Object(fields) => fields.iter().try_for_each(|(k, v)| {
            work.text(k.len().saturating_mul(copies as usize))?;
            charge_copies(v, copies, work)
        }),
        _ => Ok(()),
    }
}

fn pointer_label(pointer: &str) -> String {
    if pointer.is_empty() { "document".into() } else { pointer.to_string() }
}

struct Collector<'a> {
    spec: &'a Spec,
    findings: Vec<LintFinding>,
    counts: SeverityCounts,
    /// Hashes of the findings collected.
    seen: HashSet<u64>,
    /// Bytes of text the findings may still take.
    room: usize,
    dropped: usize,
    incomplete: bool,
}

/// A selected field value and the pointer it came from, when known. A value
/// of the document or of the target's view is borrowed, not copied.
struct Selected<'v> {
    value: Option<Cow<'v, Value>>,
    pointer: Option<String>,
}

fn apply(spec: &Spec, rule: &Rule, t: &Target, out: &mut Collector<'_>) {
    let sibling = |name: &str| -> Option<Value> { t.view.get(name).cloned() };
    for c in &rule.conditions {
        let selected = select(spec, t, c);
        if selected.iter().any(|s| {
            let (reason, skipped) = c.function.evaluate_reporting_skip(s.value.as_deref(), &sibling);
            out.incomplete |= skipped;
            reason.is_some()
        }) {
            return;
        }
    }
    for a in &rule.then {
        for s in select(spec, t, a) {
            let (reason, skipped) = a.function.evaluate_reporting_skip(s.value.as_deref(), &sibling);
            out.incomplete |= skipped;
            let Some(reason) = reason else { continue };
            let pointer = s.pointer.unwrap_or_else(|| t.pointer.clone());
            // A Swagger 2.0 synthetic target keys itself `…#suffix`.
            let pointer = pointer.split('#').next().unwrap_or("").to_string();
            let field = a.field.as_ref().map(|f| f.source.clone()).unwrap_or_default();
            let message = match &rule.message {
                Some(m) => render(m, rule, t, &field, s.value.as_deref(), &reason),
                None if field.is_empty() => excerpt(MAX_MESSAGE_CHARS, |out| write!(out, "{}: {reason}", t.label)),
                None => excerpt(MAX_MESSAGE_CHARS, |out| write!(out, "{}: {field} {reason}", t.label)),
            };
            out.push(rule, t, pointer, message);
        }
    }
}

impl<'a> Collector<'a> {
    fn new(spec: &'a Spec, room: usize) -> Self {
        Collector { spec, findings: vec![], counts: SeverityCounts::default(), seen: HashSet::new(), room, dropped: 0, incomplete: false }
    }

    fn push(&mut self, rule: &Rule, t: &Target, pointer: String, message: String) {
        // One finding per rule and place: a shared (`$ref`) object is
        // reported once, where it is defined.
        let hash = self.seen.hasher().hash_one((&rule.id, &pointer, &message));
        if self.seen.contains(&hash) {
            return;
        }
        self.counts.add(rule.severity);
        let rule_texts = [&rule.how_to_fix, &rule.docs_url].into_iter().flatten().map(String::len).sum::<usize>();
        let size = rule.id.len() + rule.ruleset.len() + rule_texts + t.label.len() + pointer.len() + message.len();
        if self.findings.len() >= MAX_COLLECTED || size > self.room {
            self.dropped += 1;
            return;
        }
        self.seen.insert(hash);
        self.room -= size;
        let pos = self.spec.position(&pointer);
        self.findings.push(LintFinding {
            rule: rule.id.clone(),
            severity: rule.severity,
            message,
            pointer,
            line: pos.map(|p| p.line),
            column: pos.map(|p| p.column),
            target: t.kind,
            label: t.label.clone(),
            how_to_fix: rule.how_to_fix.clone(),
            docs_url: rule.docs_url.clone(),
            ruleset: rule.ruleset.clone(),
        });
    }
}

/// Where a field path is while it is walked: the target's view, or a value
/// of the view or of the document.
#[derive(Clone, Copy)]
enum Place<'v> {
    View(&'v Map<String, Value>),
    Value(&'v Value),
}

impl<'v> Place<'v> {
    fn get(self, k: &str) -> Option<&'v Value> {
        match self {
            Place::View(m) => m.get(k),
            Place::Value(v) => v.get(k),
        }
    }

    fn members(self) -> Option<&'v Map<String, Value>> {
        match self {
            Place::View(m) => Some(m),
            Place::Value(v) => v.as_object(),
        }
    }

    /// The value here: borrowed, except the view itself, which is a map and
    /// not a value (it is small: the model's copy of a target).
    fn to_value(self) -> Cow<'v, Value> {
        match self {
            Place::View(m) => Cow::Owned(Value::Object(m.clone())),
            Place::Value(v) => Cow::Borrowed(v),
        }
    }
}

/// The values a field path selects on a target. The walk and what it selects
/// borrow the target's view or the document (for `raw.` fields, the original
/// object, however large, however many paths reach it); only a selected
/// view, which is not a value, is copied.
fn select<'v>(spec: &'v Spec, t: &'v Target, a: &Assertion) -> Vec<Selected<'v>> {
    let Some(field) = &a.field else {
        // No field: the function looks at the whole target.
        return vec![Selected { value: Some(Place::View(&t.view).to_value()), pointer: None }];
    };
    let (start, base): (Option<Place<'_>>, Option<String>) = if field.raw || t.kind == TargetKind::Node {
        let at = t.pointer.split('#').next().unwrap_or("");
        let start = if field.raw {
            spec.root.pointer(at).map(|v| match spec.reach(v, at) {
                Reach::Target(r) => Place::Value(spec.target_value(&r).unwrap_or(v)),
                Reach::Inline(_) | Reach::Unresolved => Place::Value(v),
            })
        } else {
            Some(Place::View(&t.view))
        };
        (start, Some(at.to_string()))
    } else {
        (Some(Place::View(&t.view)), None)
    };
    let mut cur = vec![(start, base)];
    for tok in &field.tokens {
        let mut next = vec![];
        for (place, pointer) in cur {
            match tok {
                FieldToken::Key(k) => next.push((place.and_then(|p| p.get(k)).map(Place::Value), pointer.map(|p| ptr(&p, k)))),
                FieldToken::Each => match place {
                    Some(Place::Value(Value::Array(items))) => {
                        for (i, v) in items.iter().enumerate() {
                            next.push((Some(Place::Value(v)), pointer.as_ref().map(|p| ptr(p, &i.to_string()))));
                        }
                    }
                    // An object's members; nothing to iterate otherwise.
                    Some(container) => {
                        for (k, v) in container.members().into_iter().flatten() {
                            next.push((Some(Place::Value(v)), pointer.as_ref().map(|p| ptr(p, k))));
                        }
                    }
                    None => {}
                },
            }
        }
        cur = next;
    }
    cur.into_iter()
        .map(|(place, pointer)| Selected {
            value: place.map(Place::to_value),
            // A pointer into the raw document is only useful where the value
            // exists.
            pointer: pointer.filter(|p| spec.root.pointer(p).is_some()),
        })
        .collect()
}

/// Fill `{{placeholders}}`: `value`, `field`, `reason`, `label`, `rule`,
/// `pointer`, and any scalar or list field of the target. What a placeholder
/// inserts and the whole message are cut at a fixed length.
fn render(template: &str, rule: &Rule, t: &Target, field: &str, value: Option<&Value>, reason: &str) -> String {
    let plain = |v: Option<&Value>| v.filter(|v| !v.is_null()).map(show_plain).unwrap_or_default();
    let cut = |text: &str| excerpt(MAX_INSERTED_CHARS, |out| out.write_str(text));
    excerpt(MAX_MESSAGE_CHARS, |out| {
        let mut rest = template;
        while let Some(open) = rest.find("{{") {
            out.write_str(&rest[..open])?;
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                return out.write_str(&rest[open..]);
            };
            out.write_str(&match after[..close].trim() {
                "value" => plain(value),
                "field" => cut(field),
                "reason" => cut(reason),
                "label" => cut(&t.label),
                "rule" => cut(&rule.id),
                "pointer" => cut(&t.pointer),
                other => plain(t.view.get(other)),
            })?;
            rest = &after[close + 2..];
        }
        out.write_str(rest)
    })
}

/// A value as message text: strings unquoted, lists of strings joined.
fn show_plain(v: &Value) -> String {
    match v {
        Value::String(s) => excerpt(MAX_INSERTED_CHARS, |out| out.write_str(s)),
        Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_string) => {
            let items = || a.iter().filter_map(Value::as_str);
            let separator = if items().any(|i| i.contains(' ')) { "; " } else { ", " };
            excerpt(MAX_INSERTED_CHARS, |out| out.list(items(), separator))
        }
        other => show(other),
    }
}

/// Validates body examples against their schemas. Each validation and each
/// compile attempt spends one unit of [`MAX_EXAMPLE_CHECKS`]; a schema is
/// compiled once per direction however many media types share it.
struct ExampleChecker {
    budget: usize,
    not_checked: usize,
    compiled: HashMap<(String, bool), Option<schema::CheckedValidator>>,
    /// Compiles attempted.
    compiles: usize,
    /// What those compiles scanned, and the limit.
    scanned: Scanned,
    scan_budget: Scanned,
    /// What following the references of named examples may cost.
    refs: Meter,
}

impl ExampleChecker {
    fn check(&mut self, spec: &Spec, m: &Media<'_>, dir: Direction) -> Vec<String> {
        let (Some(schema), Some(obj)) = (m.schema, m.object) else { return vec![] };
        // JSON as drift reads it (`text/json` included), and `*/*`.
        let json_media = crate::observe::is_json(&m.media_type) || crate::observe::essence(&m.media_type) == "*/*";
        let mut examples: Vec<(String, &Value)> = vec![];
        if spec.is_swagger2() {
            if let Some(v) = obj.get("examples").and_then(|e| e.get(&m.media_type)) {
                examples.push((format!("examples/{}", m.media_type), v));
            }
        } else {
            if let Some(v) = obj.get("example") {
                examples.push(("example".into(), v));
            }
            if let Some(map) = obj.get("examples").and_then(Value::as_object) {
                let base = ptr(&m.pointer, "examples");
                for (name, ex) in map {
                    let Some((ex, _)) = spec.resolve_within(ex, &ptr(&base, name), &mut self.refs) else {
                        // Past the budget for following references: counted,
                        // not checked.
                        if self.refs.exhausted() {
                            self.not_checked += 1;
                        }
                        continue;
                    };
                    if let Some(v) = ex.get("value").or_else(|| ex.get("dataValue")) {
                        examples.push((format!("examples/{name}"), v));
                    }
                }
            }
        }
        // A string example of a non-JSON media type is the serialized body.
        examples.retain(|(_, v)| json_media || !v.is_string());
        if examples.is_empty() {
            return vec![];
        }
        if self.budget == 0 {
            self.not_checked += examples.len();
            return vec![];
        }
        // Media types whose schema is only a `$ref` to the same target share
        // its validator. The key is the first hop, not the end of the chain:
        // in 3.1 and 3.2 an object with `$ref` and other keywords along the
        // way constrains the value too.
        let target = match schema.as_object() {
            Some(o) if o.len() == 1 => o.get("$ref").and_then(Value::as_str).and_then(crate::spec::internal_pointer),
            _ => None,
        };
        let key = (target.unwrap_or_else(|| m.schema_pointer.clone()), dir == Direction::Request);
        if !self.compiled.contains_key(&key) {
            self.budget -= 1;
            self.compiles += 1;
            let v = schema::compile_within_checked(spec, schema, dir, &mut self.scanned, self.scan_budget).ok();
            self.compiled.insert(key.clone(), v);
        }
        let Some(checked) = self.compiled.get(&key).and_then(Option::as_ref) else {
            self.not_checked += examples.len();
            return vec![];
        };
        let mut out = vec![];
        for (name, v) in examples {
            if self.budget == 0 {
                self.not_checked += 1;
                continue;
            }
            self.budget -= 1;
            match checked.plan.mode(v) {
                schema::CheckMode::Skip => self.not_checked += 1,
                schema::CheckMode::Generic => {
                    if !checked.validator.is_valid(v) {
                        out.push(format!("{name}: does not match schema (details omitted to bound error collection)"));
                    }
                }
                schema::CheckMode::Detailed => {
                    for e in checked.validator.iter_errors(v).take(3) {
                        let at = e.instance_path().to_string();
                        out.push(if at.is_empty() { format!("{name}: {e}") } else { format!("{name}: {e} at {at}") });
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn checker(scan_budget: Scanned) -> ExampleChecker {
        ExampleChecker {
            budget: MAX_EXAMPLE_CHECKS,
            not_checked: 0,
            compiled: HashMap::new(),
            compiles: 0,
            scanned: Scanned::default(),
            scan_budget,
            refs: Meter::new(MAX_EXAMPLE_REF_BYTES),
        }
    }

    #[test]
    fn collected_findings_are_limited_by_their_text() {
        let spec = Spec::parse(br#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {}}"#).unwrap();
        let rules = "anvil_ruleset: 1\nrules:\n  r:\n    given: info\n    how_to_fix: Set it.\n    then: { field: x, function: defined }\n";
        let rules = RuleSet::load(&[("t.yaml".into(), rules.into())]).unwrap();
        let rule = &rules.rules[0];
        let t = Target { kind: TargetKind::Info, label: "info".into(), pointer: "/info".into(), view: Map::new() };
        let mut out = Collector::new(&spec, 1_000);
        for i in 0..200 {
            // The second time it is the same finding.
            out.push(rule, &t, "/info".into(), format!("message {i:03}"));
            out.push(rule, &t, "/info".into(), format!("message {i:03}"));
        }
        let size = |f: &LintFinding| {
            f.rule.len() + f.ruleset.len() + f.how_to_fix.as_ref().unwrap().len() + f.label.len() + f.pointer.len() + f.message.len()
        };
        let kept: usize = out.findings.iter().map(size).sum();
        assert!(kept <= 1_000 && kept + size(&out.findings[0]) > 1_000, "{kept}");
        assert_eq!(out.seen.len(), out.findings.len());
        assert_eq!(out.dropped, 2 * (200 - out.findings.len()));
        assert_eq!(out.counts.warn, out.findings.len() + out.dropped);
        // One that was collected is still known.
        let (dropped, first) = (out.dropped, out.findings[0].message.clone());
        out.push(rule, &t, "/info".into(), first);
        assert_eq!(out.dropped, dropped);
    }

    #[test]
    fn raw_fields_borrow_the_document() {
        use crate::checks::Function;
        use crate::ruleset::FieldPath;
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
        "paths": {"/a": {"get": {"responses": {"200": {"description": "ok"}}}}}});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let mut no_examples = |_: &Media<'_>, _: Direction| -> Vec<String> { vec![] };
        let model = Model::build(&spec, &mut no_examples);
        let op = model.of_kind(TargetKind::Operation).next().unwrap();
        let a = Assertion { field: Some(FieldPath::parse("raw.responses").unwrap()), function: Function::Defined };
        let selected = select(&spec, op, &a);
        assert_eq!(selected.len(), 1);
        let Some(Cow::Borrowed(v)) = &selected[0].value else { panic!("the raw value was copied") };
        assert!(std::ptr::eq(*v, spec.root.pointer("/paths/~1a/get/responses").unwrap()));
        assert_eq!(selected[0].pointer.as_deref(), Some("/paths/~1a/get/responses"));
    }

    fn json_path_rule(id: &str, given: &str) -> String {
        format!("  {id}:\n    severity: warn\n    given: \"{given}\"\n    then: {{ field: zzz, function: defined }}\n")
    }

    #[test]
    fn a_json_path_rule_over_its_budget_is_reported_and_the_report_incomplete() {
        let nested = (0..60).fold(json!(1), |inner, _| json!([inner]));
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {}, "x-n": nested});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let rules = |text: String| RuleSet::load(&[("t.yaml".into(), format!("anvil_ruleset: 1\nrules:\n{text}").into_bytes())]).unwrap();
        let of = |r: &LintReport, rule: &str| r.findings.iter().filter(|f| f.rule == rule).cloned().collect::<Vec<_>>();

        let wide = rules(json_path_rule("ok", "$.info") + &json_path_rule("wide", "$..*..*..*..*") + &json_path_rule("later", "$.info"));
        let r = lint_within(&spec, &wide, &LintOptions::default(), 100_000);
        assert!(r.incomplete);
        assert_eq!(of(&r, "ok").len(), 1);
        let stopped = of(&r, "wide").into_iter().find(|f| f.pointer.is_empty()).expect("no finding says that the rule stopped");
        assert!(stopped.message.contains("not checked everywhere: `given: $..*..*..*..*`"), "{}", stopped.message);
        assert!(stopped.message.contains("stopped after 100000 steps"), "{}", stopped.message);
        // The budget is the lint's: nothing is left for a later rule.
        let later = of(&r, "later");
        assert_eq!(later.len(), 1);
        assert!(later[0].message.contains("not checked everywhere"), "{}", later[0].message);

        // An ordinary use of `..` stays far below it.
        let r = lint_within(&spec, &rules(json_path_rule("deep", "$..*")), &LintOptions::default(), 100_000);
        assert!(!r.incomplete, "{:?}", r.findings);
        assert_eq!(of(&r, "deep").len(), 4 + 60 + 2);
    }

    #[test]
    fn what_a_rule_copies_of_a_selected_node_is_charged() {
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {}, "x-n": {"text": "y".repeat(320_000)}});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let text = format!("anvil_ruleset: 1\nrules:\n{}", json_path_rule("copy", "$['x-n','x-n','x-n']"));
        let rules = RuleSet::load(&[("t.yaml".into(), text.into_bytes())]).unwrap();
        // Three times two copies of 10,000 steps.
        assert!(lint_within(&spec, &rules, &LintOptions::default(), 50_000).incomplete);
        assert!(!lint_within(&spec, &rules, &LintOptions::default(), 70_000).incomplete);
    }

    #[test]
    fn a_ref_with_constraining_siblings_is_its_own_validator() {
        // 3.1: X1 = Y plus `maximum: 5`. A refers to X1, B to Y.
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
        "components": {"schemas": {"Y": {"type": "integer"}, "X1": {"$ref": "#/components/schemas/Y", "maximum": 5}}},
        "paths": {
            "/a": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/X1"}, "example": 7}}}}}},
            "/b": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Y"}, "example": 7}}}}}}
        }});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let r = lint(&spec, &RuleSet::recommended(), &LintOptions::default());
        let bad: Vec<&str> = r.findings.iter().filter(|f| f.rule == "example-valid").map(|f| f.label.as_str()).collect();
        assert_eq!(bad, ["application/json in the 200 response of GET /a"], "{:#?}", r.findings);
    }

    #[test]
    fn compiles_share_one_scanning_budget() {
        // Each media type wraps the big schema, so none shares a validator.
        let mut paths = Map::new();
        for i in 0..100 {
            paths.insert(
                format!("/p{i}"),
                json!({"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
                    "schema": {"allOf": [{"$ref": "#/components/schemas/Big"}]}, "example": 3}}}}}}),
            );
        }
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths,
            "components": {"schemas": {"Big": {"type": "integer", "enum": (0..50_000).collect::<Vec<u32>>()}}}});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let mut checker = checker(Scanned { steps: 200_000, bytes: MAX_EXAMPLE_SCAN_BYTES });
        let mut examples = |m: &Media<'_>, dir: Direction| checker.check(&spec, m, dir);
        drop(Model::build(&spec, &mut examples));
        assert_eq!(checker.compiles, 100);
        assert!(checker.scanned.steps <= 200_000 + 50_010, "{:?}", checker.scanned);
        assert!(checker.not_checked >= 95, "{}", checker.not_checked);
    }

    #[test]
    fn compiles_share_one_byte_budget() {
        // A schema of three members, one a description of 1 MiB: few members,
        // but each compile copies the text. Each media type wraps it, so none
        // shares a validator.
        let mut paths = Map::new();
        for i in 0..100 {
            paths.insert(
                format!("/p{i}"),
                json!({"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
                    "schema": {"allOf": [{"$ref": "#/components/schemas/Long"}]}, "example": "x"}}}}}}),
            );
        }
        let long = json!({"type": "string", "maxLength": 3, "description": "d".repeat(1 << 20)});
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths,
            "components": {"schemas": {"Long": long}}});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let mut checker = checker(Scanned { steps: MAX_EXAMPLE_SCAN_STEPS, bytes: 10 << 20 });
        let mut examples = |m: &Media<'_>, dir: Direction| checker.check(&spec, m, dir);
        drop(Model::build(&spec, &mut examples));
        assert_eq!(checker.compiles, 100);
        // Members alone would not have stopped them; bytes did, after about
        // a few compiles (both inputs and completed bundles are charged).
        assert!(checker.scanned.steps < 2_000, "{:?}", checker.scanned);
        assert!(checker.scanned.bytes <= (11 << 20) + 10_000, "{:?}", checker.scanned);
        assert!(checker.not_checked >= 89, "{}", checker.not_checked);
    }

    #[test]
    fn media_types_sharing_a_schema_compile_it_once() {
        let mut paths = Map::new();
        for i in 0..1_000 {
            paths.insert(
                format!("/p{i}"),
                json!({"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Big"}, "example": 3}}}}}}),
            );
        }
        let doc = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths,
            "components": {"schemas": {"Big": {"type": "integer", "enum": (0..50_000).collect::<Vec<u32>>()}}}});
        let spec = Spec::parse(doc.to_string().as_bytes()).unwrap();
        let mut checker = checker(MAX_EXAMPLE_SCAN);
        let mut examples = |m: &Media<'_>, dir: Direction| checker.check(&spec, m, dir);
        let model = Model::build(&spec, &mut examples);
        assert_eq!(model.of_kind(TargetKind::MediaType).count(), 1_000);
        drop(model);
        assert_eq!(checker.compiles, 1);
        // The one compile spent a unit of the budget: the last example is
        // counted as not checked.
        assert_eq!(checker.not_checked, 1);
    }
}
