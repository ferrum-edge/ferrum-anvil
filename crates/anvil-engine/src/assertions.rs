//! Declarative assertions and response extraction. Assertion results are a
//! separate outcome dimension from transport and application status.

use crate::redact::Redactor;
use anvil_contract::json_path::{JsonPath, MAX_PATH_BYTES, MAX_STEPS, Work};
use anvil_contract::schema::linear_patterns;
use anvil_domain::assertions::*;
use anvil_domain::diagnostics::DiagnosticFinding;
use anvil_domain::execution::{ResponseRecord, StreamTranscript};
use anvil_domain::outcome::{ProtocolStatus, TransportState};
use anvil_domain::secret::redacted_excerpt;
use anvil_transport::session::{REDACT_LOOKAHEAD_BYTES, redact_then_cut};
use anvil_xml_limits::{XmlLimits, check_xml_limits};
use parking_lot::Mutex;
use std::cell::OnceCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// XML nodes an XPath assertion or extraction parses. A response body can be
/// up to 256 MiB, and the parsed tree costs more than the text.
const XPATH_MAX_NODES: u32 = 4_000_000;
/// What a response body may contain before it is parsed for XPath. The
/// parser compares each attribute with every earlier one on its element,
/// names and full namespace URIs; for each element that declares a namespace
/// it copies the n in scope, checking each against those already copied
/// (about n²/2 prefix comparisons); and it looks every element and prefixed
/// attribute name up among the namespaces in scope. With these bounds a body
/// of any size stays under about 2^22 attribute comparisons of at most
/// 768 bytes, 2^25 prefix comparisons of at most 64 bytes while copying
/// scopes, 8192 · 128 = 2^20 copied namespace references, and 129 comparisons
/// per name looked up: about 1.6·10^9 for the at most 12 million names that
/// 4 million nodes and 2^22 attribute pairs allow. A service that declares
/// the same prefix again on many sibling elements costs little per element.
const XPATH_XML_LIMITS: XmlLimits = XmlLimits {
    attributes_per_element: 256,
    attribute_pairs: 1 << 22,
    attribute_name_bytes: 256,
    xmlns_declarations: 8_192,
    xmlns_prefix_bytes: 64,
    xmlns_uri_bytes: 512,
    in_scope_namespaces: 128,
    namespace_scope_work: 1 << 26,
};
/// How a body over those bounds is reported.
const TOO_COMPLEX: &str = "XML too complex to evaluate safely";

/// JSON text of the values a JSONPath selects when there are several. A body
/// over this size has its own size as the limit, which values that do not
/// contain each other stay under.
const JSON_PATH_MAX_LIST_BYTES: usize = 16 * 1024 * 1024;
/// Characters of a body's value kept in an assertion's result, which is stored
/// with the execution and holds it twice (`actual` and `message`).
/// Comparisons read the whole value.
const MAX_ACTUAL_CHARS: usize = 64 * 1024;

/// Bytes the rules a [`CompiledRules`] keeps may be charged together, each
/// before it is compiled. The charges are estimates on the high side for the
/// default runtime, which has a worker thread per core, not a hard limit: see
/// [`schema_pattern_cost`] for what can take more.
/// 64 MiB holds about 35 patterns with groups, or 80 without; schemas with 20
/// to 40 patterns (at 10 cores); or some hundred small schemas without any:
/// more than an ordinary plan has, for a modest use of memory.
const KEPT_RULES_BYTES: usize = 64 * 1024 * 1024;
/// The compiled size a pattern is accepted up to, kept or not.
const PATTERN_SIZE: usize = 1 << 20;
/// The compiled size up to which a pattern is kept: room for several Unicode
/// classes (`\w` takes about 45 KiB).
const KEPT_PATTERN_SIZE: usize = 256 * 1024;
/// The same for each pattern of a schema, and the size of each of its lazy
/// DFAs. Classes are ASCII there, so this holds a few hundred characters. A
/// schema with a larger pattern is compiled at each use.
const KEPT_SCHEMA_PATTERN_SIZE: usize = 16 * 1024;
/// The `regex` crate's own limit on the one-pass automaton that it adds to a
/// pattern with groups or word boundaries.
const ONE_PASS_SIZE: usize = 1 << 20;

/// What a pattern compiled within `size` takes at most: automata for the
/// pattern, its reverse and the reverse of a prefix, each within `size`, and
/// the one-pass one.
fn pattern_cost(pattern: &str, size: usize) -> usize {
    let one_pass = pattern.contains('(') || pattern.contains("\\b") || pattern.contains("\\B");
    size.saturating_mul(3).saturating_add(if one_pass { ONE_PASS_SIZE } else { 0 }).saturating_add(text_cost(pattern))
}

/// What a text and the literals, syntax tree or error made from it take at
/// most: a JSONPath selector of two bytes becomes a node of about 200.
fn text_cost(text: &str) -> usize {
    text.len().saturating_mul(256).saturating_add(1024)
}

/// What a schema's pattern is estimated to take in a kept validator. A
/// validator also keeps what its patterns allocate while they match, once for
/// each thread that used them: three lazy DFAs, and for a text they give up on
/// the sets of states and the group offsets of each state. Not counted: the
/// threads of a runtime set to more than one per core and 8 (such as with
/// `TOKIO_WORKER_THREADS`), and the stack of the backtracking matcher, which
/// only runs without a lazy DFA, on a text of at most 128 bytes.
fn schema_pattern_cost(pattern: &str) -> usize {
    static THREADS: OnceLock<usize> = OnceLock::new();
    // A regex keeps its scratch by thread, in 8 stacks and one slot. The
    // cores are those of the default runtime, not a limit on the threads.
    let threads = *THREADS.get_or_init(|| std::thread::available_parallelism().map_or(16, |n| n.get()) + 8);
    let states = KEPT_SCHEMA_PATTERN_SIZE / 24;
    let groups = pattern.matches('(').count().saturating_add(1);
    let scratch = states.saturating_mul(groups.saturating_mul(32).saturating_add(32)).saturating_add(3 * KEPT_SCHEMA_PATTERN_SIZE);
    pattern_cost(pattern, KEPT_SCHEMA_PATTERN_SIZE).saturating_add(scratch.saturating_mul(threads))
}

/// What the validator of a usable `schema` takes at most, with its patterns:
/// for each value a node with its location, and one for each subschema that a
/// reference may copy.
fn validator_cost(schema: &serde_json::Value) -> usize {
    use serde_json::Value;
    let copies = anvil_contract::schema::measure_standalone(schema).unwrap_or(0);
    let mut cost = copies.saturating_mul(1024);
    let mut values = vec![(schema, 0usize)];
    while let Some((value, path)) = values.pop() {
        cost = cost.saturating_add(1024).saturating_add(path.saturating_mul(8));
        match value {
            Value::String(s) => cost = cost.saturating_add(s.len().saturating_mul(8)),
            Value::Array(items) => values.extend(items.iter().map(|v| (v, path.saturating_add(8)))),
            Value::Object(members) => {
                for (name, v) in members {
                    if let ("pattern", Value::String(pattern)) = (name.as_str(), v) {
                        cost = cost.saturating_add(schema_pattern_cost(pattern));
                    }
                    if let ("patternProperties", Value::Object(patterns)) = (name.as_str(), v) {
                        cost = patterns.keys().fold(cost, |sum, pattern| sum.saturating_add(schema_pattern_cost(pattern)));
                    }
                    values.push((v, path.saturating_add(name.len()).saturating_add(1)));
                }
            }
            _ => {}
        }
    }
    cost
}

fn compile_pattern(text: &str, size: usize) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(text).size_limit(size).build()
}

fn compile_schema(
    schema: &serde_json::Value,
    patterns: jsonschema::PatternOptions<jsonschema::Regex>,
) -> Result<jsonschema::Validator, String> {
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .with_pattern_options(patterns)
        .build(schema)
        .map_err(|e| format!("invalid schema: {e}"))
}

/// The rules of assertions and extractions in compiled form, by their exact
/// text. Each is compiled when it is first evaluated, once however many
/// executions share this, and a rule that does not compile keeps its error.
/// Nothing of a response is kept. A rule there is no room for
/// ([`KEPT_RULES_BYTES`]) is compiled at each use, with the same result.
#[derive(Default)]
pub struct CompiledRules {
    kept: Mutex<KeptRules>,
    /// Patterns, paths and validators compiled.
    #[cfg(test)]
    compiled: std::sync::atomic::AtomicUsize,
}

type Compiled<T> = OnceLock<Result<T, String>>;
/// `None`: compiled at each use, as it is larger than what is kept.
type CompiledIfSmall<T> = OnceLock<Option<Result<T, String>>>;

#[derive(Default)]
struct KeptRules {
    /// What the rules kept are charged, at most [`KEPT_RULES_BYTES`].
    bytes: usize,
    patterns: HashMap<String, Arc<CompiledIfSmall<regex::Regex>>>,
    paths: HashMap<String, Arc<Compiled<JsonPath>>>,
    schemas: HashMap<String, Arc<SchemaRule>>,
}

impl KeptRules {
    fn charge(&mut self, cost: usize) -> bool {
        let room = cost <= KEPT_RULES_BYTES.saturating_sub(self.bytes);
        if room {
            self.bytes += cost;
        }
        room
    }
}

/// The stages of a schema assertion that depend on the schema alone. Each
/// runs only once the one before it passed for some response, so a schema
/// whose checks are all skipped is never compiled.
#[derive(Default)]
struct SchemaRule {
    parsed: Compiled<serde_json::Value>,
    plan: Compiled<anvil_contract::schema::ValidationPlan>,
    validator: CompiledIfSmall<jsonschema::Validator>,
}

impl CompiledRules {
    fn count_compiled(&self) {
        #[cfg(test)]
        self.compiled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The rule kept for `text` in the map `of` picks, or a new one charged
    /// `cost`; `None` without room for it. The lock is released before
    /// anything is compiled.
    fn kept_rule<T: Default>(
        &self,
        text: &str,
        cost: usize,
        of: impl FnOnce(&mut KeptRules) -> &mut HashMap<String, Arc<T>>,
    ) -> Option<Arc<T>> {
        // Never kept, so not looked up either.
        if cost > KEPT_RULES_BYTES {
            return None;
        }
        let mut kept = self.kept.lock();
        // Charged first, and given back when the rule is there already.
        let room = kept.charge(cost);
        let rules = of(&mut kept);
        if let Some(rule) = rules.get(text).cloned() {
            if room {
                kept.bytes -= cost;
            }
            return Some(rule);
        }
        room.then(|| rules.entry(text.to_string()).or_default().clone())
    }

    fn with_pattern<R>(&self, text: &str, read: impl FnOnce(&regex::Regex) -> R) -> Result<R, String> {
        let cost = pattern_cost(text, KEPT_PATTERN_SIZE);
        if let Some(rule) = self.kept_rule(text, cost, |kept| &mut kept.patterns) {
            let compiled = rule.get_or_init(|| {
                self.count_compiled();
                let compiled = compile_pattern(text, KEPT_PATTERN_SIZE);
                if compiled.is_err() {
                    self.kept.lock().bytes -= cost - text_cost(text);
                }
                match compiled {
                    Err(regex::Error::CompiledTooBig(_)) => None,
                    compiled => Some(compiled.map_err(|e| format!("invalid pattern: {e}"))),
                }
            });
            match compiled {
                // A clone shares the automata and has its own scratch memory,
                // which goes with it: a kept pattern does not grow by use.
                Some(Ok(re)) => return Ok(read(&re.clone())),
                Some(Err(e)) => return Err(e.clone()),
                None => {}
            }
        }
        self.count_compiled();
        compile_pattern(text, PATTERN_SIZE).map(|re| read(&re)).map_err(|e| format!("invalid pattern: {e}"))
    }

    fn with_path<R>(&self, text: &str, read: impl FnOnce(&JsonPath) -> R) -> Result<R, String> {
        let parse = || {
            self.count_compiled();
            JsonPath::parse(text).map_err(|e| format!("invalid JSONPath: {e}"))
        };
        // The parser refuses a longer path by its length alone. The patterns
        // of a path are compiled for each evaluation, and not kept.
        if text.len() <= MAX_PATH_BYTES
            && let Some(rule) = self.kept_rule(text, text_cost(text), |kept| &mut kept.paths)
        {
            return rule.get_or_init(parse).as_ref().map(read).map_err(String::clone);
        }
        parse().map(|path| read(&path))
    }

    /// The kept rule of a schema, charged for its text and for the parsed
    /// schema and the plan's copy of it.
    fn schema(&self, text: &str) -> Option<Arc<SchemaRule>> {
        self.kept_rule(text, text_cost(text).saturating_add(4096), |kept| &mut kept.schemas)
    }

    /// The validator to keep for a usable `schema`, or its error; `None` when
    /// there is no room for it or a pattern of it is larger than what is kept.
    /// In the last case also the validator, for the evaluation that asked.
    fn kept_validator(&self, schema: &serde_json::Value) -> (Option<Result<jsonschema::Validator, String>>, Option<jsonschema::Validator>) {
        let cost = validator_cost(schema);
        if !self.kept.lock().charge(cost) {
            return (None, None);
        }
        self.count_compiled();
        let small = linear_patterns().size_limit(KEPT_SCHEMA_PATTERN_SIZE).dfa_size_limit(KEPT_SCHEMA_PATTERN_SIZE);
        if let Ok(validator) = compile_schema(schema, small) {
            return (Some(Ok(validator)), None);
        }
        self.kept.lock().bytes -= cost;
        // Too large to keep, or not valid whatever the limit (an error is
        // text of the schema, which is charged).
        self.count_compiled();
        match compile_schema(schema, linear_patterns()) {
            Ok(validator) => (None, Some(validator)),
            Err(e) => (Some(Err(e)), None),
        }
    }
}

/// The body the checks of one execution read, parsed at most once as JSON and
/// once as XML, when a check first needs it. A body that does not parse keeps
/// its error.
pub(crate) struct ParsedBody<'b> {
    bytes: &'b [u8],
    json: OnceCell<Result<serde_json::Value, String>>,
    xml: OnceCell<Result<roxmltree::Document<'b>, String>>,
}

#[cfg(test)]
thread_local! {
    /// Bodies parsed on this thread as JSON and as XML.
    pub(crate) static BODIES_PARSED: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    /// Bodies decoded on this thread for a pattern extraction.
    static BODIES_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<'b> ParsedBody<'b> {
    pub(crate) fn new(bytes: &'b [u8]) -> ParsedBody<'b> {
        ParsedBody { bytes, json: OnceCell::new(), xml: OnceCell::new() }
    }

    fn json(&self) -> Result<&serde_json::Value, String> {
        let parsed = self.json.get_or_init(|| {
            #[cfg(test)]
            BODIES_PARSED.with(|n| n.set((n.get().0 + 1, n.get().1)));
            serde_json::from_slice(self.bytes).map_err(|e| format!("body is not JSON: {e}"))
        });
        parsed.as_ref().map_err(String::clone)
    }

    fn xml(&self) -> Result<&roxmltree::Document<'b>, String> {
        let parsed = self.xml.get_or_init(|| {
            #[cfg(test)]
            BODIES_PARSED.with(|n| n.set((n.get().0, n.get().1 + 1)));
            parse_xml(self.bytes)
        });
        parsed.as_ref().map_err(String::clone)
    }
}

pub struct Observed<'a> {
    pub response: Option<&'a ResponseRecord>,
    pub body: &'a [u8],
    /// Why the body is not the complete decoded content (a capture cut short,
    /// or a truncated or failed content decoding). Assertions that read the
    /// body are then not evaluated rather than judged against a prefix or
    /// still-encoded bytes.
    pub body_unavailable: Option<&'a str>,
    pub latency_ms: Option<u64>,
    pub protocol_status: &'a ProtocolStatus,
    pub stream: Option<&'a StreamTranscript>,
    pub findings: &'a [DiagnosticFinding],
    pub transport: TransportState,
}

fn compare(c: Comparison, actual: Option<&str>, expected: &str, rules: &CompiledRules) -> Result<bool, String> {
    Ok(match c {
        Comparison::Exists => actual.is_some(),
        Comparison::NotExists => actual.is_none(),
        Comparison::Equals => actual == Some(expected),
        Comparison::NotEquals => actual != Some(expected),
        Comparison::Contains => actual.map(|a| a.contains(expected)).unwrap_or(false),
        Comparison::NotContains => !actual.map(|a| a.contains(expected)).unwrap_or(false),
        Comparison::Matches => rules.with_pattern(expected, |re| actual.map(|a| re.is_match(a)).unwrap_or(false))?,
        Comparison::LessThan | Comparison::GreaterThan => {
            let wanted = if c == Comparison::LessThan { Ordering::Less } else { Ordering::Greater };
            actual.and_then(|a| compare_numbers(a.trim(), expected.trim())) == Some(wanted)
        }
    })
}

/// How two numbers compare; `None` when either is not one. Whole numbers
/// compare exactly: as `f64`, two different ids above 2^53 can be equal.
fn compare_numbers(a: &str, b: &str) -> Option<Ordering> {
    if let (Ok(a), Ok(b)) = (a.parse::<i128>(), b.parse::<i128>()) {
        return Some(a.cmp(&b));
    }
    a.parse::<f64>().ok()?.partial_cmp(&b.parse::<f64>().ok()?)
}

/// The value `path` selects in a JSON body as text: a string as its content,
/// anything else as JSON, several values as one JSON array. The work of the
/// path and the size of such an array are limited.
pub fn json_path(body: &[u8], path: &str) -> Result<Option<String>, String> {
    json_path_in(&ParsedBody::new(body), path, &CompiledRules::default())
}

/// [`json_path`] with the body and the path parsed once for several checks.
/// Each evaluation has the whole work limit for itself. A body that is not
/// JSON is reported before a path that is not valid.
fn json_path_in(body: &ParsedBody<'_>, path: &str, rules: &CompiledRules) -> Result<Option<String>, String> {
    let v = body.json()?;
    rules.with_path(path, |p| -> Result<Option<String>, String> {
        let nodes = p.select(v, &mut Work::new(MAX_STEPS)).map_err(|e| format!("the JSONPath asks too much of this body: {e}"))?;
        Ok(match nodes.as_slice() {
            [] => None,
            [serde_json::Value::String(s)] => Some(s.clone()),
            [one] => Some(one.to_string()),
            many => Some(json_list(many, JSON_PATH_MAX_LIST_BYTES.max(body.bytes.len()))?),
        })
    })?
}

/// `values` as a JSON array of at most `max` bytes. Written from references:
/// a value inside another selected one is there in both.
fn json_list(values: &[&serde_json::Value], max: usize) -> Result<String, String> {
    struct Limited {
        text: Vec<u8>,
        max: usize,
    }
    impl std::io::Write for Limited {
        fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
            if part.len() > self.max - self.text.len() {
                return Err(std::io::ErrorKind::OutOfMemory.into());
            }
            self.text.extend_from_slice(part);
            Ok(part.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Limited { text: vec![], max };
    serde_json::to_writer(&mut out, values)
        .map_err(|_| format!("the {} values the JSONPath selects take more than {max} bytes as JSON", values.len()))?;
    String::from_utf8(out.text).map_err(|e| e.to_string())
}

/// `value` of the body as evidence in a result: redacted, then cut.
fn evidence(value: &str, redactor: &Redactor) -> String {
    let mut text = redacted_excerpt(Some(&|s: &str| redactor.text_any_case(s)), value, MAX_ACTUAL_CHARS);
    if value.chars().nth(MAX_ACTUAL_CHARS).is_some() {
        text.push_str(&format!("… (cut, {} bytes in all)", value.len()));
    }
    text
}

/// One location step of the supported XPath subset. `descendant` is true
/// after `//` (descendant-or-self of the context, then the step).
#[derive(Debug)]
enum XStep<'a> {
    /// Child elements by local name (`*` for any), optionally only the n-th
    /// matching child of each parent (1-based).
    Element { descendant: bool, name: &'a str, position: Option<usize> },
    /// `@name`: the attribute of the selected elements. Last step only.
    Attribute { descendant: bool, name: &'a str },
    /// `text()`: the text-node children of the selected elements. Last step only.
    Text { descendant: bool },
}

/// Parse the whole path up front: anything outside the subset is an error,
/// never a step that silently selects more (or other) nodes.
fn parse_xpath(path: &str) -> Result<Vec<XStep<'_>>, String> {
    let mut rest = path.trim();
    if !rest.starts_with('/') {
        return Err("XPath must start with / or //".into());
    }
    let mut steps = Vec::new();
    while !rest.is_empty() {
        if matches!(steps.last(), Some(XStep::Attribute { .. } | XStep::Text { .. })) {
            return Err("XPath: @attribute and text() must be the last step".into());
        }
        let descendant = rest.starts_with("//");
        rest = &rest[if descendant { 2 } else { 1 }..];
        let (step, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        rest = tail;
        if step.is_empty() {
            return Err(format!("XPath has an empty step in '{path}'"));
        }
        if step == "text()" || step.starts_with('@') {
            if steps.is_empty() && !descendant {
                return Err(format!("XPath step '/{step}' must follow an element step"));
            }
            steps.push(match step.strip_prefix('@') {
                Some(attr) => XStep::Attribute { descendant, name: xpath_name(attr)? },
                None => XStep::Text { descendant },
            });
            continue;
        }
        let (name, position) = match step.split_once('[') {
            None if step.contains(']') => return Err(format!("XPath step '{step}' has an unbalanced ']'")),
            None => (step, None),
            Some((name, predicate)) => {
                let Some(inner) = predicate.strip_suffix(']') else {
                    return Err(format!("XPath step '{step}' has a malformed predicate (expected it to end with ']')"));
                };
                if inner.contains(['[', ']']) {
                    return Err(format!("XPath step '{step}': only one predicate per step is supported"));
                }
                let inner = inner.trim();
                if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("XPath predicate '[{inner}]' is not supported; only a position such as [1] or [2] is"));
                }
                let n: usize = inner.parse().map_err(|_| format!("XPath position [{inner}] is too large"))?;
                if n == 0 {
                    return Err("XPath positions start at 1; [0] never selects anything".into());
                }
                (name, Some(n))
            }
        };
        let name = if name == "*" { name } else { xpath_name(name)? };
        steps.push(XStep::Element { descendant, name, position });
    }
    Ok(steps)
}

/// A (possibly prefixed) XML name reduced to its local name; prefixes are
/// ignored because the subset matches local names only.
fn xpath_name(name: &str) -> Result<&str, String> {
    let is_name = |s: &str| {
        let mut chars = s.chars();
        chars.next().is_some_and(|c| c.is_alphabetic() || c == '_') && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let local = match name.split_once(':') {
        Some((prefix, local)) if is_name(prefix) => local,
        Some(_) => "",
        None => name,
    };
    if is_name(local) { Ok(local) } else { Err(format!("XPath step '{name}' is not supported")) }
}

/// The nodes a step starts from: the context itself, or after `//` every
/// node below it too. `nodes` is in document order without duplicates, and
/// so is the result.
fn xpath_axis<'a, 'i>(nodes: &[roxmltree::Node<'a, 'i>], descendant: bool) -> Vec<roxmltree::Node<'a, 'i>> {
    if !descendant {
        return nodes.to_vec();
    }
    // A context inside an earlier context's subtree adds nothing; skipping it
    // keeps nested contexts linear, and the disjoint subtrees stay in order.
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for n in nodes {
        if !seen.contains(n) {
            for d in n.descendants() {
                seen.insert(d);
                out.push(d);
            }
        }
    }
    out
}

/// The elements an element step selects below `nodes`, in document order
/// without duplicates: each node has one parent, and the axis lists every
/// parent once.
fn xpath_elements<'a, 'i>(
    nodes: &[roxmltree::Node<'a, 'i>],
    descendant: bool,
    name: &str,
    position: Option<usize>,
) -> Vec<roxmltree::Node<'a, 'i>> {
    let mut next = Vec::new();
    for parent in xpath_axis(nodes, descendant) {
        let mut matched = parent.children().filter(|c| c.is_element() && (name == "*" || c.tag_name().name() == name));
        match position {
            Some(i) => next.extend(matched.nth(i - 1)),
            None => next.extend(matched),
        }
    }
    // Children of nested parents interleave.
    next.sort();
    next
}

/// XPath subset over a DTD-free parse, validated before the body is read:
/// `/a/b`, `//b`, `/a/b[2]`, `/a/*`, `/a/@attr`, `//@attr`, `/a/text()`.
/// Names match local names (namespace prefixes ignored). The result is the
/// first selected node in document order: an element's full text, an
/// attribute value or a text node. Any other syntax is an error, and so is a
/// body over `XPATH_XML_LIMITS` or `XPATH_MAX_NODES` ("XML too complex to
/// evaluate safely"), which is not parsed.
pub fn xpath(body: &[u8], path: &str) -> Result<Option<String>, String> {
    xpath_in(&ParsedBody::new(body), path)
}

/// The body as the tree [`xpath`] reads, within its limits.
fn parse_xml(body: &[u8]) -> Result<roxmltree::Document<'_>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not UTF-8".to_string())?;
    // A malicious server controls the body: bound the parser's work before it
    // runs. The scan relies on DTDs being refused (it stops at a DOCTYPE).
    check_xml_limits(text, &XPATH_XML_LIMITS).map_err(|e| format!("{TOO_COMPLEX} ({e})"))?;
    let opts = roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: XPATH_MAX_NODES, ..Default::default() };
    roxmltree::Document::parse_with_options(text, opts).map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => format!("{TOO_COMPLEX} (more than {XPATH_MAX_NODES} nodes)"),
        e => format!("body is not XML: {e}"),
    })
}

/// [`xpath`] with the body parsed once for several checks. A path outside the
/// subset is reported before a body that is not XML.
fn xpath_in(body: &ParsedBody<'_>, path: &str) -> Result<Option<String>, String> {
    let steps = parse_xpath(path)?;
    let doc = body.xml()?;
    let mut nodes: Vec<roxmltree::Node> = vec![doc.root()];
    for step in steps {
        match step {
            XStep::Text { descendant } => {
                let first = xpath_axis(&nodes, descendant).into_iter().flat_map(|n| n.children()).filter(|c| c.is_text()).min();
                return Ok(first.map(|t| t.text().unwrap_or("").to_string()));
            }
            XStep::Attribute { descendant, name } => {
                let mut owners = xpath_axis(&nodes, descendant).into_iter();
                return Ok(owners.find_map(|n| n.attributes().find(|a| a.name() == name).map(|a| a.value().to_string())));
            }
            XStep::Element { descendant, name, position } => {
                nodes = xpath_elements(&nodes, descendant, name, position);
                if nodes.is_empty() {
                    return Ok(None);
                }
            }
        }
    }
    Ok(nodes.first().map(|n| n.descendants().filter(|d| d.is_text()).map(|d| d.text().unwrap_or("")).collect::<String>()))
}

/// Exhaustive so a new assertion kind has to decide whether it reads the body.
fn reads_body(k: &AssertionKind) -> bool {
    use AssertionKind as K;
    match k {
        K::JsonPath { .. }
        | K::XPath { .. }
        | K::JsonSchema { .. }
        | K::Body { .. }
        | K::JsonRpcError { .. }
        | K::JsonRpcResult
        | K::McpIsError { .. }
        | K::ToolPresent { .. }
        | K::ToolAbsent { .. }
        | K::ToolInputSchema { .. } => true,
        K::Status { .. }
        | K::StatusIn { .. }
        | K::Header { .. }
        | K::Trailer { .. }
        | K::LatencyMs { .. }
        | K::GrpcStatus { .. }
        | K::MessageCount { .. }
        | K::Diagnostic { .. }
        | K::Transport { .. } => false,
    }
}

/// The JSON-RPC response a body holds: an object with a `result` or an
/// `error` (an MCP execution evaluates the message it read from the POST's
/// event stream, see `crate::mcp`).
fn jsonrpc_response<'a>(body: &'a ParsedBody<'_>) -> Result<&'a serde_json::Value, String> {
    let v = body.json()?;
    if v.get("result").is_none() && v.get("error").is_none() {
        return Err("the body is not a JSON-RPC response (it has no result or error)".into());
    }
    Ok(v)
}

/// At most this many characters of a server's JSON-RPC error message in an
/// assertion's actual value.
const MAX_ERROR_MESSAGE_CHARS: usize = 200;

/// `error <code>: <message>` or `result`, as an assertion's actual value:
/// the code as an integer (never the server's raw JSON), the message
/// redacted before it is cut to [`MAX_ERROR_MESSAGE_CHARS`], so a secret it
/// echoes across the cut is replaced whole.
fn jsonrpc_outcome(v: &serde_json::Value, redactor: &Redactor) -> String {
    let Some(e) = v.get("error") else { return "result".into() };
    let code = e.get("code").and_then(|c| c.as_i64()).map_or_else(|| "without an integer code".to_string(), |c| c.to_string());
    let message = e.get("message").and_then(|m| m.as_str()).unwrap_or("");
    if message.is_empty() {
        return format!("error {code}");
    }
    let window: String = message.chars().take(MAX_ERROR_MESSAGE_CHARS + REDACT_LOOKAHEAD_BYTES).collect();
    let cut = window.char_indices().nth(MAX_ERROR_MESSAGE_CHARS).map_or(window.len(), |(i, _)| i);
    format!("error {code}: {}", redact_then_cut(&|x: &str| redactor.text_any_case(x), &window, cut))
}

/// The `result` of a JSON-RPC response, or why it has none.
fn jsonrpc_result<'a>(v: &'a serde_json::Value, redactor: &Redactor) -> Result<&'a serde_json::Value, String> {
    match v.get("result") {
        Some(r) if v.get("error").is_none() => Ok(r),
        _ => Err(format!("the response is a JSON-RPC {}, not a result", jsonrpc_outcome(v, redactor))),
    }
}

/// The tools of a `tools/list` result.
fn listed_tools<'a>(v: &'a serde_json::Value, redactor: &Redactor) -> Result<&'a Vec<serde_json::Value>, String> {
    let result = jsonrpc_result(v, redactor)?;
    result.get("tools").and_then(|t| t.as_array()).ok_or_else(|| "the result has no tools list (it is not a tools/list result)".into())
}

fn listed_tool<'a>(tools: &'a [serde_json::Value], name: &str) -> Option<&'a serde_json::Value> {
    tools.iter().find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name))
}

/// SHA-256 (lowercase hex) of a JSON value with object keys sorted and no
/// whitespace: a tool `inputSchema` digest that does not depend on how the
/// server orders or spaces its JSON.
pub fn schema_sha256(v: &serde_json::Value) -> String {
    let mut text = String::new();
    canonical_json(v, &mut text);
    anvil_transport::certs::sha256_hex(text.as_bytes())
}

fn canonical_json(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(k.clone()).to_string());
                out.push(':');
                canonical_json(&m[k.as_str()], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Whether the listed tool's `inputSchema` is `schema` (JSON, compared as
/// values) and/or has the digest `sha256`; the actual value is the digest.
fn tool_input_schema(
    body: &ParsedBody<'_>,
    name: &str,
    schema: Option<&str>,
    sha256: Option<&str>,
    redactor: &Redactor,
) -> Result<(bool, Option<String>), String> {
    if schema.is_none() && sha256.is_none() {
        return Err("give the expected inputSchema or its sha256".into());
    }
    let v = jsonrpc_response(body)?;
    let tools = listed_tools(v, redactor)?;
    let Some(tool) = listed_tool(tools, name) else { return Ok((false, Some("the tool is not listed".into()))) };
    let Some(actual) = tool.get("inputSchema") else { return Ok((false, Some("the tool has no inputSchema".into()))) };
    let digest = schema_sha256(actual);
    let mut passed = true;
    if let Some(expected) = schema {
        let expected: serde_json::Value = serde_json::from_str(expected).map_err(|e| format!("the expected schema is not JSON: {e}"))?;
        passed &= expected == *actual;
    }
    if let Some(expected) = sha256 {
        passed &= expected.trim().eq_ignore_ascii_case(&digest);
    }
    Ok((passed, Some(format!("sha256 {digest}"))))
}

fn body_not_available(reason: &str) -> String {
    format!("the complete response body is not available ({reason})")
}

/// Comparisons and validation use the original values; only the evidence a
/// result carries (label, actual value, messages) is redacted, since results
/// are persisted in the execution record and printed by the CLI.
pub fn evaluate(assertions: &[Assertion], o: &Observed<'_>, redactor: &Redactor) -> Vec<AssertionResult> {
    evaluate_with(assertions, o, redactor, &ParsedBody::new(o.body), &CompiledRules::default())
}

/// Whether the body matches the JSON Schema `text`, and what does not. The
/// stages keep their order: a schema that is not JSON, a body that is not
/// JSON, a schema that cannot be used, a check over the work limit for this
/// body, and only then a schema that does not compile.
fn json_schema(text: &str, body: &ParsedBody<'_>, rules: &CompiledRules, redactor: &Redactor) -> Result<(bool, Option<String>), String> {
    use anvil_contract::schema::{CheckMode, measure_standalone_plan};
    let kept = rules.schema(text);
    let own = SchemaRule::default();
    let rule = kept.as_deref().unwrap_or(&own);
    let schema = rule.parsed.get_or_init(|| serde_json::from_str(text).map_err(|e| format!("schema is not JSON: {e}")));
    let schema = schema.as_ref().map_err(String::clone)?;
    let instance = body.json()?;
    let plan = rule.plan.get_or_init(|| measure_standalone_plan(schema).map_err(|e| format!("schema cannot be used: {e}")));
    let mode = plan.as_ref().map_err(String::clone)?.mode(instance);
    if mode == CheckMode::Skip {
        return Err("schema check exceeded the validation-work limit and was not checked".into());
    }
    // The validator of this evaluation alone, when it is not kept.
    let mut compiled = None;
    let kept_validator = rule.validator.get_or_init(|| {
        kept.as_ref()?;
        let (keep, too_large) = rules.kept_validator(schema);
        compiled = too_large;
        keep
    });
    let validator = match (kept_validator, &mut compiled) {
        (Some(validator), _) => validator.as_ref().map_err(String::clone)?,
        (None, Some(validator)) => &*validator,
        (None, none) => {
            rules.count_compiled();
            &*none.insert(compile_schema(schema, linear_patterns())?)
        }
    };
    Ok(match mode {
        CheckMode::Skip => unreachable!("handled before compiling validator"),
        CheckMode::Generic => {
            if validator.is_valid(instance) {
                (true, None)
            } else {
                (false, Some("does not match the schema (details omitted to bound error collection)".into()))
            }
        }
        CheckMode::Detailed => {
            let errors: Vec<String> = validator.iter_errors(instance).take(5).map(|e| format!("{} at {}", e, e.instance_path())).collect();
            // Validator messages quote the offending instance values.
            (errors.is_empty(), if errors.is_empty() { None } else { Some(evidence(&errors.join("; "), redactor)) })
        }
    })
}

/// [`evaluate`] with `body`, the parsed form of the observed body, and with
/// `rules` compiled before.
pub(crate) fn evaluate_with(
    assertions: &[Assertion],
    o: &Observed<'_>,
    redactor: &Redactor,
    body: &ParsedBody<'_>,
    rules: &CompiledRules,
) -> Vec<AssertionResult> {
    let mut out = Vec::new();
    for a in assertions.iter().filter(|a| a.enabled) {
        let label = if a.label.is_empty() { default_label(&a.kind) } else { a.label.clone() };
        let label = redactor.text_any_case(&label);
        let res: Result<(bool, Option<String>), String> = (|| {
            if let Some(reason) = o.body_unavailable
                && reads_body(&a.kind)
            {
                return Err(body_not_available(reason));
            }
            Ok(match &a.kind {
                AssertionKind::Status { comparison, value } => {
                    let s = o.response.map(|r| r.status.to_string());
                    (compare(*comparison, s.as_deref(), value, rules)?, s)
                }
                AssertionKind::StatusIn { values } => {
                    let s = o.response.map(|r| r.status);
                    (s.map(|s| values.contains(&s)).unwrap_or(false), s.map(|s| s.to_string()))
                }
                AssertionKind::Header { name, comparison, value } => {
                    let v = o.response.and_then(|r| r.header_values(name).first().map(|s| s.to_string()));
                    (compare(*comparison, v.as_deref(), value, rules)?, v.map(|x| redactor.header(name, &x)))
                }
                AssertionKind::Trailer { name, comparison, value } => {
                    let v = o.response.and_then(|r| r.trailer_values(name).first().map(|s| s.to_string()));
                    (compare(*comparison, v.as_deref(), value, rules)?, v.map(|x| redactor.header(name, &x)))
                }
                AssertionKind::JsonPath { path, comparison, value } => {
                    let v = json_path_in(body, path, rules)?;
                    (compare(*comparison, v.as_deref(), value, rules)?, v.map(|x| evidence(&x, redactor)))
                }
                AssertionKind::XPath { path, comparison, value } => {
                    let v = xpath_in(body, path)?;
                    (compare(*comparison, v.as_deref(), value, rules)?, v.map(|x| evidence(&x, redactor)))
                }
                AssertionKind::JsonSchema { schema } => json_schema(schema, body, rules, redactor)?,
                AssertionKind::Body { comparison, value } => {
                    let text = String::from_utf8_lossy(body.bytes);
                    (compare(*comparison, Some(&text), value, rules)?, None)
                }
                AssertionKind::LatencyMs { max } => {
                    (o.latency_ms.map(|l| l <= *max).unwrap_or(false), o.latency_ms.map(|l| format!("{l} ms")))
                }
                AssertionKind::GrpcStatus { code } => match o.protocol_status {
                    ProtocolStatus::Grpc { grpc_status, .. } => (*grpc_status == Some(*code), grpc_status.map(|g| g.to_string())),
                    _ => (false, Some("not a gRPC call".into())),
                },
                AssertionKind::MessageCount { comparison, value } => {
                    let n = o.stream.map(|s| s.received_count);
                    (compare(*comparison, n.map(|n| n.to_string()).as_deref(), &value.to_string(), rules)?, n.map(|n| n.to_string()))
                }
                AssertionKind::Diagnostic { code, present } => {
                    let found = o.findings.iter().any(|f| f.code == *code || f.code.starts_with(&format!("{code}.")));
                    (found == *present, Some(if found { "present".into() } else { "absent".into() }))
                }
                AssertionKind::Transport { state } => {
                    let actual = serde_json::to_value(o.transport).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
                    (actual.eq_ignore_ascii_case(state), Some(actual))
                }
                AssertionKind::JsonRpcError { code } => {
                    let v = jsonrpc_response(body)?;
                    let actual = v.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_i64());
                    (actual == Some(*code), Some(jsonrpc_outcome(v, redactor)))
                }
                AssertionKind::JsonRpcResult => {
                    let v = jsonrpc_response(body)?;
                    (v.get("result").is_some() && v.get("error").is_none(), Some(jsonrpc_outcome(v, redactor)))
                }
                AssertionKind::McpIsError { is_error } => {
                    let v = jsonrpc_response(body)?;
                    let flag = jsonrpc_result(v, redactor)?.get("isError").and_then(|f| f.as_bool()).unwrap_or(false);
                    (flag == *is_error, Some(format!("isError {flag}")))
                }
                AssertionKind::ToolPresent { name } | AssertionKind::ToolAbsent { name } => {
                    let v = jsonrpc_response(body)?;
                    let tools = listed_tools(v, redactor)?;
                    let listed = listed_tool(tools, name).is_some();
                    let wanted = matches!(a.kind, AssertionKind::ToolPresent { .. });
                    let actual = format!("{} (of {} listed tools)", if listed { "listed" } else { "not listed" }, tools.len());
                    (listed == wanted, Some(actual))
                }
                AssertionKind::ToolInputSchema { name, schema, sha256 } => {
                    tool_input_schema(body, name, schema.as_deref(), sha256.as_deref(), redactor)?
                }
            })
        })();
        // Evaluation errors can quote the body or the assertion's own values.
        let res = res.map_err(|e| redactor.text_any_case(&e));
        match res {
            Ok((passed, actual)) => out.push(AssertionResult {
                label: label.clone(),
                passed,
                actual: actual.clone(),
                message: if passed { "passed".into() } else { format!("failed (actual: {})", actual.unwrap_or_else(|| "none".into())) },
            }),
            Err(e) => out.push(AssertionResult { label, passed: false, actual: None, message: format!("could not evaluate: {e}") }),
        }
    }
    out
}

fn default_label(k: &AssertionKind) -> String {
    match k {
        AssertionKind::Status { comparison, value } => format!("status {comparison:?} {value}"),
        AssertionKind::StatusIn { values } => format!("status in {values:?}"),
        AssertionKind::Header { name, comparison, value } => format!("header {name} {comparison:?} {value}"),
        AssertionKind::Trailer { name, comparison, value } => format!("trailer {name} {comparison:?} {value}"),
        AssertionKind::JsonPath { path, comparison, value } => format!("{path} {comparison:?} {value}"),
        AssertionKind::XPath { path, comparison, value } => format!("{path} {comparison:?} {value}"),
        AssertionKind::JsonSchema { .. } => "body matches JSON Schema".into(),
        AssertionKind::Body { comparison, value } => format!("body {comparison:?} {value}"),
        AssertionKind::LatencyMs { max } => format!("latency ≤ {max} ms"),
        AssertionKind::GrpcStatus { code } => format!("grpc-status = {code}"),
        AssertionKind::MessageCount { comparison, value } => format!("messages {comparison:?} {value}"),
        AssertionKind::Diagnostic { code, present } => format!("diagnostic {code} {}", if *present { "present" } else { "absent" }),
        AssertionKind::Transport { state } => format!("transport {state}"),
        AssertionKind::JsonRpcError { code } => format!("JSON-RPC error {code}"),
        AssertionKind::JsonRpcResult => "JSON-RPC result".into(),
        AssertionKind::McpIsError { is_error } => format!("tool result isError = {is_error}"),
        AssertionKind::ToolPresent { name } => format!("tool {name} listed"),
        AssertionKind::ToolAbsent { name } => format!("tool {name} not listed"),
        AssertionKind::ToolInputSchema { name, .. } => format!("tool {name} inputSchema"),
    }
}

fn extraction_value(
    source: &ExtractionSource,
    response: Option<&ResponseRecord>,
    body: &ParsedBody<'_>,
    rules: &CompiledRules,
) -> Result<Option<String>, String> {
    Ok(match source {
        ExtractionSource::JsonPath { path } => json_path_in(body, path, rules)?,
        ExtractionSource::XPath { path } => xpath_in(body, path)?,
        ExtractionSource::Header { name } => response.and_then(|r| r.header_values(name).first().map(|s| s.to_string())),
        ExtractionSource::Regex { pattern, group } => {
            // The body is decoded only for a pattern that compiles.
            rules.with_pattern(pattern, |re| {
                let text = String::from_utf8_lossy(body.bytes);
                #[cfg(test)]
                BODIES_DECODED.with(|n| n.set(n.get() + 1));
                re.captures(&text).and_then(|c| c.get(*group)).map(|m| m.as_str().to_string())
            })?
        }
        ExtractionSource::Status => response.map(|r| r.status.to_string()),
    })
}

/// Run extractions; returns (variable, value, sensitive). With
/// `body_unavailable` set, extractions that read the body fail instead of
/// matching against a prefix or still-encoded bytes.
pub fn extract(
    extractions: &[Extraction],
    response: Option<&ResponseRecord>,
    body: &[u8],
    body_unavailable: Option<&str>,
) -> Vec<Result<(String, String, bool), String>> {
    extract_with(extractions, response, &ParsedBody::new(body), body_unavailable, &CompiledRules::default())
}

/// [`extract`] with the parsed body and compiled rules shared with the
/// execution's assertions.
pub(crate) fn extract_with(
    extractions: &[Extraction],
    response: Option<&ResponseRecord>,
    body: &ParsedBody<'_>,
    body_unavailable: Option<&str>,
    rules: &CompiledRules,
) -> Vec<Result<(String, String, bool), String>> {
    extractions
        .iter()
        .map(|e| {
            if let Some(reason) = body_unavailable
                && matches!(e.source, ExtractionSource::JsonPath { .. } | ExtractionSource::XPath { .. } | ExtractionSource::Regex { .. })
            {
                return Err(format!("extraction for '{}' was not run: {}", e.variable, body_not_available(reason)));
            }
            // Name the variable: a run reports several extractions' errors together.
            let v = extraction_value(&e.source, response, body, rules).map_err(|x| format!("extraction for '{}': {x}", e.variable))?;
            v.map(|v| (e.variable.clone(), v, e.sensitive)).ok_or_else(|| format!("extraction for '{}' matched nothing", e.variable))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(body: &str) -> Observed<'_> {
        Observed {
            response: None,
            body: body.as_bytes(),
            body_unavailable: None,
            latency_ms: None,
            protocol_status: &ProtocolStatus::None,
            stream: None,
            findings: &[],
            transport: TransportState::Completed,
        }
    }

    fn check(kind: AssertionKind, body: &str) -> AssertionResult {
        let a = Assertion { enabled: true, label: String::new(), kind };
        evaluate(&[a], &observed(body), &Redactor::default()).remove(0)
    }

    /// Two ids above 2^53 can be one `f64`; whole numbers are not read as one.
    #[test]
    fn whole_numbers_of_any_size_compare_exactly() {
        for (smaller, larger) in [
            ("9007199254740992", "9007199254740993"),
            ("-9007199254740993", "-9007199254740992"),
            ("18446744073709551614", "18446744073709551615"),
            ("9", "10"),
            ("1", "1.5"),
            ("-1e3", "2"),
        ] {
            let holds = |actual: &str, comparison, expected: &str| {
                check(AssertionKind::JsonPath { path: "$.n".into(), comparison, value: expected.into() }, &format!(r#"{{"n":{actual}}}"#))
                    .passed
            };
            assert!(
                holds(smaller, Comparison::LessThan, larger) && holds(larger, Comparison::GreaterThan, smaller),
                "{smaller} < {larger}"
            );
            assert!(
                !holds(larger, Comparison::LessThan, smaller) && !holds(smaller, Comparison::GreaterThan, larger),
                "{smaller} < {larger}"
            );
            assert!(!holds(larger, Comparison::LessThan, larger) && !holds(larger, Comparison::GreaterThan, larger), "{larger} is itself");
        }
    }

    #[test]
    fn json_rpc_and_mcp_result_assertions() {
        let denied = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"MCP tool call denied by gateway policy"}}"#;
        let r = check(AssertionKind::JsonRpcError { code: -32001 }, denied);
        assert!(r.passed, "{r:?}");
        assert_eq!(r.actual.as_deref(), Some("error -32001: MCP tool call denied by gateway policy"));
        assert!(!check(AssertionKind::JsonRpcError { code: -32602 }, denied).passed);
        assert!(!check(AssertionKind::JsonRpcResult, denied).passed);
        let not_a_result = check(AssertionKind::McpIsError { is_error: false }, denied);
        assert!(!not_a_result.passed && not_a_result.message.starts_with("could not evaluate"), "{not_a_result:?}");

        let ok = r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"hi"}],"structuredContent":{"text":"hi"}}}"#;
        assert!(check(AssertionKind::JsonRpcResult, ok).passed);
        assert!(!check(AssertionKind::JsonRpcError { code: -32001 }, ok).passed);
        assert!(check(AssertionKind::McpIsError { is_error: false }, ok).passed, "an absent isError is false");
        assert!(!check(AssertionKind::McpIsError { is_error: true }, ok).passed);
        let failed = r#"{"jsonrpc":"2.0","id":2,"result":{"content":[],"isError":true}}"#;
        assert!(check(AssertionKind::McpIsError { is_error: true }, failed).passed);
        let structured = "$.result.structuredContent.text".to_string();
        let path = check(AssertionKind::JsonPath { path: structured, comparison: Comparison::Equals, value: "hi".into() }, ok);
        assert!(path.passed, "{path:?}");
        let plain = check(AssertionKind::JsonRpcResult, r#"{"ok":true}"#);
        assert!(!plain.passed && plain.message.contains("not a JSON-RPC response"), "{plain:?}");
    }

    #[test]
    fn tools_list_assertions() {
        let schema = serde_json::json!({"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]});
        let tool = serde_json::json!({"name": "fx.echo", "inputSchema": schema});
        let list = serde_json::json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool]}}).to_string();
        assert!(check(AssertionKind::ToolPresent { name: "fx.echo".into() }, &list).passed);
        assert!(!check(AssertionKind::ToolPresent { name: "fx.secret".into() }, &list).passed);
        assert!(check(AssertionKind::ToolAbsent { name: "fx.secret".into() }, &list).passed);
        let absent = check(AssertionKind::ToolAbsent { name: "fx.echo".into() }, &list);
        assert_eq!((absent.passed, absent.actual.as_deref()), (false, Some("listed (of 1 listed tools)")));

        // Key order and spacing do not change the digest; values do.
        let reordered = r#"{ "required": ["text"], "properties": {"text": {"type": "string"}}, "type": "object" }"#;
        let digest = schema_sha256(&serde_json::from_str(reordered).unwrap());
        assert_eq!(digest, schema_sha256(&schema));
        assert_ne!(digest, schema_sha256(&serde_json::json!({"type": "object"})));
        let sha = |s: &str| AssertionKind::ToolInputSchema { name: "fx.echo".into(), schema: None, sha256: Some(s.into()) };
        assert!(check(sha(&digest.to_uppercase()), &list).passed);
        assert!(!check(sha(&"0".repeat(64)), &list).passed);
        let same = AssertionKind::ToolInputSchema { name: "fx.echo".into(), schema: Some(reordered.into()), sha256: None };
        assert!(check(same, &list).passed);
        let other = AssertionKind::ToolInputSchema { name: "fx.echo".into(), schema: Some(r#"{"type":"object"}"#.into()), sha256: None };
        assert!(!check(other, &list).passed);
        let missing = AssertionKind::ToolInputSchema { name: "fx.nope".into(), schema: None, sha256: Some(digest.clone()) };
        assert_eq!(check(missing, &list).actual.as_deref(), Some("the tool is not listed"));
        let neither = check(AssertionKind::ToolInputSchema { name: "fx.echo".into(), schema: None, sha256: None }, &list);
        assert!(neither.message.contains("give the expected inputSchema"), "{neither:?}");
        let not_a_list = check(AssertionKind::ToolPresent { name: "x".into() }, r#"{"jsonrpc":"2.0","id":2,"result":{}}"#);
        assert!(not_a_list.message.contains("not a tools/list result"), "{not_a_list:?}");
    }

    /// The message is redacted before it is cut: a secret that crosses the
    /// cut leaves no prefix in the actual value.
    #[test]
    fn a_secret_crossing_the_message_cut_leaves_no_prefix() {
        let secret = "tok-SENSITIVE-crossing-cut";
        let message = format!("{}{secret}", "m".repeat(MAX_ERROR_MESSAGE_CHARS - 4));
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 2, "error": {"code": 7.5, "message": message}}).to_string();
        let a = Assertion { enabled: true, label: String::new(), kind: AssertionKind::JsonRpcError { code: 7 } };
        let r = evaluate(&[a], &observed(&body), &Redactor::new(vec![secret.into()], vec![])).remove(0);
        let actual = r.actual.unwrap_or_default();
        assert!(!actual.contains(&secret[..4]) && actual.ends_with(anvil_domain::secret::REDACTED), "{actual}");
        assert!(actual.starts_with("error without an integer code: "), "a non-integer code is not quoted: {actual}");
        assert!(!r.passed);
    }

    #[test]
    fn a_json_rpc_error_message_is_redacted_in_the_actual_value() {
        let secret = "echoed-token-7Hq2";
        let body = format!(r#"{{"jsonrpc":"2.0","id":2,"error":{{"code":-32602,"message":"bad token {secret}"}}}}"#);
        let a = Assertion { enabled: true, label: String::new(), kind: AssertionKind::JsonRpcError { code: -32602 } };
        let r = evaluate(&[a], &observed(&body), &Redactor::new(vec![secret.into()], vec![])).remove(0);
        assert!(r.passed, "{r:?}");
        let actual = r.actual.unwrap_or_default();
        assert!(!actual.contains(secret) && actual.contains(anvil_domain::secret::REDACTED), "{actual}");
    }

    #[test]
    fn jsonpath_and_xpath_subset() {
        let body = br#"{"items":[{"id":7,"name":"a"},{"id":9}],"token":"t"}"#;
        assert_eq!(json_path(body, "$.items[0].id").unwrap().as_deref(), Some("7"));
        assert_eq!(json_path(body, "$.token").unwrap().as_deref(), Some("t"));
        assert_eq!(json_path(body, "$.missing").unwrap(), None);
        assert_eq!(json_path(body, "$.items[0]").unwrap().as_deref(), Some(r#"{"id":7,"name":"a"}"#));
        assert_eq!(json_path(body, "$..id").unwrap().as_deref(), Some("[7,9]"));
        assert_eq!(json_path(body, "$..[?@.name]").unwrap().as_deref(), Some(r#"{"id":7,"name":"a"}"#));
        let xml = br#"<s:Envelope xmlns:s="x"><s:Body><r a="1"><v>one</v><v>two</v></r></s:Body></s:Envelope>"#;
        assert_eq!(xpath(xml, "//v[2]").unwrap().as_deref(), Some("two"));
        assert_eq!(xpath(xml, "/Envelope/Body/r/@a").unwrap().as_deref(), Some("1"));
    }

    #[test]
    fn a_json_path_that_selects_too_much_is_an_error_not_a_result() {
        // 200 bytes, of which the path selects 3.9 million nested arrays.
        let body = format!("{}{}", "[".repeat(100), "]".repeat(100));
        let e = json_path(body.as_bytes(), "$..*..*..*..*").unwrap_err();
        assert!(e.contains("selects more than 1000000 values"), "{e}");
        let kind = AssertionKind::JsonPath { path: "$..*..*..*..*".into(), comparison: Comparison::Exists, value: String::new() };
        let r = check(kind, &body);
        assert!(!r.passed && r.actual.is_none(), "{r:?}");
        assert!(r.message.starts_with("could not evaluate: the JSONPath asks too much of this body"), "{}", r.message);
        // Two descendant segments on such a body are fine.
        assert_eq!(json_path(body.as_bytes(), "$..*..*").unwrap().unwrap().matches("[]").count(), 98 * 99 / 2);
    }

    #[test]
    fn the_values_a_json_path_selects_are_limited_in_size_together() {
        let nested = |bytes: usize| format!("{}\"{}\"{}", r#"{"data":"#.repeat(120), "x".repeat(bytes), "}".repeat(120));
        let e = json_path(nested(1_000_000).as_bytes(), "$..data").unwrap_err();
        assert!(e.contains("the 120 values the JSONPath selects take more than 16777216 bytes as JSON"), "{e}");
        assert_eq!(json_path(nested(100_000).as_bytes(), "$..data").unwrap().unwrap().matches("xx\"").count(), 120);
        let extraction =
            Extraction { variable: "d".into(), source: ExtractionSource::JsonPath { path: "$..data".into() }, sensitive: false };
        let results = extract(std::slice::from_ref(&extraction), None, nested(1_000_000).as_bytes(), None);
        assert!(results[0].as_ref().unwrap_err().starts_with("extraction for 'd': the 120 values"), "{results:?}");
        // Values side by side are selected whole from a body of any size.
        let wide = format!("[{}]", vec![format!("\"{}\"", "y".repeat(999_998)); 18].join(","));
        assert!(wide.len() > JSON_PATH_MAX_LIST_BYTES);
        assert_eq!(json_path(wide.as_bytes(), "$[*]").unwrap().unwrap(), wide);
    }

    #[test]
    fn a_long_value_is_compared_whole_and_cut_in_the_result() {
        let secret = "tok-SENSITIVE-4b1e";
        // The secret crosses the cut.
        let long = format!("{}{secret}{}", "é".repeat(MAX_ACTUAL_CHARS - 5), "z".repeat(1_000));
        let body = serde_json::json!({ "v": long }).to_string();
        let kind = |comparison, value: &str| AssertionKind::JsonPath { path: "$.v".into(), comparison, value: value.into() };
        assert!(check(kind(Comparison::Equals, &long), &body).passed);
        let a = Assertion { enabled: true, label: String::new(), kind: kind(Comparison::Contains, "absent") };
        let r = evaluate(&[a], &observed(&body), &Redactor::new(vec![secret.into()], vec![])).remove(0);
        let actual = r.actual.unwrap();
        assert!(actual.starts_with("éé") && actual.ends_with(&format!("… (cut, {} bytes in all)", long.len())));
        assert!(!actual.contains("tok-") && !r.message.contains("tok-"));
        assert!(actual.chars().count() < MAX_ACTUAL_CHARS + 60);
    }

    /// The `id` attributes of the elements `path` (element steps only) selects.
    fn selected_ids(xml: &str, path: &str) -> Vec<String> {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let mut nodes = vec![doc.root()];
        for step in parse_xpath(path).unwrap() {
            let XStep::Element { descendant, name, position } = step else { panic!("{path}: element steps only") };
            nodes = xpath_elements(&nodes, descendant, name, position);
        }
        nodes.iter().map(|n| n.attribute("id").unwrap_or("?").to_string()).collect()
    }

    #[test]
    fn descendant_steps_select_each_element_once_in_document_order() {
        let xml = r#"<r id="r"><a id="a1"><a id="a2"><b id="b1"/></a><b id="b2"><b id="b3"/></b></a><b id="b4"/></r>"#;
        assert_eq!(selected_ids(xml, "//a//b"), ["b1", "b2", "b3"], "no element twice although a2 is inside a1");
        assert_eq!(selected_ids(xml, "//a"), ["a1", "a2"]);
        assert_eq!(selected_ids(xml, "//b"), ["b1", "b2", "b3", "b4"]);
        // `//` below an element selects its descendants, never the element itself.
        assert_eq!(selected_ids(r#"<b id="outer"><b id="inner"><b id="deepest"/></b></b>"#, "/b//b"), ["inner", "deepest"]);
    }

    /// GHSA-mvjp-hhjj-mh63: a body with the most namespace work the limits
    /// allow (the deepest chain of the longest prefixes, siblings until the
    /// scope budget is spent, and names the parser finds last in the scope)
    /// is evaluated, promptly.
    #[test]
    fn a_body_at_the_namespace_limits_is_evaluated_promptly() {
        let worst = anvil_xml_limits::test_support::namespace_worst_case(&XPATH_XML_LIMITS, 0, 100_000);
        let body = format!("<r>{worst}</r>");
        let started = std::time::Instant::now();
        assert_eq!(xpath(body.as_bytes(), "//e[100000]").unwrap().as_deref(), Some(""));
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "took {:?}", started.elapsed());
    }

    #[test]
    fn json_schema_assertion_handles_backtracking_and_unsupported_regex_safely() {
        // Classic ReDoS pattern runs in linear time under `PatternOptions::regex()`
        // instead of catastrophic backtracking.
        let redos_schema = r#"{"type":"string","pattern":"^(a+)+$"}"#;
        let evil_input = format!("\"{}!\"", "a".repeat(40));
        let started = std::time::Instant::now();
        let r = check(AssertionKind::JsonSchema { schema: redos_schema.into() }, &evil_input);
        assert!(!r.passed, "{r:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "linear regex stalled: {:?}", started.elapsed());

        // Backreferences require backtracking and are rejected by the linear regex engine.
        let backref_schema = r#"{"type":"string","pattern":"^(a+)\\1$"}"#;
        let r = check(AssertionKind::JsonSchema { schema: backref_schema.into() }, "\"aa\"");
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert!(r.message.starts_with("could not evaluate: invalid schema:"), "{r:?}");

        // Patterns whose compiled automaton/DFA exceeds the 128 KiB limit fail closed.
        let huge_dfa = r#"{"type":"string","pattern":"a{100000}"}"#;
        let r = check(AssertionKind::JsonSchema { schema: huge_dfa.into() }, "\"a\"");
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert!(r.message.starts_with("could not evaluate: invalid schema:"), "{r:?}");
    }

    #[test]
    fn json_schema_assertion_rejects_complex_and_recursive_ref_schemas() {
        // Exponential `$ref` fan-out (25 levels, doubling each level = 2^25 nodes).
        let mut defs = serde_json::Map::new();
        for i in 0..25 {
            let next = format!("#/$defs/d{}", i + 1);
            defs.insert(format!("d{i}"), serde_json::json!({ "allOf": [{ "$ref": next }, { "$ref": next }] }));
        }
        defs.insert("d25".into(), serde_json::json!({ "type": "string" }));
        let fanout = serde_json::json!({ "$defs": defs, "$ref": "#/$defs/d0" }).to_string();
        let r = check(AssertionKind::JsonSchema { schema: fanout }, "\"ok\"");
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert!(r.message.starts_with("could not evaluate: schema cannot be used:"), "{r:?}");

        // Direct cyclic `$ref` without descending into a child value.
        let cyclic = r##"{"$ref":"#"}"##;
        let r = check(AssertionKind::JsonSchema { schema: cyclic.into() }, "{}");
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert!(r.message.starts_with("could not evaluate: schema cannot be used:"), "{r:?}");

        // External `$ref` is rejected without network access.
        let external = r#"{"$ref":"https://example.invalid/schema.json"}"#;
        let r = check(AssertionKind::JsonSchema { schema: external.into() }, "{}");
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert!(r.message.starts_with("could not evaluate: schema cannot be used:"), "{r:?}");
    }

    #[test]
    fn json_schema_assertion_refuses_oversized_instance_over_work_budget() {
        // `uniqueItems` on a large array exceeds `MAX_UNIQUE_WORK`, returning
        // `CheckMode::Skip` before validator compilation or quadratic comparison.
        let schema = r#"{"type":"array","uniqueItems":true}"#;
        let items: Vec<u32> = (0..3_000).collect();
        let body = serde_json::to_string(&items).unwrap();
        let started = std::time::Instant::now();
        let r = check(AssertionKind::JsonSchema { schema: schema.into() }, &body);
        assert!(!r.passed);
        assert!(r.actual.is_none());
        assert_eq!(r.message, "could not evaluate: schema check exceeded the validation-work limit and was not checked");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "budget check stalled: {:?}", started.elapsed());
    }

    fn all(kinds: Vec<AssertionKind>) -> Vec<Assertion> {
        kinds.into_iter().map(|kind| Assertion { enabled: true, label: String::new(), kind }).collect()
    }

    fn compiled(rules: &CompiledRules) -> usize {
        rules.compiled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// One of each body-reading rule, valid or not.
    fn mixed_rules() -> Vec<Assertion> {
        let path = |path: &str, comparison, value: &str| AssertionKind::JsonPath { path: path.into(), comparison, value: value.into() };
        let schema = |schema: &str| AssertionKind::JsonSchema { schema: schema.into() };
        all(vec![
            path("$.id", Comparison::Equals, "7"),
            path("$.name", Comparison::Matches, "^a+$"),
            path("$.name", Comparison::Matches, "("),
            path("$.missing", Comparison::Matches, "("),
            path("$[", Comparison::Exists, ""),
            path("$[", Comparison::Matches, "("),
            schema(r#"{"type":"object","required":["id"]}"#),
            schema(r#"{"type":"object","properties":{"id":{"type":"string"}}}"#),
            schema("not json"),
            schema(r#"{"$ref":"https://example.invalid/schema.json"}"#),
            schema(r#"{"properties":{"name":{"pattern":"^(a+)\\1$"}}}"#),
            schema(r#"{"properties":{"list":{"uniqueItems":true}}}"#),
            AssertionKind::XPath { path: "/r/v".into(), comparison: Comparison::Equals, value: "one".into() },
            AssertionKind::XPath { path: "r[0]".into(), comparison: Comparison::Exists, value: String::new() },
            AssertionKind::Body { comparison: Comparison::Matches, value: "^a+$".into() },
            AssertionKind::JsonRpcResult,
        ])
    }

    #[test]
    fn shared_rules_and_bodies_give_the_results_of_each_check_alone() {
        let long_list = format!(r#"{{"id":7,"name":"aa","list":{:?}}}"#, (0..3_000).collect::<Vec<u32>>());
        let bodies = [r#"{"id":7,"name":"aaa"}"#, r#"{"id":"x","result":1}"#, "", "{", "<r><v>one</v></r>", "aaa", long_list.as_str()];
        let checks = mixed_rules();
        let rules = CompiledRules::default();
        // Twice, so that the second pass reads only rules kept by the first.
        for body in bodies.iter().chain(&bodies) {
            let alone: Vec<AssertionResult> =
                checks.iter().map(|a| evaluate(std::slice::from_ref(a), &observed(body), &Redactor::default()).remove(0)).collect();
            let parsed = ParsedBody::new(body.as_bytes());
            let shared = evaluate_with(&checks, &observed(body), &Redactor::default(), &parsed, &rules);
            assert_eq!(format!("{shared:?}"), format!("{alone:?}"), "body {body:.40}");
        }
    }

    #[test]
    fn a_body_that_is_not_json_is_reported_before_the_rule() {
        let path = AssertionKind::JsonPath { path: "$[".into(), comparison: Comparison::Exists, value: String::new() };
        assert!(check(path.clone(), "{").message.contains("body is not JSON"));
        assert!(check(path, "{}").message.contains("invalid JSONPath"));
        let schema = |s: &str| AssertionKind::JsonSchema { schema: s.into() };
        assert!(check(schema("{"), "{").message.contains("schema is not JSON"));
        assert!(check(schema(r##"{"$ref":"#"}"##), "{").message.contains("body is not JSON"));
        let xpath = AssertionKind::XPath { path: "r".into(), comparison: Comparison::Exists, value: String::new() };
        assert!(check(xpath, "<").message.contains("XPath must start with"));
    }

    #[test]
    fn rules_are_compiled_once_and_only_when_a_check_needs_them() {
        let path = |path: &str, comparison, value: &str| AssertionKind::JsonPath { path: path.into(), comparison, value: value.into() };
        let unique = AssertionKind::JsonSchema { schema: r#"{"type":"array","uniqueItems":true}"#.into() };
        let long_list = format!("{:?}", (0..3_000).collect::<Vec<u32>>());
        let rules = CompiledRules::default();
        let run = |checks: &[Assertion], body: &str| {
            evaluate_with(checks, &observed(body), &Redactor::default(), &ParsedBody::new(body.as_bytes()), &rules)
        };

        // A disabled check, a body that is not JSON and a check over the work
        // limit compile nothing.
        let mut disabled = all(vec![unique.clone(), path("$.a", Comparison::Exists, "")]);
        disabled.iter_mut().for_each(|a| a.enabled = false);
        assert!(run(&disabled, "[1]").is_empty());
        run(&all(vec![unique.clone(), path("$.a", Comparison::Exists, "")]), "not json");
        assert!(run(&all(vec![unique.clone()]), &long_list)[0].message.contains("validation-work limit"));
        assert_eq!(compiled(&rules), 0);
        // The limit is about each body: the same schema checks a short one.
        assert!(run(&all(vec![unique.clone()]), "[1,2]")[0].passed);
        assert!(!run(&all(vec![unique.clone()]), "[1,1]")[0].passed);
        assert!(run(&all(vec![unique]), &long_list)[0].message.contains("validation-work limit"));
        assert_eq!(compiled(&rules), 1);

        // Sends at the same time share each rule: a path, a pattern (also
        // one that does not compile), used by assertions and an extraction.
        let checks = all(vec![path("$.a", Comparison::Matches, "^x"), path("$.a", Comparison::Matches, "(")]);
        let regex =
            Extraction { variable: "v".into(), source: ExtractionSource::Regex { pattern: "^x".into(), group: 0 }, sensitive: false };
        std::thread::scope(|scope| {
            for i in 0..8 {
                let (rules, checks, regex) = (&rules, &checks, &regex);
                scope.spawn(move || {
                    for n in 0..20 {
                        let value = format!("{}{i}-{n}", if n % 2 == 0 { "x" } else { "y" });
                        let body = serde_json::json!({ "a": value }).to_string();
                        let parsed = ParsedBody::new(body.as_bytes());
                        let r = evaluate_with(checks, &observed(&body), &Redactor::default(), &parsed, rules);
                        assert_eq!((r[0].passed, r[0].actual.as_deref()), (n % 2 == 0, Some(value.as_str())));
                        assert!(r[1].message.starts_with("could not evaluate: invalid pattern:"), "{:?}", r[1]);
                        let parsed = ParsedBody::new(value.as_bytes());
                        let e = extract_with(std::slice::from_ref(regex), None, &parsed, None, rules);
                        assert_eq!(e[0].is_ok(), n % 2 == 0);
                    }
                });
            }
        });
        assert_eq!(compiled(&rules), 1 + 3);
        // A changed rule is another rule, and another run starts from nothing.
        assert!(!run(&all(vec![path("$.a", Comparison::Matches, "^y")]), r#"{"a":"x"}"#)[0].passed);
        assert_eq!(compiled(&rules), 1 + 4);
        assert_eq!(compiled(&CompiledRules::default()), 0);
    }

    /// A plan whose rules compile to far more than the budget keeps no more
    /// than it, and each rule gives the result of a check alone.
    #[test]
    fn rules_over_the_budget_are_evaluated_but_not_kept() {
        let rules = CompiledRules::default();
        let bytes = |rules: &CompiledRules| rules.kept.lock().bytes;
        let schema = |patterns: Vec<String>| {
            let members: Vec<_> = patterns.iter().map(|p| serde_json::json!({ "pattern": p })).collect();
            serde_json::json!({ "allOf": members }).to_string()
        };
        let compare_alone = |schema: String| {
            let checks = all(vec![AssertionKind::JsonSchema { schema }]);
            for body in [r#""aaax1""#, r#""b""#] {
                let parsed = ParsedBody::new(body.as_bytes());
                let shared = evaluate_with(&checks, &observed(body), &Redactor::default(), &parsed, &rules);
                assert_eq!(shared, evaluate(&checks, &observed(body), &Redactor::default()));
            }
            assert!(bytes(&rules) <= KEPT_RULES_BYTES);
        };
        let kept_validators = || rules.kept.lock().schemas.values().filter(|s| matches!(s.validator.get(), Some(Some(Ok(_))))).count();

        // Many patterns in one schema: charged before one is compiled.
        let many: Vec<String> = (0..128).map(|i| format!("^a{{1,300}}x{i}$")).collect();
        let before = compiled(&rules);
        compare_alone(schema(many));
        assert_eq!(compiled(&rules), before + 2, "at each use only");
        // A large pattern: tried within the kept size once, by the first
        // evaluation, which uses the validator it then compiles. Later ones
        // compile it once each.
        for i in 0..3 {
            let text = schema(vec![format!("^a{{2000}}x{i}$")]);
            let checks = all(vec![AssertionKind::JsonSchema { schema: text.clone() }]);
            for builds in [2, 1, 1] {
                let before = compiled(&rules);
                let body = format!("\"{}x{i}\"", "a".repeat(2000));
                let r = evaluate_with(&checks, &observed(&body), &Redactor::default(), &ParsedBody::new(body.as_bytes()), &rules);
                assert!(r[0].passed, "{:?}", r[0]);
                assert_eq!(compiled(&rules) - before, builds);
            }
            compare_alone(text);
        }
        assert_eq!(kept_validators(), 0);
        assert!(bytes(&rules) < 4 << 20, "a validator that is not kept gives its charge back");
        // Small ones are kept until the budget is used up.
        for i in 0..100 {
            compare_alone(schema(vec![format!("^a+x{i}$")]));
        }
        assert!((1..100).contains(&kept_validators()), "{}", kept_validators());

        // Patterns: the same, and one over the kept size still compiles.
        let rules = CompiledRules::default();
        assert_eq!(rules.with_pattern(r"^\w{8}$", |re| re.is_match("abcdefgh")), Ok(true));
        assert!(bytes(&rules) < 1 << 16, "too large to keep: {}", bytes(&rules));
        assert!(rules.with_pattern(r"\w{1000}", |_| ()).unwrap_err().contains("exceeds size limit of 1048576"));
        for i in 0..200 {
            assert_eq!(rules.with_pattern(&format!("^({i})$"), |re| re.is_match(&i.to_string())), Ok(true));
            assert!(bytes(&rules) <= KEPT_RULES_BYTES);
        }
        let kept = rules.kept.lock().patterns.len();
        assert!((20..200).contains(&kept), "{kept}");
    }

    #[test]
    fn a_path_the_parser_refuses_by_length_uses_no_budget() {
        let rules = CompiledRules::default();
        let long = format!("$.{}", "a".repeat(MAX_PATH_BYTES));
        let alone = format!("invalid JSONPath: {}", JsonPath::parse(&long).unwrap_err());
        assert_eq!(rules.with_path(&long, |_| ()), Err(alone));
        assert_eq!(json_path_in(&ParsedBody::new(b"{"), &long, &rules).unwrap_err(), json_path(b"{", &long).unwrap_err());
        assert!(rules.kept.lock().paths.is_empty());
        assert_eq!(rules.kept.lock().bytes, 0);
    }

    #[test]
    fn an_extraction_pattern_that_does_not_compile_leaves_the_body_alone() {
        let extraction = |pattern: &str| Extraction {
            variable: "v".into(),
            source: ExtractionSource::Regex { pattern: pattern.into(), group: 0 },
            sensitive: false,
        };
        let rules = CompiledRules::default();
        let run = |pattern: &str| extract_with(&[extraction(pattern)], None, &ParsedBody::new(b"\xffab"), None, &rules).remove(0);
        BODIES_DECODED.with(|n| n.set(0));
        for _ in 0..2 {
            assert!(run("(").unwrap_err().starts_with("extraction for 'v': invalid pattern:"));
        }
        assert_eq!(BODIES_DECODED.with(|n| n.get()), 0);
        assert_eq!(run("a.").unwrap().1, "ab");
        assert_eq!(BODIES_DECODED.with(|n| n.get()), 1);
    }
}
