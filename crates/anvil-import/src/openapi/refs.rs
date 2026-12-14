//! Bounded, internal-only `$ref` resolution.
//!
//! * `#/json/pointer` references are resolved inside the document, following
//!   chains up to `max_ref_depth` with cycle detection.
//! * Anything else (relative files, `http(s):` URLs, `urn:`/`$id` based
//!   URIs) is **never fetched**; it is recorded in the report as an external
//!   reference that requires explicit approval (DATA-009).
//! * Plain-name fragments (`#foo`, JSON Schema `$anchor`) are reported as
//!   unsupported.
//! * Every resolution is charged against `max_ref_expansions` for the whole
//!   import. A `$ref` longer than [`MAX_REF_LEN`] bytes is not followed, so
//!   one resolution step costs at most that much (decoding, lookup and the
//!   cycle check).

use crate::report::{ImportReport, Message};
use serde_json::Value;
use std::collections::HashSet;

/// Longest `$ref` followed, in bytes.
pub(crate) const MAX_REF_LEN: usize = 2_048;

#[derive(Clone, Copy)]
pub(crate) struct Refs<'a> {
    pub root: &'a Value,
    pub max_depth: usize,
    pub max_expansions: usize,
}

enum Target {
    Internal(String),
    External,
    Anchor,
}

fn classify(r: &str) -> Target {
    if r == "#" {
        return Target::Internal(String::new());
    }
    if let Some(frag) = r.strip_prefix('#') {
        if frag.starts_with('/') {
            let decoded = percent_encoding::percent_decode_str(frag).decode_utf8_lossy().into_owned();
            return Target::Internal(decoded);
        }
        return Target::Anchor;
    }
    Target::External
}

impl<'a> Refs<'a> {
    /// The `$ref` string of `v`, if it is a reference object.
    pub fn ref_of(v: &Value) -> Option<&str> {
        v.get("$ref").and_then(Value::as_str)
    }

    /// Follow `$ref` chains from `v` (located at `at`). Returns the first
    /// non-reference value and its pointer, or `None` (already reported)
    /// when the reference is external, dangling, cyclic or over budget.
    pub fn resolve<'v>(&self, v: &'v Value, at: &str, report: &mut ImportReport) -> Option<(&'v Value, String)>
    where
        'a: 'v,
    {
        let mut cur: &'v Value = v;
        let mut cur_ptr = at.to_string();
        let mut chain: HashSet<String> = HashSet::new();
        loop {
            let Some(r) = Self::ref_of(cur) else {
                return Some((cur, cur_ptr));
            };
            if r.len() > MAX_REF_LEN {
                report.warn(
                    "ref_too_long",
                    &cur_ptr,
                    Message::new("the $ref is longer than ").num(MAX_REF_LEN).text(" bytes and was not followed"),
                );
                return None;
            }
            if chain.len() >= self.max_depth {
                report.warn("ref_depth_limit", at, Message::new("a $ref chain longer than ").num(self.max_depth).text(" was not followed"));
                return None;
            }
            if report.counts.refs_resolved >= self.max_expansions {
                report.warn(
                    "ref_budget_exhausted",
                    at,
                    Message::new("the import reached its limit of ")
                        .num(self.max_expansions)
                        .text(" $ref resolutions; remaining references were not expanded"),
                );
                return None;
            }
            report.counts.refs_resolved += 1;
            match classify(r) {
                Target::Internal(p) => {
                    if chain.contains(&p) {
                        report.warn("ref_cycle", &cur_ptr, "the $ref forms a reference-only cycle");
                        return None;
                    }
                    let Some(target) = self.root.pointer(&p) else {
                        report.warn("dangling_ref", &cur_ptr, "the $ref does not point to anything in the document");
                        return None;
                    };
                    chain.insert(p.clone());
                    cur = target;
                    cur_ptr = p;
                }
                Target::External => {
                    report.external_ref(r, &cur_ptr);
                    return None;
                }
                Target::Anchor => {
                    report.unsupported(
                        "ref_anchor",
                        &cur_ptr,
                        "the $ref uses a plain-name fragment ($anchor/$id resolution is not supported)",
                    );
                    return None;
                }
            }
        }
    }

    /// Like [`Self::resolve`] but tolerates a non-reference value and never
    /// fails: returns `v` itself when resolution is impossible.
    pub fn resolve_or_self<'v>(&self, v: &'v Value, at: &str, report: &mut ImportReport) -> (&'v Value, String)
    where
        'a: 'v,
    {
        match self.resolve(v, at, report) {
            Some(x) => x,
            None => (v, at.to_string()),
        }
    }
}

/// Objects whose keys are names the document chose (a property, a
/// component, a path, a media type, …), not keywords: a key there is never
/// a literal-valued keyword.
const NAME_MAPS: &[&str] = &[
    "properties",
    "patternProperties",
    "dependentSchemas",
    "$defs",
    "definitions",
    "schemas",
    "responses",
    "parameters",
    "requestBodies",
    "headers",
    "securitySchemes",
    "links",
    "callbacks",
    "pathItems",
    "paths",
    "webhooks",
    "content",
    "encoding",
    "variables",
    "mapping",
    "securityDefinitions",
    "mediaTypes",
    "additionalOperations",
];

/// Keywords whose value is literal data (an example, a default, allowed
/// values), where a `$ref` key is data, not a reference.
const LITERALS: &[&str] = &["example", "default", "enum", "const", "value", "dataValue", "serializedValue"];

/// Report every external `$ref` (and Example `externalValue`) in the
/// document with its location (#694), whether or not generating a request
/// reaches it: a response schema, a webhook or an unused component is
/// listed as well, so `report.external_refs` holds every reference that
/// would need approval. Nothing is resolved or charged against the
/// resolution budget. The walk visits each node of the parsed document once
/// and holds only the open containers of the current path; each keeps its
/// pointer clipped to [`POINTER_KEPT`] bytes plus a digest of the whole, so a
/// long key costs its length once, not once per reference below it. Literal
/// data is skipped: values of `example`, `default`, `enum`, `const` and an
/// Example's value, a JSON Schema `examples` array, Swagger 2.0 `examples`
/// (payloads by media type), a Link's `requestBody` and `parameters`, and
/// `x-` extensions.
pub(crate) fn report_external_refs(root: &Value, swagger: bool, report: &mut ImportReport) {
    let mut stack: Vec<Frame<'_>> = vec![];
    enter(root, None, Kind::Object, &mut stack, report);
    while let Some(top) = stack.last_mut() {
        let kind = top.kind;
        let next = match &mut top.children {
            Children::Object(it) => it.next().map(|(k, c)| (Step::Key(k.as_str()), c)),
            Children::Array(it) => it.next().map(|(i, c)| (Step::Index(i), c)),
        };
        let Some((step, child)) = next else {
            stack.pop();
            continue;
        };
        let at_root = stack.len() == 1;
        let child_kind = match (step, kind) {
            // The Paths object and an operation's Responses object are maps
            // that also take extensions.
            (Step::Key(k), Kind::NameMap(_, true)) if k.starts_with("x-") => continue,
            (Step::Key(_), Kind::NameMap("links", _)) => Kind::Link,
            (Step::Key(_), Kind::NameMap(..)) => Kind::Object,
            (Step::Key(k), Kind::Link) if k == "requestBody" || k == "parameters" => continue,
            (Step::Key(k), _) => {
                if LITERALS.contains(&k) || k.starts_with("x-") || (k == "examples" && (swagger || child.is_array())) {
                    continue;
                }
                match NAME_MAPS.iter().find(|m| **m == k) {
                    // Reusable responses (under `components`, or Swagger
                    // 2.0's top level) are named, so `x-Error` is a name.
                    Some(m) => Kind::NameMap(m, *m == "paths" || (*m == "responses" && !at_root && kind != Kind::Components)),
                    None if k == "examples" => Kind::NameMap("examples", false),
                    None if k == "components" && at_root => Kind::Components,
                    None => Kind::Object,
                }
            }
            (Step::Index(_), _) => Kind::Object,
        };
        enter(child, Some(step), child_kind, &mut stack, report);
    }
}

/// Bytes of a pointer kept as written; a longer one is reported clipped,
/// with a digest of the whole.
const POINTER_KEPT: usize = 1_024;

#[derive(Clone, Copy)]
enum Step<'v> {
    Key(&'v str),
    Index(usize),
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// An object of keywords (or an array).
    Object,
    /// A map whose keys are names ([`NAME_MAPS`]), with its key and whether
    /// it also takes `x-` extensions.
    NameMap(&'static str, bool),
    /// The root's `components`, whose maps hold named, reusable objects.
    Components,
    /// A Link Object, whose `requestBody` and `parameters` are literal.
    Link,
}

enum Children<'v> {
    Object(serde_json::map::Iter<'v>),
    Array(std::iter::Enumerate<std::slice::Iter<'v, Value>>),
}

/// An open container of [`report_external_refs`]'s path.
struct Frame<'v> {
    kind: Kind,
    /// Its pointer, clipped to [`POINTER_KEPT`] bytes.
    pointer: String,
    /// The whole pointer's length and FNV-1a digest.
    len: usize,
    digest: u64,
    children: Children<'v>,
}

impl Frame<'_> {
    fn shown(&self) -> String {
        if self.len <= POINTER_KEPT { self.pointer.clone() } else { format!("{}#{:016x}", self.pointer, self.digest) }
    }
}

/// Open `v` (a container) on the path and report its references.
fn enter<'v>(v: &'v Value, step: Option<Step<'v>>, kind: Kind, stack: &mut Vec<Frame<'v>>, report: &mut ImportReport) {
    let children = match v {
        Value::Object(m) => Children::Object(m.iter()),
        Value::Array(a) => Children::Array(a.iter().enumerate()),
        _ => return,
    };
    let (mut pointer, mut len, mut digest) = match stack.last() {
        Some(parent) => (parent.pointer.clone(), parent.len, parent.digest),
        None => (String::new(), 0, 0xcbf2_9ce4_8422_2325),
    };
    let index;
    let token = match step {
        Some(Step::Key(k)) => Some(k),
        Some(Step::Index(i)) => {
            index = i.to_string();
            Some(index.as_str())
        }
        None => None,
    };
    if let Some(token) = token {
        let mut push = |c: char| {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                digest = (digest ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
            len += c.len_utf8();
            if pointer.len() + c.len_utf8() <= POINTER_KEPT {
                pointer.push(c);
            }
        };
        push('/');
        for c in token.chars() {
            match c {
                '~' => "~0".chars().for_each(&mut push),
                '/' => "~1".chars().for_each(&mut push),
                c => push(c),
            }
        }
    }
    stack.push(Frame { kind, pointer, len, digest, children });
    let (Value::Object(m), Kind::Object | Kind::Link | Kind::Components) = (v, kind) else { return };
    let at = || stack.last().map(Frame::shown).unwrap_or_default();
    if let Some(r) = m.get("$ref").and_then(Value::as_str) {
        if r.len() > MAX_REF_LEN {
            // Not followed, so not listed: say so, as resolution does.
            report.warn(
                "ref_too_long",
                &at(),
                Message::new("the $ref is longer than ").num(MAX_REF_LEN).text(" bytes and was not followed"),
            );
        } else if matches!(classify(r), Target::External) {
            report.external_ref(r, &at());
        }
    }
    if let Some(u) = m.get("externalValue").and_then(Value::as_str) {
        report.external_ref(u, &crate::util::ptr(&at(), "externalValue"));
    }
}

/// Last path segment of an internal reference (`#/components/schemas/Pet` → `Pet`).
pub(crate) fn ref_name(r: &str) -> Option<String> {
    let frag = r.split('#').nth(1)?;
    let last = frag.rsplit('/').next()?;
    if last.is_empty() {
        return None;
    }
    Some(last.replace("~1", "/").replace("~0", "~"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn resolves_chains_and_reports_external() {
        let root = json!({
            "a": {"$ref": "#/b"},
            "b": {"$ref": "#/c"},
            "c": {"type": "string"},
            "loop1": {"$ref": "#/loop2"},
            "loop2": {"$ref": "#/loop1"},
            "ext": {"$ref": "other.yaml#/X"},
            "sp": {"$ref": "#/with%20space"},
            "with space": {"type": "integer"}
        });
        let refs = Refs { root: &root, max_depth: 8, max_expansions: 100 };
        let mut rep = ImportReport::default();
        let (v, p) = refs.resolve(&root["a"], "/a", &mut rep).unwrap();
        assert_eq!(v["type"], "string");
        assert_eq!(p, "/c");
        assert!(refs.resolve(&root["loop1"], "/loop1", &mut rep).is_none());
        assert!(rep.has_code("ref_cycle"));
        assert!(refs.resolve(&root["ext"], "/ext", &mut rep).is_none());
        assert_eq!(rep.external_refs.len(), 1);
        assert_eq!(refs.resolve(&root["sp"], "/sp", &mut rep).unwrap().0["type"], "integer");
    }

    #[test]
    fn long_refs_are_not_followed() {
        let long = format!("#/{}", "x".repeat(MAX_REF_LEN));
        let root = json!({"a": {"$ref": long}});
        let refs = Refs { root: &root, max_depth: 8, max_expansions: 100 };
        let mut rep = ImportReport::default();
        assert!(refs.resolve(&root["a"], "/a", &mut rep).is_none());
        assert!(rep.has_code("ref_too_long"));
        assert_eq!(rep.counts.refs_resolved, 0);
    }

    #[test]
    fn names() {
        assert_eq!(ref_name("#/components/schemas/Pet").as_deref(), Some("Pet"));
        assert_eq!(ref_name("#/definitions/a~1b").as_deref(), Some("a/b"));
    }
}
