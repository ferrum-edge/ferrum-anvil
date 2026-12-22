//! JSONPath (RFC 9535) with a limit on the work and memory of a query. Used
//! for the `given` of a rule and for JSONPath assertions and extractions.
//!
//! A descendant segment (`..`) looks at everything below each value it is
//! applied to and a value selected twice counts twice, so the work of a query
//! can be many times the size of the document. A query therefore walks the
//! document depth first, which gives the values in the order the RFC asks for
//! without a list per segment, and charges what it looks at to a [`Work`]
//! budget. A path has limits of its own, which also bound the recursion.

use regex::{Regex, RegexBuilder};
use serde_json::{Number, Value};
use std::borrow::Cow;

/// Length of a path, in bytes.
pub const MAX_PATH_BYTES: usize = 16 * 1024;
/// Segments (`.name`, `[…]`, `..name`) of a path, and of each path in a
/// filter. Each one goes at least one level down the document.
pub const MAX_SEGMENTS: usize = 64;
/// How deep the filters, parentheses and function calls of a path nest.
pub const MAX_NESTING: usize = 8;
/// Steps a query on a response body may take.
pub const MAX_STEPS: u64 = 100_000_000;
/// Values one query may select.
pub const MAX_SELECTED: usize = 1_000_000;
/// Bytes of text compared or copied for one step.
const TEXT_PER_STEP: u64 = 32;
/// The compiled sizes a regular expression is tried with, and the steps each
/// try costs: compiling takes time in proportion to the size.
const PATTERN_SIZES: [(usize, u64); 2] = [(64 << 10, 20_000), (4 << 20, 2_000_000)];
/// Compiled regular expressions a query keeps for its next values.
const PATTERNS_KEPT: usize = 16;
/// Largest index, end or step of a slice: 2^53 - 1 (RFC 9535, 2.1).
const MAX_INTEGER: i64 = (1 << 53) - 1;

/// Why a query was stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TooMuch {
    #[error("the path was stopped after {0} steps: a path with fewer `..` and `*` takes fewer")]
    Steps(u64),
    #[error("the path selects more than {MAX_SELECTED} values")]
    Values,
    #[error("a regular expression of the path is too large once compiled")]
    Pattern,
}

/// The steps a query may take. One step is one value looked at or 32 bytes of
/// text compared.
#[derive(Debug)]
pub struct Work {
    max: u64,
    left: u64,
}

impl Work {
    pub fn new(steps: u64) -> Work {
        Work { max: steps, left: steps }
    }

    /// Take `steps`. Once they do not fit, nothing more does.
    pub fn charge(&mut self, steps: u64) -> Result<(), TooMuch> {
        match self.left.checked_sub(steps) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.left = 0;
                Err(TooMuch::Steps(self.max))
            }
        }
    }

    /// Take the steps of reading `bytes` of text.
    pub fn text(&mut self, bytes: usize) -> Result<(), TooMuch> {
        self.charge(bytes as u64 / TEXT_PER_STEP)
    }
}

/// A path that does not follow the grammar, or is over a limit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("at position {position}, {message}")]
pub struct ParseError {
    /// Byte of the path, from 1.
    pub position: usize,
    pub message: String,
}

/// A parsed path.
#[derive(Debug)]
pub struct JsonPath(Query);

#[derive(Debug)]
struct Query {
    /// `$`; otherwise `@`, the value a filter is applied to.
    from_root: bool,
    segments: Vec<Segment>,
}

impl Query {
    /// Whether it selects at most one value, whatever the document.
    fn is_singular(&self) -> bool {
        self.segments.iter().all(|s| !s.descendants && matches!(s.selectors[..], [Selector::Name(_) | Selector::Index(_)]))
    }
}

#[derive(Debug)]
struct Segment {
    /// `..`: also applied to everything below the value.
    descendants: bool,
    selectors: Vec<Selector>,
}

#[derive(Debug)]
enum Selector {
    Name(String),
    Every,
    Index(i64),
    Slice { start: Option<i64>, end: Option<i64>, step: Option<i64> },
    Filter(Test),
}

/// What a filter asks of a value.
#[derive(Debug)]
enum Test {
    Any(Vec<Test>),
    All(Vec<Test>),
    Not(Box<Test>),
    Exists(Query),
    Compare(Operand, Comparison, Operand),
    /// `match()` (the whole text) or `search()` (any part of it).
    Matches {
        text: Operand,
        pattern: Operand,
        whole: bool,
    },
}

#[derive(Debug, Clone, Copy)]
enum Comparison {
    Equal,
    NotEqual,
    LessOrEqual,
    GreaterOrEqual,
    Less,
    Greater,
}

/// A side of a comparison, or an argument of a function.
#[derive(Debug)]
enum Operand {
    Literal(Value),
    /// A path that selects at most one value.
    Query(Query),
    Length(Box<Operand>),
    Count(Query),
    Value(Query),
}

impl JsonPath {
    pub fn parse(text: &str) -> Result<JsonPath, ParseError> {
        let mut p = Parser { text, at: 0, nesting: 0 };
        if text.len() > MAX_PATH_BYTES {
            return p.error(format!("the path is longer than {MAX_PATH_BYTES} bytes"));
        }
        if !p.eat("$") {
            return p.error("a path starts with $");
        }
        let query = p.query(true)?;
        if p.at < text.len() {
            return p.error("expected .name, ..name or [ here");
        }
        Ok(JsonPath(query))
    }

    /// The values the path selects in `root`, in document order; one that is
    /// selected twice is there twice.
    pub fn select<'a>(&'a self, root: &'a Value, work: &mut Work) -> Result<Vec<&'a Value>, TooMuch> {
        let mut selected = Selected(vec![]);
        self.run(root, work, &mut selected)?;
        Ok(selected.0)
    }

    /// Call `each` for every value the path selects in `root`, with its JSON
    /// Pointer and what is left of `work`.
    pub fn for_each<'a, F>(&'a self, root: &'a Value, work: &mut Work, each: F) -> Result<(), TooMuch>
    where
        F: FnMut(&str, &'a Value, &mut Work) -> Result<(), TooMuch>,
    {
        self.run(root, work, &mut Located { pointer: String::new(), marks: vec![], each })
    }

    fn run<'a>(&'a self, root: &'a Value, work: &mut Work, visit: &mut dyn Visit<'a>) -> Result<(), TooMuch> {
        Eval { root, work, patterns: vec![] }.query(&self.0, root, visit)
    }
}

/// How a value is reached from the one that holds it.
#[derive(Clone, Copy)]
enum Step<'a> {
    Name(&'a str),
    Index(usize),
}

impl Step<'_> {
    fn cost(self) -> u64 {
        match self {
            Step::Name(name) => 1 + name.len() as u64 / TEXT_PER_STEP,
            Step::Index(_) => 1,
        }
    }
}

/// The members of a value with the way to each; a scalar has none.
enum Members<'a> {
    Items(std::iter::Enumerate<std::slice::Iter<'a, Value>>),
    Fields(serde_json::map::Iter<'a>),
    Scalar,
}

impl<'a> Members<'a> {
    fn of(value: &'a Value) -> Members<'a> {
        match value {
            Value::Array(items) => Members::Items(items.iter().enumerate()),
            Value::Object(fields) => Members::Fields(fields.iter()),
            _ => Members::Scalar,
        }
    }
}

impl<'a> Iterator for Members<'a> {
    type Item = (Step<'a>, &'a Value);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Members::Items(items) => items.next().map(|(i, v)| (Step::Index(i), v)),
            Members::Fields(fields) => fields.next().map(|(k, v)| (Step::Name(k), v)),
            Members::Scalar => None,
        }
    }
}

/// Why a walk ends early.
enum Halt {
    /// The visitor has what it needs.
    Enough,
    TooMuch(TooMuch),
}

impl From<TooMuch> for Halt {
    fn from(e: TooMuch) -> Halt {
        Halt::TooMuch(e)
    }
}

/// Receives what a walk selects. `enter` and `leave` frame the values on the
/// way to one; `found` gives the last step (none for the start of the walk).
trait Visit<'a> {
    fn enter(&mut self, _step: Step<'a>) {}
    fn leave(&mut self) {}
    fn found(&mut self, step: Option<Step<'a>>, value: &'a Value, work: &mut Work) -> Result<(), Halt>;
}

struct Selected<'a>(Vec<&'a Value>);

impl<'a> Visit<'a> for Selected<'a> {
    fn found(&mut self, _: Option<Step<'a>>, value: &'a Value, _: &mut Work) -> Result<(), Halt> {
        if self.0.len() == MAX_SELECTED {
            return Err(TooMuch::Values.into());
        }
        self.0.push(value);
        Ok(())
    }
}

/// Counts what a path in a filter selects, up to `enough`.
struct Counted<'a> {
    first: Option<&'a Value>,
    count: usize,
    enough: usize,
}

impl<'a> Visit<'a> for Counted<'a> {
    fn found(&mut self, _: Option<Step<'a>>, value: &'a Value, _: &mut Work) -> Result<(), Halt> {
        self.first = self.first.or(Some(value));
        self.count += 1;
        if self.count >= self.enough { Err(Halt::Enough) } else { Ok(()) }
    }
}

/// Keeps the JSON Pointer of where the walk is.
struct Located<F> {
    pointer: String,
    /// Length of `pointer` before each step of it.
    marks: Vec<usize>,
    each: F,
}

impl<'a, F> Visit<'a> for Located<F>
where
    F: FnMut(&str, &'a Value, &mut Work) -> Result<(), TooMuch>,
{
    fn enter(&mut self, step: Step<'a>) {
        self.marks.push(self.pointer.len());
        self.pointer.push('/');
        match step {
            Step::Index(i) => self.pointer.push_str(&i.to_string()),
            Step::Name(name) => {
                for c in name.chars() {
                    match c {
                        '~' => self.pointer.push_str("~0"),
                        '/' => self.pointer.push_str("~1"),
                        c => self.pointer.push(c),
                    }
                }
            }
        }
    }

    fn leave(&mut self) {
        self.pointer.truncate(self.marks.pop().unwrap_or(0));
    }

    fn found(&mut self, step: Option<Step<'a>>, value: &'a Value, work: &mut Work) -> Result<(), Halt> {
        match step {
            None => (self.each)(&self.pointer, value, work)?,
            Some(step) => {
                self.enter(step);
                (self.each)(&self.pointer, value, work)?;
                self.leave();
            }
        }
        Ok(())
    }
}

/// A query in progress.
struct Eval<'a, 'w> {
    root: &'a Value,
    work: &'w mut Work,
    /// The last [`PATTERNS_KEPT`] regular expressions compiled, by text and
    /// `whole`. `None`: not a valid one, which matches nothing.
    patterns: Vec<(String, bool, Option<Regex>)>,
}

impl<'a> Eval<'a, '_> {
    fn query(&mut self, query: &'a Query, current: &'a Value, visit: &mut dyn Visit<'a>) -> Result<(), TooMuch> {
        let start = if query.from_root { self.root } else { current };
        match self.walk(start, &query.segments, visit) {
            Ok(()) | Err(Halt::Enough) => Ok(()),
            Err(Halt::TooMuch(e)) => Err(e),
        }
    }

    /// Apply `segments` to `node`. Every call goes a segment further, so the
    /// recursion is as deep as the path is long.
    fn walk(&mut self, node: &'a Value, segments: &'a [Segment], visit: &mut dyn Visit<'a>) -> Result<(), Halt> {
        let Some((segment, rest)) = segments.split_first() else { return visit.found(None, node, self.work) };
        self.select(node, segment, rest, visit)?;
        if !segment.descendants {
            return Ok(());
        }
        let mut open = vec![Members::of(node)];
        while let Some(members) = open.last_mut() {
            let Some((step, child)) = members.next() else {
                open.pop();
                if !open.is_empty() {
                    visit.leave();
                }
                continue;
            };
            self.work.charge(step.cost())?;
            if child.is_array() || child.is_object() {
                visit.enter(step);
                self.select(child, segment, rest, visit)?;
                open.push(Members::of(child));
            }
        }
        Ok(())
    }

    /// Apply the selectors of `segment` to `node` itself, and `rest` to what
    /// they select.
    fn select(&mut self, node: &'a Value, segment: &'a Segment, rest: &'a [Segment], visit: &mut dyn Visit<'a>) -> Result<(), Halt> {
        for selector in &segment.selectors {
            self.work.charge(1)?;
            match (selector, node) {
                (Selector::Name(name), Value::Object(fields)) => {
                    if let Some((key, child)) = fields.get_key_value(name) {
                        self.take(Step::Name(key), child, rest, visit)?;
                    }
                }
                (Selector::Index(i), Value::Array(items)) => {
                    let i = if *i < 0 { items.len().checked_sub(i.unsigned_abs() as usize) } else { usize::try_from(*i).ok() };
                    if let Some((i, child)) = i.and_then(|i| Some((i, items.get(i)?))) {
                        self.take(Step::Index(i), child, rest, visit)?;
                    }
                }
                (Selector::Slice { start, end, step }, Value::Array(items)) => {
                    for i in slice(items.len(), *start, *end, *step) {
                        self.take(Step::Index(i), &items[i], rest, visit)?;
                    }
                }
                (Selector::Every, _) => {
                    for (step, child) in Members::of(node) {
                        self.take(step, child, rest, visit)?;
                    }
                }
                (Selector::Filter(test), _) => {
                    for (step, child) in Members::of(node) {
                        if self.test(test, child)? {
                            self.take(step, child, rest, visit)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn take(&mut self, step: Step<'a>, child: &'a Value, rest: &'a [Segment], visit: &mut dyn Visit<'a>) -> Result<(), Halt> {
        self.work.charge(step.cost())?;
        if rest.is_empty() {
            return visit.found(Some(step), child, self.work);
        }
        visit.enter(step);
        self.walk(child, rest, visit)?;
        visit.leave();
        Ok(())
    }

    fn test(&mut self, test: &'a Test, current: &'a Value) -> Result<bool, TooMuch> {
        self.work.charge(1)?;
        match test {
            Test::Any(tests) => {
                for t in tests {
                    if self.test(t, current)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Test::All(tests) => {
                for t in tests {
                    if !self.test(t, current)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Test::Not(test) => Ok(!self.test(test, current)?),
            Test::Exists(query) => Ok(self.count(query, current, 1)?.count > 0),
            Test::Compare(left, comparison, right) => {
                let left = self.operand(left, current)?;
                let right = self.operand(right, current)?;
                self.compare(left.as_deref(), *comparison, right.as_deref())
            }
            Test::Matches { text, pattern, whole } => {
                let text = self.operand(text, current)?;
                let pattern = self.operand(pattern, current)?;
                match (text.as_deref(), pattern.as_deref()) {
                    (Some(Value::String(text)), Some(Value::String(pattern))) => self.matches(text, pattern, *whole),
                    _ => Ok(false),
                }
            }
        }
    }

    /// What `query` selects, counted up to `enough`.
    fn count(&mut self, query: &'a Query, current: &'a Value, enough: usize) -> Result<Counted<'a>, TooMuch> {
        let mut counted = Counted { first: None, count: 0, enough };
        self.query(query, current, &mut counted)?;
        Ok(counted)
    }

    /// The value of `operand`; `None` is the RFC's "Nothing".
    fn operand(&mut self, operand: &'a Operand, current: &'a Value) -> Result<Option<Cow<'a, Value>>, TooMuch> {
        Ok(match operand {
            Operand::Literal(value) => Some(Cow::Borrowed(value)),
            Operand::Query(query) => self.count(query, current, 1)?.first.map(Cow::Borrowed),
            Operand::Value(query) => {
                let found = self.count(query, current, 2)?;
                found.first.filter(|_| found.count == 1).map(Cow::Borrowed)
            }
            Operand::Count(query) => Some(Cow::Owned(self.count(query, current, usize::MAX)?.count.into())),
            Operand::Length(of) => {
                let value = self.operand(of, current)?;
                let length = match value.as_deref() {
                    Some(Value::String(text)) => {
                        self.work.text(text.len())?;
                        text.chars().count()
                    }
                    Some(Value::Array(items)) => items.len(),
                    Some(Value::Object(fields)) => fields.len(),
                    _ => return Ok(None),
                };
                Some(Cow::Owned(length.into()))
            }
        })
    }

    fn compare(&mut self, left: Option<&Value>, comparison: Comparison, right: Option<&Value>) -> Result<bool, TooMuch> {
        Ok(match comparison {
            Comparison::Equal => self.equal(left, right)?,
            Comparison::NotEqual => !self.equal(left, right)?,
            Comparison::Less => self.less(left, right)?,
            Comparison::LessOrEqual => self.less(left, right)? || self.equal(left, right)?,
            Comparison::Greater => self.less(right, left)?,
            Comparison::GreaterOrEqual => self.less(right, left)? || self.equal(left, right)?,
        })
    }

    fn equal(&mut self, left: Option<&Value>, right: Option<&Value>) -> Result<bool, TooMuch> {
        match (left, right) {
            (Some(Value::Number(l)), Some(Value::Number(r))) => Ok(l.as_f64() == r.as_f64()),
            (Some(l), Some(r)) => self.same(l, r),
            (left, right) => Ok(left.is_none() && right.is_none()),
        }
    }

    /// `left == right`, charged as it goes.
    fn same(&mut self, left: &Value, right: &Value) -> Result<bool, TooMuch> {
        self.work.charge(1)?;
        match (left, right) {
            (Value::String(l), Value::String(r)) if l.len() == r.len() => {
                self.work.text(l.len())?;
                Ok(l == r)
            }
            (Value::Array(l), Value::Array(r)) if l.len() == r.len() => {
                for (l, r) in l.iter().zip(r) {
                    if !self.same(l, r)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (Value::Object(l), Value::Object(r)) if l.len() == r.len() => {
                for (key, l) in l {
                    self.work.text(key.len())?;
                    let Some(r) = r.get(key) else { return Ok(false) };
                    if !self.same(l, r)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (Value::String(_) | Value::Array(_) | Value::Object(_), _) => Ok(false),
            (l, r) => Ok(l == r),
        }
    }

    /// `left < right`: only numbers and texts have an order.
    fn less(&mut self, left: Option<&Value>, right: Option<&Value>) -> Result<bool, TooMuch> {
        match (left, right) {
            (Some(Value::Number(l)), Some(Value::Number(r))) => Ok(matches!((l.as_f64(), r.as_f64()), (Some(l), Some(r)) if l < r)),
            (Some(Value::String(l)), Some(Value::String(r))) => {
                self.work.text(l.len().min(r.len()))?;
                Ok(l < r)
            }
            _ => Ok(false),
        }
    }

    fn matches(&mut self, text: &str, pattern: &str, whole: bool) -> Result<bool, TooMuch> {
        // Matching takes far longer per byte than comparing.
        self.work.charge(1 + text.len() as u64)?;
        self.work.text(pattern.len())?;
        let kept = self.patterns.iter().position(|(p, w, _)| *w == whole && p == pattern);
        let at = match kept {
            Some(at) => at,
            None => {
                let compiled = self.compile(pattern, whole)?;
                if self.patterns.len() == PATTERNS_KEPT {
                    self.patterns.remove(0);
                }
                self.patterns.push((pattern.to_string(), whole, compiled));
                self.patterns.len() - 1
            }
        };
        Ok(self.patterns[at].2.as_ref().is_some_and(|regex| regex.is_match(text)))
    }

    fn compile(&mut self, pattern: &str, whole: bool) -> Result<Option<Regex>, TooMuch> {
        // `(?R)`: like the RFC's `.`, not a carriage return either.
        let source = if whole { format!("(?R)^(?:{pattern})$") } else { format!("(?R)(?:{pattern})") };
        for (size, steps) in PATTERN_SIZES {
            self.work.charge(steps + pattern.len() as u64)?;
            match RegexBuilder::new(&source).size_limit(size).build() {
                Ok(regex) => return Ok(Some(regex)),
                Err(regex::Error::CompiledTooBig(_)) => {}
                Err(_) => return Ok(None),
            }
        }
        Err(TooMuch::Pattern)
    }
}

/// The indexes a slice of an array of `len` items selects (RFC 9535, 2.3.4.2).
fn slice(len: usize, start: Option<i64>, end: Option<i64>, step: Option<i64>) -> impl Iterator<Item = usize> {
    let len = i64::try_from(len).unwrap_or(i64::MAX);
    let step = step.unwrap_or(1);
    let from_start = |i: i64| if i < 0 { len + i } else { i };
    let (first, stop) = if step < 0 {
        (start.map_or(len - 1, from_start).clamp(-1, len - 1), end.map_or(-1, from_start).clamp(-1, len - 1))
    } else {
        (start.map_or(0, from_start).clamp(0, len), end.map_or(len, from_start).clamp(0, len))
    };
    std::iter::successors(Some(first), move |i| i.checked_add(step))
        .take_while(move |i| (step > 0 && *i < stop) || (step < 0 && *i > stop))
        .filter_map(|i| usize::try_from(i).ok())
}

/// A part of a filter whose use depends on what follows it.
enum Term {
    Query(Query),
    Operand(Operand),
    Test(Test),
}

struct Parser<'s> {
    text: &'s str,
    /// Bytes read.
    at: usize,
    nesting: usize,
}

impl<'s> Parser<'s> {
    fn rest(&self) -> &'s str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += c.len_utf8();
        Some(c)
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    /// Read the characters `of` accepts.
    fn run(&mut self, of: impl Fn(char) -> bool) -> &'s str {
        let rest = self.rest();
        let len = rest.find(|c: char| !of(c)).unwrap_or(rest.len());
        self.at += len;
        &rest[..len]
    }

    fn space(&mut self) {
        self.run(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError { position: self.at + 1, message: message.into() })
    }

    fn expect(&mut self, token: &str) -> Result<(), ParseError> {
        self.space();
        if self.eat(token) { Ok(()) } else { self.error(format!("expected {token} here")) }
    }

    /// Parse what is inside a filter, parentheses or a function call.
    fn nested<T>(&mut self, parse: impl FnOnce(&mut Self) -> Result<T, ParseError>) -> Result<T, ParseError> {
        if self.nesting == MAX_NESTING {
            return self.error(format!("filters, parentheses and functions nest at most {MAX_NESTING} deep"));
        }
        self.nesting += 1;
        let parsed = parse(self);
        self.nesting -= 1;
        parsed
    }

    /// The segments after `$` or `@`.
    fn query(&mut self, from_root: bool) -> Result<Query, ParseError> {
        let mut segments = vec![];
        loop {
            let before = self.at;
            self.space();
            let descendants = self.eat("..");
            let shorthand = if descendants { self.peek() != Some('[') } else { self.eat(".") };
            let selectors = if shorthand {
                vec![if self.eat("*") { Selector::Every } else { Selector::Name(self.name()?) }]
            } else if self.eat("[") {
                self.selectors()?
            } else {
                // The space belongs to what follows the path.
                self.at = before;
                return Ok(Query { from_root, segments });
            };
            if segments.len() == MAX_SEGMENTS {
                return self.error(format!("a path has at most {MAX_SEGMENTS} segments"));
            }
            segments.push(Segment { descendants, selectors });
        }
    }

    fn name(&mut self) -> Result<String, ParseError> {
        if !self.peek().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || !c.is_ascii()) {
            return self.error("expected a name (letters, digits and _; write another name as ['name'])");
        }
        Ok(self.run(|c| c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii()).to_string())
    }

    /// The list after `[`.
    fn selectors(&mut self) -> Result<Vec<Selector>, ParseError> {
        let mut selectors = vec![];
        loop {
            self.space();
            selectors.push(self.selector()?);
            self.space();
            if self.eat("]") {
                return Ok(selectors);
            }
            if !self.eat(",") {
                return self.error("expected , or ] here");
            }
        }
    }

    fn selector(&mut self) -> Result<Selector, ParseError> {
        if let Some(quote @ ('\'' | '"')) = self.peek() {
            return Ok(Selector::Name(self.string(quote)?));
        }
        if self.eat("*") {
            return Ok(Selector::Every);
        }
        if self.eat("?") {
            return self.nested(|p| Ok(Selector::Filter(p.any()?)));
        }
        let start = self.integer()?;
        self.space();
        if !self.eat(":") {
            return match start {
                Some(i) => Ok(Selector::Index(i)),
                None => self.error("expected a name in quotes, an index, a slice, * or ?filter"),
            };
        }
        self.space();
        let end = self.integer()?;
        self.space();
        let step = if self.eat(":") {
            self.space();
            self.integer()?
        } else {
            None
        };
        Ok(Selector::Slice { start, end, step })
    }

    /// An index, or an end or the step of a slice, if there is one here.
    fn integer(&mut self) -> Result<Option<i64>, ParseError> {
        let text = self.run(|c| c == '-' || c.is_ascii_digit());
        if text.is_empty() {
            return Ok(None);
        }
        let digits = text.strip_prefix('-').unwrap_or(text);
        let value = text.parse::<i64>().ok().filter(|i| (-MAX_INTEGER..=MAX_INTEGER).contains(i));
        match value {
            Some(i) if text == "0" || !digits.starts_with('0') => Ok(Some(i)),
            _ => self.error(format!("'{text}' is not an index")),
        }
    }

    /// Tests joined by `||`.
    fn any(&mut self) -> Result<Test, ParseError> {
        let mut tests = vec![];
        loop {
            tests.push(self.all()?);
            self.space();
            if !self.eat("||") {
                return Ok(if tests.len() == 1 { tests.remove(0) } else { Test::Any(tests) });
            }
        }
    }

    /// Tests joined by `&&`.
    fn all(&mut self) -> Result<Test, ParseError> {
        let mut tests = vec![];
        loop {
            self.space();
            tests.push(self.test()?);
            self.space();
            if !self.eat("&&") {
                return Ok(if tests.len() == 1 { tests.remove(0) } else { Test::All(tests) });
            }
        }
    }

    fn test(&mut self) -> Result<Test, ParseError> {
        let not = self.eat("!");
        if not {
            self.space();
        }
        let test = if self.eat("(") {
            self.nested(|p| {
                let test = p.any()?;
                p.expect(")")?;
                Ok(test)
            })?
        } else {
            let left = self.term()?;
            // `!` applies to a whole comparison only in parentheses.
            let comparison = if not { None } else { self.comparison() };
            match comparison {
                Some(comparison) => {
                    let left = self.operand(left)?;
                    self.space();
                    let right = self.term()?;
                    Test::Compare(left, comparison, self.operand(right)?)
                }
                None => match left {
                    Term::Query(query) => Test::Exists(query),
                    Term::Test(test) => test,
                    Term::Operand(_) => return self.error("expected a comparison here"),
                },
            }
        };
        Ok(if not { Test::Not(Box::new(test)) } else { test })
    }

    fn comparison(&mut self) -> Option<Comparison> {
        const ALL: [(&str, Comparison); 6] = [
            ("==", Comparison::Equal),
            ("!=", Comparison::NotEqual),
            ("<=", Comparison::LessOrEqual),
            (">=", Comparison::GreaterOrEqual),
            ("<", Comparison::Less),
            (">", Comparison::Greater),
        ];
        self.space();
        ALL.into_iter().find(|(token, _)| self.eat(token)).map(|(_, comparison)| comparison)
    }

    fn term(&mut self) -> Result<Term, ParseError> {
        if self.eat("$") {
            return Ok(Term::Query(self.query(true)?));
        }
        if self.eat("@") {
            return Ok(Term::Query(self.query(false)?));
        }
        let literal = match self.peek() {
            Some(quote @ ('\'' | '"')) => Value::String(self.string(quote)?),
            Some('-' | '0'..='9') => {
                let text = self.run(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'));
                match text.parse::<Number>() {
                    Ok(number) => Value::Number(number),
                    Err(_) => return self.error(format!("'{text}' is not a number")),
                }
            }
            Some('a'..='z') => match self.run(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                function => return self.nested(|p| p.call(function)),
            },
            _ => return self.error("expected a path ($ or @), a value or a function here"),
        };
        Ok(Term::Operand(Operand::Literal(literal)))
    }

    /// `term` as a side of a comparison or an argument that is one value.
    fn operand(&self, term: Term) -> Result<Operand, ParseError> {
        match term {
            Term::Operand(operand) => Ok(operand),
            Term::Query(query) if query.is_singular() => Ok(Operand::Query(query)),
            Term::Query(_) => self.error("the path before this can select several values where one is needed"),
            Term::Test(_) => self.error("match() and search() are true or false and are not compared"),
        }
    }

    /// The arguments of `function` and the parentheses around them.
    fn call(&mut self, function: &str) -> Result<Term, ParseError> {
        if !matches!(function, "length" | "count" | "value" | "match" | "search") {
            return self.error(format!("there is no function '{function}' (length, count, value, match, search)"));
        }
        if !self.eat("(") {
            return self.error("expected ( here");
        }
        self.space();
        let first = self.term()?;
        let call = match (function, first) {
            ("count", Term::Query(query)) => Term::Operand(Operand::Count(query)),
            ("value", Term::Query(query)) => Term::Operand(Operand::Value(query)),
            ("count" | "value", _) => return self.error(format!("{function}() takes a path")),
            ("length", of) => Term::Operand(Operand::Length(Box::new(self.operand(of)?))),
            (_, text) => {
                let text = self.operand(text)?;
                self.expect(",")?;
                self.space();
                let pattern = self.term()?;
                Term::Test(Test::Matches { text, pattern: self.operand(pattern)?, whole: function == "match" })
            }
        };
        self.expect(")")?;
        Ok(call)
    }

    /// A text in `quote`s, which is next.
    fn string(&mut self, quote: char) -> Result<String, ParseError> {
        self.next();
        let mut out = String::new();
        loop {
            match self.next() {
                None => return self.error("the text has no closing quote"),
                Some(c) if c == quote => return Ok(out),
                Some('\\') => out.push(self.escape(quote)?),
                Some(c) if c < ' ' => return self.error("a control character in a text is written as an escape"),
                Some(c) => out.push(c),
            }
        }
    }

    /// The character after a `\`.
    fn escape(&mut self, quote: char) -> Result<char, ParseError> {
        let c = match self.next() {
            Some('b') => Some('\u{8}'),
            Some('t') => Some('\t'),
            Some('n') => Some('\n'),
            Some('f') => Some('\u{c}'),
            Some('r') => Some('\r'),
            Some(c) if c == quote || matches!(c, '/' | '\\') => Some(c),
            Some('u') => match self.hex() {
                Some(high @ 0xD800..=0xDBFF) if self.eat("\\u") => {
                    let low = self.hex().filter(|low| (0xDC00..=0xDFFF).contains(low));
                    low.and_then(|low| char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)))
                }
                code => code.and_then(char::from_u32),
            },
            _ => None,
        };
        match c {
            Some(c) => Ok(c),
            None => self.error("the text has an escape that JSONPath does not know"),
        }
    }

    /// Four hexadecimal digits.
    fn hex(&mut self) -> Option<u32> {
        let digits = self.rest().get(..4).filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
        self.at += 4;
        u32::from_str_radix(digits, 16).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn steps(path: &str, doc: &Value, max: u64) -> Result<u64, TooMuch> {
        let (path, mut work) = (JsonPath::parse(path).unwrap(), Work::new(max));
        path.select(doc, &mut work)?;
        Ok(max - work.left)
    }

    fn nested_arrays(depth: usize) -> Value {
        (0..depth).fold(json!(1), |inner, _| Value::Array(vec![inner]))
    }

    #[test]
    fn work_that_does_not_fit_ends_the_budget() {
        let mut work = Work::new(10);
        assert_eq!(work.charge(4), Ok(()));
        assert_eq!(work.charge(7), Err(TooMuch::Steps(10)));
        assert_eq!(work.charge(1), Err(TooMuch::Steps(10)), "a smaller charge does not fit either");
        assert_eq!(work.charge(0), Ok(()));
        assert_eq!(Work::new(1).text(TEXT_PER_STEP as usize + 1), Ok(()));
        assert_eq!(Work::new(1).text(2 * TEXT_PER_STEP as usize), Err(TooMuch::Steps(1)));
    }

    #[test]
    fn a_path_with_one_descendant_segment_is_linear_and_more_multiply() {
        let (small, large) = (nested_arrays(20), nested_arrays(40));
        let ratio = |path: &str| steps(path, &large, u64::MAX).unwrap() / steps(path, &small, u64::MAX).unwrap();
        assert!(ratio("$..*") <= 2, "one: {}", ratio("$..*"));
        assert!(ratio("$..*..*..*") >= 6, "three: {}", ratio("$..*..*..*"));
        assert_eq!(steps("$..*..*..*", &large, 5_000), Err(TooMuch::Steps(5_000)));
    }

    #[test]
    fn work_in_filters_and_repeated_selectors_is_charged() {
        let deep = nested_arrays(60);
        for path in [
            // Nothing is selected, or once: the work is inside the filter.
            "$[?count(@..*..*..*..*) == 0]",
            "$[?@..*..*..*..*.x]",
            "$[?value(@..*..*..*..x) == 1]",
            "$[?length(value(@..*..*..*..x)) == 1]",
            "$..[?$..*..*..x]",
            // Each segment doubles what the one before selects.
            "$[0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0][0,0].x",
            "$[:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:][:,:].x",
            "$[*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*][*,*].x",
        ] {
            assert_eq!(steps(path, &deep, 50_000), Err(TooMuch::Steps(50_000)), "{path}");
        }
        // A test that is decided early ends early.
        assert!(steps("$[?@..*]", &deep, 50_000).unwrap() < 20);
        assert!(steps("$[?value(@..*) == 1]", &deep, 50_000).unwrap() < 30);
    }

    #[test]
    fn long_texts_and_comparisons_are_charged() {
        let text = "x".repeat(32_000);
        let doc = json!({"a": [&text, &text], "b": &text, "list": vec![1; 5_000], "same": vec![1; 5_000]});
        assert!(steps("$.a[?@ == $.b]", &doc, u64::MAX).unwrap() >= 2_000);
        assert!(steps("$.a[?@ < $.b]", &doc, u64::MAX).unwrap() >= 2_000);
        assert!(steps("$.a[?length(@) > 1]", &doc, u64::MAX).unwrap() >= 2_000);
        assert!(steps("$.a[?search(@, 'y')]", &doc, u64::MAX).unwrap() >= 64_000);
        assert!(steps("$[?$.list == $.same]", &doc, u64::MAX).unwrap() >= 20_000);
        // Texts of different lengths are not read.
        assert!(steps("$.a[?@ == 'x']", &doc, u64::MAX).unwrap() < 50);
    }

    #[test]
    fn a_query_selects_a_limited_number_of_values() {
        let doc = Value::Array(vec![Value::Null; MAX_SELECTED / 4]);
        assert_eq!(JsonPath::parse("$[*,*,*,*]").unwrap().select(&doc, &mut Work::new(MAX_STEPS)).unwrap().len(), MAX_SELECTED);
        assert_eq!(JsonPath::parse("$[*,*,*,*,0]").unwrap().select(&doc, &mut Work::new(MAX_STEPS)), Err(TooMuch::Values));
    }

    #[test]
    fn regular_expressions_are_compiled_once_and_limited_in_size() {
        let doc = json!({"re": "^b", "ids": ["ab", "ba", "bb", 7], "large": r"\pL{500}{500}", "broken": "("});
        let select = |path: &str| {
            let path = JsonPath::parse(path).unwrap();
            path.select(&doc, &mut Work::new(MAX_STEPS)).map(|v| json!(v))
        };
        assert_eq!(select("$.ids[?search(@, $.re)]"), Ok(json!(["ba", "bb"])));
        assert_eq!(select("$.ids[?match(@, 'b.')]"), Ok(json!(["ba", "bb"])));
        assert_eq!(select("$.ids[?match(@, 'b')]"), Ok(json!([])), "match() covers the whole text");
        assert_eq!(select("$.ids[?match(@, 'a|ab|c')]"), Ok(json!(["ab"])));
        assert_eq!(select("$.ids[?search(@, $.broken)]"), Ok(json!([])), "an invalid expression matches nothing");
        assert_eq!(select("$.ids[?search(@, 7)]"), Ok(json!([])));
        assert_eq!(select("$.ids[?search(@, $.large)]"), Err(TooMuch::Pattern));
        // One compile for the three texts, one for each different expression.
        let small = PATTERN_SIZES[0].1;
        let used = steps("$.ids[?search(@, 'b')]", &doc, u64::MAX).unwrap();
        assert!((small..2 * small).contains(&used), "{used}");
        let used = steps("$.ids[?match(@, 'b') || search(@, 'b')]", &doc, u64::MAX).unwrap();
        assert!((2 * small..3 * small).contains(&used), "{used}");
    }

    #[test]
    fn a_path_is_limited_in_length_segments_and_nesting() {
        let error = |path: &str| JsonPath::parse(path).unwrap_err().message;
        assert!(JsonPath::parse(&format!("${}", ".a".repeat(MAX_SEGMENTS))).is_ok());
        assert!(error(&format!("${}", ".a".repeat(MAX_SEGMENTS + 1))).contains("at most 64 segments"));
        assert!(error(&format!("$['{}']", "a".repeat(MAX_PATH_BYTES))).contains("longer than 16384 bytes"));
        let filters = |n: usize| format!("${}{}", "[?@".repeat(n), "]".repeat(n));
        assert!(JsonPath::parse(&filters(MAX_NESTING)).is_ok());
        // Far over the limit: found on the way in, not after reading it all.
        for deep in
            [filters(MAX_NESTING + 1), filters(4_000), format!("$[?{}", "(".repeat(16_000)), format!("$[?{}", "length(".repeat(2_000))]
        {
            assert!(error(&deep).contains("nest at most 8 deep"), "{}", &deep[..40]);
        }
    }

    #[test]
    fn the_longest_path_runs_on_a_thread_of_the_default_size() {
        let doc = nested_arrays(MAX_SEGMENTS * 2 - 1);
        let query = "[0]".repeat(MAX_SEGMENTS - 1);
        // Each filter starts again from the root, inside the one before.
        let path = (0..MAX_NESTING).fold("@".to_string(), |inner, _| format!("${query}[?{inner}]"));
        let run = move || JsonPath::parse(&path).unwrap().select(&doc, &mut Work::new(MAX_STEPS)).unwrap().len();
        let selected = std::thread::Builder::new().stack_size(2 << 20).spawn(run).unwrap().join().unwrap();
        assert_eq!(selected, 1);
    }

    #[test]
    fn pointers_name_each_value_from_the_root() {
        let doc = json!({"a/b": {"c~d": [1, {"e": 2}]}, "f": {"e": 3}});
        let pointers = |path: &str| {
            let mut out = vec![];
            let path = JsonPath::parse(path).unwrap();
            path.for_each(&doc, &mut Work::new(MAX_STEPS), |pointer, value, _| {
                assert_eq!(doc.pointer(pointer), Some(value), "{pointer}");
                out.push(pointer.to_string());
                Ok(())
            })
            .unwrap();
            out
        };
        assert_eq!(pointers("$"), [""]);
        assert_eq!(pointers("$..e"), ["/a~1b/c~0d/1/e", "/f/e"]);
        assert_eq!(pointers("$.f.e"), ["/f/e"]);
        assert_eq!(pointers("$['a/b']..*"), ["/a~1b/c~0d", "/a~1b/c~0d/0", "/a~1b/c~0d/1", "/a~1b/c~0d/1/e"]);
    }

    #[test]
    fn a_visitor_can_stop_the_query() {
        let doc = json!([1, 2, 3]);
        let mut seen = 0;
        let stopped = JsonPath::parse("$[*]").unwrap().for_each(&doc, &mut Work::new(100), |_, _, work| {
            seen += 1;
            work.charge(60)
        });
        assert_eq!((stopped, seen), (Err(TooMuch::Steps(100)), 2));
    }

    #[test]
    fn errors_say_what_and_where() {
        for (path, position, message) in [
            ("a", 1, "starts with $"),
            ("$.", 3, "expected a name"),
            ("$.a-b", 4, "expected .name"),
            ("$['a", 5, "no closing quote"),
            ("$[1", 4, "expected , or ]"),
            ("$[?@.a = 1]", 8, "expected , or ]"),
            ("$[?@.* == 1]", 10, "several values"),
            ("$[?length(@.a)]", 15, "expected a comparison"),
            ("$[?size(@.a) == 1]", 8, "no function 'size'"),
        ] {
            let e = JsonPath::parse(path).unwrap_err();
            assert!(e.message.contains(message), "{path}: {e}");
            assert_eq!(e.position, position, "{path}: {e}");
        }
    }
}
