//! `anvil_contract::json_path` against another RFC 9535 implementation: the
//! same paths are accepted and the same values selected, in the same order.

use anvil_contract::json_path::{JsonPath, MAX_STEPS, Work};
use proptest::prelude::*;
use serde_json::{Value, json};
use serde_json_path::JsonPath as Reference;

fn select(path: &str, doc: &Value) -> Result<Vec<Value>, String> {
    let path = JsonPath::parse(path).map_err(|e| e.to_string())?;
    let selected = path.select(doc, &mut Work::new(MAX_STEPS)).map_err(|e| e.to_string())?;
    Ok(selected.into_iter().cloned().collect())
}

/// Compare the values of a valid path and, through the reference's locations,
/// their pointers.
fn assert_same(path: &str, doc: &Value) {
    let ours = JsonPath::parse(path).unwrap_or_else(|e| panic!("refused {path}: {e}"));
    let reference = Reference::parse(path).unwrap_or_else(|e| panic!("a valid path is meant: {path}: {e}"));
    let expected: Vec<(String, &Value)> = reference.query_located(doc).iter().map(|n| (n.location().to_json_pointer(), n.node())).collect();
    let selected = ours.select(doc, &mut Work::new(MAX_STEPS)).unwrap();
    assert_eq!(selected, expected.iter().map(|(_, v)| *v).collect::<Vec<_>>(), "{path}");
    let mut located = vec![];
    ours.for_each(doc, &mut Work::new(MAX_STEPS), |pointer, value, _| {
        located.push((pointer.to_string(), value));
        Ok(())
    })
    .unwrap();
    assert_eq!(located, expected, "{path}");
}

fn store() -> Value {
    json!({
        "store": {
            "book": [
                {"category": "reference", "author": "Nigel Rees", "title": "Sayings of the Century", "price": 8.95},
                {"category": "fiction", "author": "Evelyn Waugh", "title": "Sword of Honour", "price": 12.99},
                {"category": "fiction", "author": "Herman Melville", "title": "Moby Dick", "isbn": "0-553-21311-3", "price": 8.99},
                {"category": "fiction", "author": "J. R. R. Tolkien", "title": "The Lord of the Rings", "isbn": "0-395-19395-8", "price": 22.99}
            ],
            "bicycle": {"color": "red", "price": 399}
        },
        "a": [3, 5, 1, 2, 4, 6, {"b": "j"}, {"b": "k"}, {"b": {}}, {"b": "kilo"}],
        "o": {"p": 1, "q": 2, "r": 3, "s": 5, "t": {"u": 6}},
        "e": "f",
        "nested": [[1, [2, 3]], [], {}, [[["deep"]]], null, true, false, "", 0, -0.0, 1e3, 10_000_000_000u64],
        "names": {"with space": 1, "it's": 2, "say \"hi\"": 3, "sl/ash": 4, "til~de": 5, "\u{e9}t\u{e9}": 6, "\u{1f600}": 7, "": 8, "back\\slash": 9, "new\nline": 10},
        "same": {"list": [1, "x", {"k": null}], "copy": [1, "x", {"k": null}], "other": [1, "x", {"k": 0}]}
    })
}

#[test]
fn the_same_values_are_selected() {
    let doc = store();
    for path in [
        "$",
        "$.store.book[*].author",
        "$..author",
        "$.store.*",
        "$.store..price",
        "$..book[2]",
        "$..book[2].author",
        "$..book[2].publisher",
        "$..book[-1]",
        "$..book[-9]",
        "$..book[0,1]",
        "$..book[:2]",
        "$..book[?@.isbn]",
        "$..book[?@.price<10]",
        "$..*",
        "$..[*]",
        "$..[0]",
        "$..[-1]",
        "$..[0, 'b', *]",
        "$..*..*",
        "$..b..*",
        "$..[?@.b]..b",
        // Names and escapes.
        "$.names['with space']",
        "$.names['it\\'s']",
        "$.names[\"it's\"]",
        "$.names[\"say \\\"hi\\\"\"]",
        "$.names['say \"hi\"']",
        "$.names['sl\\/ash', 'til~de']",
        "$.names.\u{e9}t\u{e9}",
        "$.names['\\u00e9t\\u00E9']",
        "$.names['\\uD83D\\uDE00']",
        "$.names['\u{1f600}']",
        "$.names['']",
        "$.names['back\\\\slash']",
        "$.names['new\\nline']",
        "$.names['none']",
        "$ .store ['book'] [ 0 , 1 ] .title",
        "$[ 'e' ]",
        // Indexes and slices.
        "$.a[0]",
        "$.a[1:3]",
        "$.a[5:]",
        "$.a[1:5:2]",
        "$.a[5:1:-2]",
        "$.a[::-1]",
        "$.a[-3:]",
        "$.a[:-7]",
        "$.a[-2:-6:-1]",
        "$.a[100:0:-3]",
        "$.a[2:1]",
        "$.a[0:3:0]",
        "$.a[ 1 : 3 : 1 ]",
        "$.a[::]",
        "$.a[:]",
        "$.a[-100:100]",
        "$.a[9007199254740991]",
        "$.a[-9007199254740991:9007199254740991:9007199254740991]",
        "$.nested[1][::-1]",
        "$.o[0]",
        "$.e[0]",
        "$.a.b",
        // Filters: comparisons.
        "$.a[?@.b == 'kilo']",
        "$.a[?(@.b == 'kilo')]",
        "$.a[?@>3.5]",
        "$.a[?@ >= 5]",
        "$.a[?@ <= 2]",
        "$.a[?@.b <= 'kilo']",
        "$.a[?@.b > 'j']",
        "$.a[?@ != 3]",
        "$.a[?@.x == @.y]",
        "$.a[?@.b == $.x]",
        "$.o[?@>1 && @<4]",
        "$.o[?@.u || @.x]",
        "$.a[?@<2 || @.b == \"k\"]",
        "$.a[?@.b == 'j' || @.b == 'k' && @ == 1]",
        "$.a[?(@.b == 'j' || @.b == 'k') && @.b == 'k']",
        "$.a[?!(@.b == 'j')]",
        "$.a[?!@.b]",
        "$.a[? ! @.b ]",
        "$.nested[?@ == null]",
        "$.nested[?@ == true]",
        "$.nested[?@ == false]",
        "$.nested[?@ == '']",
        "$.nested[?@ == 0]",
        "$.nested[?@ == -0]",
        "$.nested[?@ == -0.0e2]",
        "$.nested[?@ == 1000]",
        "$.nested[?@ == 1E+3]",
        "$.nested[?@ == 10000000000]",
        "$.nested[?@ < 12e2]",
        "$.nested[?1 == 1]",
        "$.nested[?'a' < 'b']",
        "$.same[?@ == $.same.list]",
        "$.same[?@ != $.same.list]",
        "$.same[?@[2] == $.same.other[2]]",
        "$.same[?@[2].k == null]",
        // Filters: paths and functions.
        "$.a[?@.b]",
        "$[?@.*]",
        "$[?@[?@.b]]",
        "$.o[?@<3, ?@<3]",
        "$.a[0, ?@.b, 1:3]",
        "$..[?@.price && @.isbn].title",
        "$[?$.store.bicycle]",
        "$[?@..price]",
        "$[?count(@.*) == 2]",
        "$[?count(@..*) > 5]",
        "$[?count(@.a) == 0]",
        "$[?length(@) == 2]",
        "$.a[?length(@.b) >= 4]",
        "$.names[?length(@) == 1]",
        "$[?length('abc') == 3]",
        "$[?length(@.store) == length($.store)]",
        "$..[?value(@..color) == 'red']",
        "$..[?value(@.x) == value(@.y)]",
        "$.store.book[?match(@.author, 'E.*')].title",
        "$.store.book[?match(@.author, 'E')].title",
        "$.store.book[?search(@.author, 'e+')].title",
        "$.store.book[?!search(@.title, 'the')].title",
        "$.store.book[? search( @.author , \"[RW]\" ) ].title",
        "$.store.book[?search(@.isbn, @.isbn)].title",
        "$.store.book[?search(@.price, '8')].title",
        "$.store.book[?search(@.title, '(')].title",
        "$..[?length(value(@..color)) == 3]",
    ] {
        assert_same(path, &doc);
    }
}

#[test]
fn the_same_paths_are_refused() {
    for path in [
        "",
        " $",
        "$ ",
        "a",
        "@.a",
        "$.",
        "$..",
        "$...a",
        "$.a.",
        "$a",
        "$.a-b",
        "$.1a",
        "$.'a'",
        "$..'a'",
        "$. a",
        "$.[0]",
        "$[]",
        "$[",
        "$[a]",
        "$[0",
        "$[0,]",
        "$[,0]",
        "$[0 1]",
        "$[01]",
        "$[-0]",
        "$[-]",
        "$[1.0]",
        "$[1e1]",
        "$[+1]",
        "$[9007199254740992]",
        "$[-9007199254740992]",
        "$[99999999999999999999]",
        "$[1:2:3:4]",
        "$[1:a]",
        "$[-0:1]",
        "$[1:01]",
        "$['a]",
        "$['a\"]",
        "$['\\a']",
        "$['\\\"']",
        "$[\"\\'\"]",
        "$['\\u12']",
        "$['\\uD83D']",
        "$['\\uDE00']",
        "$['\\uD83D\\u0041']",
        "$['a\nb']",
        "$[?]",
        "$[?()]",
        "$[?(@.a]",
        "$[?@.a)]",
        "$[?@.a =]",
        "$[?@.a = 1]",
        "$[?@.a === 1]",
        "$[?@.a == ]",
        "$[?== 1]",
        "$[?1]",
        "$[?'a']",
        "$[?true]",
        "$[?null]",
        "$[?@.a == 01]",
        "$[?@.a == 1.]",
        "$[?@.a == .5]",
        "$[?@.a == +1]",
        "$[?@.a == 1e]",
        "$[?@.a == True]",
        "$[?@.a == [1]]",
        "$[?@.a == {}]",
        "$[?@.* == 1]",
        "$[?@..a == 1]",
        "$[?@[0,1] == 1]",
        "$[?@[0:1] == 1]",
        "$[?1 == @.*]",
        "$[?@.a && ]",
        "$[?&& @.a]",
        "$[?@.a & @.b]",
        "$[?@.a | @.b]",
        "$[?!!@.a]",
        "$[?!@.a == 1]",
        "$[?(@.a) == 1]",
        "$[?@.a == 1 == 1]",
        "$[?!1]",
        "$[?foo(@.a)]",
        "$[?length(@.a)]",
        "$[?count(@.*)]",
        "$[?value(@.a)]",
        "$[?length (@.a) == 1]",
        "$[?length() == 1]",
        "$[?length(@.a, @.b) == 1]",
        "$[?length(@.*) == 1]",
        "$[?count(1) == 1]",
        "$[?count(count(@.*)) == 1]",
        "$[?value('a') == 'a']",
        "$[?match(@.a)]",
        "$[?match(@.a, 'a', 'b')]",
        "$[?match(@.a, 'a') == true]",
        "$[?true == match(@.a, 'a')]",
        "$[?length(match(@.a, 'a')) == 1]",
        "$[?length(@.a) == 1",
    ] {
        assert!(Reference::parse(path).is_err(), "an invalid path is meant: {path}");
        assert!(JsonPath::parse(path).is_err(), "accepted {path}");
    }
}

/// Where the RFC and the reference differ, the RFC is followed.
#[test]
fn comparisons_follow_the_rfc() {
    let doc = json!({"a": [[1, 2, 3], [3, 2, 1], [true], [null], [{}], []]});
    // 2.3.5.1: an index in a comparison counts from the end when negative.
    assert_eq!(select("$.a[?@[-1] == 3]", &doc).unwrap(), [json!([1, 2, 3])]);
    // 2.3.5.2.2: only numbers and texts have an order; `<=` and `>=` also
    // hold for equal values of any kind, and for two absent ones.
    assert_eq!(select("$.a[?@[0] >= false]", &doc).unwrap(), Vec::<Value>::new());
    assert_eq!(select("$.a[?@[0] >= true]", &doc).unwrap(), [json!([true])]);
    assert_eq!(select("$.a[?@ <= $.a[1]]", &doc).unwrap(), [json!([3, 2, 1])]);
    assert_eq!(select("$.a[?@ > $.a[0]]", &doc).unwrap(), Vec::<Value>::new());
    assert_eq!(select("$.a[?@[5] <= @[6]]", &doc).unwrap().len(), 6);
    assert_eq!(select("$.a[?@[5] < @[6]]", &doc).unwrap(), Vec::<Value>::new());
    // 2.1.1: blank space is allowed before every segment.
    assert_eq!(select("$.a ..[0] [0]", &json!({"a": [[[7]]]})).unwrap(), [json!([7]), json!(7)]);
}

fn document() -> impl Strategy<Value = Value> {
    let scalar = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        (-3i64..4).prop_map(Value::from),
        prop_oneof![Just(0.5), Just(2.0)].prop_map(Value::from),
        "[ab]{0,2}".prop_map(Value::from),
    ];
    scalar.prop_recursive(4, 40, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            prop::collection::vec(("[abc]", inner), 0..4).prop_map(|fields| Value::Object(fields.into_iter().collect())),
        ]
    })
}

fn segments(test: BoxedStrategy<String>, max: usize) -> BoxedStrategy<String> {
    let integer = || prop_oneof![Just(String::new()), (-4i64..5).prop_map(|i| i.to_string())];
    let selector = prop_oneof![
        "[abc]".prop_map(|name| format!("'{name}'")),
        Just("*".to_string()),
        (-4i64..5).prop_map(|i| i.to_string()),
        (integer(), integer(), integer()).prop_map(|(a, b, c)| format!("{a}:{b}:{c}")),
        test.prop_map(|test| format!("?{test}")),
    ];
    let segment = prop_oneof![
        "\\.{1,2}[abc]",
        "\\.{1,2}\\*",
        (any::<bool>(), prop::collection::vec(selector, 1..3)).prop_map(|(descendants, list)| format!(
            "{}[{}]",
            if descendants { ".." } else { "" },
            list.join(",")
        )),
    ];
    prop::collection::vec(segment, 0..max).prop_map(|list| list.concat()).boxed()
}

fn test() -> BoxedStrategy<String> {
    // Indexes from the start only, and an order only between numbers and
    // texts: the differences in `comparisons_follow_the_rfc`.
    let single = (prop_oneof![Just("@"), Just("$")], prop::collection::vec(prop_oneof!["\\.[abc]", "\\[[0-3]\\]"], 0..3))
        .prop_map(|(from, list)| format!("{from}{}", list.concat()))
        .boxed();
    let literal = prop_oneof!["-?[1-3]", "'[ab]{0,2}'", Just("0.5".to_string())].boxed();
    let equal = prop_oneof![Just("=="), Just("!=")].boxed();
    let order = prop_oneof![Just("<"), Just(">")];
    let leaf = prop_oneof![
        single.clone(),
        single.clone().prop_map(|q| format!("{q}..a")),
        (single.clone(), equal.clone(), single.clone()).prop_map(|(a, op, b)| format!("{a}{op}{b}")),
        (single.clone(), equal.clone(), literal.clone()).prop_map(|(a, op, b)| format!("{a} {op} {b}")),
        (single.clone(), order, literal).prop_map(|(a, op, b)| format!("{a} {op} {b}")),
        (single.clone(), equal.clone(), 0..4usize).prop_map(|(a, op, n)| format!("length({a}){op}{n}")),
        (single.clone(), equal.clone(), 0..4usize).prop_map(|(a, op, n)| format!("count({a}.*){op}{n}")),
        (single.clone(), equal, single.clone()).prop_map(|(a, op, b)| format!("value({a}..b){op}{b}")),
        (single.clone(), prop_oneof![Just("match"), Just("search")]).prop_map(|(a, f)| format!("{f}({a}, 'a.?')")),
    ];
    leaf.prop_recursive(2, 6, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|t| format!("!({t})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("{a} && {b}")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} || {b})")),
            inner.prop_map(|t| format!("@[?{t}]")),
        ]
    })
    .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_path_selects_the_same_values(doc in document(), path in segments(test(), 4)) {
        assert_same(&format!("${path}"), &doc);
    }

    #[test]
    fn any_text_is_parsed_or_refused(text in "[$@.*\\[\\]?!()'\"\\\\,:|&=<>a0-9 -]{0,24}") {
        let _ = JsonPath::parse(&format!("${text}"));
        let _ = JsonPath::parse(&format!("$[?{text}]"));
    }
}
