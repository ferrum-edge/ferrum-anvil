mod common;

use anvil_domain::request::{Body, SoapVersion};
use anvil_import::{Dialect, ImportError, ImportOptions, SampleMode, detect, import};
use common::*;

const WSDL: &str = "wsdl/stockquote.wsdl";

fn soap(r: &anvil_import::ImportResult, key: &str) -> (SoapVersion, String, Option<String>) {
    match &req(r, key).spec.body {
        Body::Soap { version, envelope, action } => (*version, envelope.clone(), action.clone()),
        other => panic!("expected SOAP body, got {other:?}"),
    }
}

fn parse(envelope: &str) -> roxmltree::Document<'_> {
    roxmltree::Document::parse(envelope).unwrap_or_else(|e| panic!("envelope is not well-formed ({e}):\n{envelope}"))
}

#[test]
fn detects_wsdl_versions() {
    assert_eq!(detect(&fixture(WSDL)).dialect, Dialect::Wsdl11);
    let w20 = br#"<?xml version="1.0"?><description xmlns="http://www.w3.org/ns/wsdl" targetNamespace="urn:x"/>"#;
    assert_eq!(detect(w20).dialect, Dialect::Wsdl20);
    assert!(matches!(import(w20, &opts()), Err(ImportError::UnsupportedDialect { dialect: Dialect::Wsdl20, .. })));
}

#[test]
fn two_bindings_produce_soap11_and_soap12_requests() {
    let r = run(WSDL, &opts());
    assert_eq!(r.workspace.name, "StockQuote");
    assert_eq!(r.workspace.description, "Stock quotes over SOAP 1.1 and 1.2.");
    let (v11, env11, action11) = soap(&r, "StockQuoteService/StockQuoteSoap/GetQuote");
    assert_eq!(v11, SoapVersion::Soap11);
    assert_eq!(action11.as_deref(), Some("urn:example:stockquote/GetQuote"));
    let doc = parse(&env11);
    assert_eq!(doc.root_element().tag_name().namespace(), Some("http://schemas.xmlsoap.org/soap/envelope/"));
    let (v12, env12, _) = soap(&r, "StockQuoteService/StockQuoteSoap12/GetQuote");
    assert_eq!(v12, SoapVersion::Soap12);
    assert_eq!(parse(&env12).root_element().tag_name().namespace(), Some("http://www.w3.org/2003/05/soap-envelope"));
    // Empty soapAction on SOAP 1.2 → no action parameter.
    assert_eq!(soap(&r, "StockQuoteService/StockQuoteSoap12/PlaceOrder").2, None);
    // Endpoints become environment variables; URL references them.
    assert_eq!(req(&r, "StockQuoteService/StockQuoteSoap/GetQuote").spec.url, "{{StockQuoteSoap_url}}");
    let env = &r.environments[0];
    assert!(env.variables.iter().any(|v| v.name == "StockQuoteSoap12_url"));
    assert!(!env.variables.iter().any(|v| v.name == "StockQuoteHttp_url"), "unsupported bindings get no endpoint");
    // Folder layout: service → port (version).
    let port = r.folders.iter().find(|f| f.name == "StockQuoteSoap12 (SOAP 1.2)").unwrap();
    let svc = r.folders.iter().find(|f| f.name == "StockQuoteService").unwrap();
    assert_eq!(port.parent_id, Some(svc.meta.id));
    assert_eq!(req(&r, "StockQuoteService/StockQuoteSoap/GetQuote").description, "Latest quote for a symbol.");
}

#[test]
fn envelopes_follow_the_inline_xsd() {
    let r = run(WSDL, &opts());
    let (_, env, _) = soap(&r, "StockQuoteService/StockQuoteSoap/GetQuote");
    let doc = parse(&env);
    let ns = "urn:example:stockquote";
    // Header block from soap:header; credential element left blank.
    let header = doc.descendants().find(|n| n.has_tag_name((ns, "AuthHeader"))).expect("header block");
    let pw = header.children().find(|n| n.has_tag_name((ns, "password"))).unwrap();
    assert_eq!(pw.text(), None);
    assert!(has(&r, "credential_left_blank"));
    // Qualified body element with required child; optional omitted.
    let get = doc.descendants().find(|n| n.has_tag_name((ns, "GetQuote"))).unwrap();
    assert!(get.children().any(|n| n.has_tag_name((ns, "symbol"))));
    assert!(!get.children().any(|n| n.has_tag_name((ns, "asOf"))));

    let (_, env, _) = soap(&r, "StockQuoteService/StockQuoteSoap/PlaceOrder");
    let doc = parse(&env);
    let order = doc.descendants().find(|n| n.has_tag_name((ns, "PlaceOrder"))).unwrap();
    let text = |local: &str| order.children().find(|n| n.has_tag_name((ns, local))).and_then(|n| n.text()).map(str::to_string);
    assert_eq!(text("side").as_deref(), Some("BUY"), "first enumeration");
    let qty: i64 = text("quantity").unwrap().parse().unwrap();
    assert!((1..=500).contains(&qty), "facets honored: {qty}");
    let stock = order.children().find(|n| n.has_tag_name((ns, "stock"))).expect("first choice branch");
    assert_eq!(stock.attribute("currency"), Some("USD"), "fixed attribute");
    assert!(has(&r, "xsd_choice_first"));
    assert!(has_at(&r, "xsd_any", "element[@name='PlaceOrder']"));

    // rpc style: wrapper in soap:body namespace, unqualified part accessors.
    let (_, env, action) = soap(&r, "binding/LegacyRpc/GetPrice");
    assert_eq!(action.as_deref(), Some("GetPrice"));
    let doc = parse(&env);
    let wrapper = doc.descendants().find(|n| n.has_tag_name(("urn:example:legacy", "GetPrice"))).unwrap();
    assert!(wrapper.children().any(|n| n.has_tag_name("symbol") && n.tag_name().namespace().is_none()));
    assert!(has(&r, "binding_without_service"));
    assert!(r.report.required_variables.iter().any(|v| v.name == "LegacyRpc_url"));
}

#[test]
fn optional_content_extension_and_recursion() {
    let r = run(WSDL, &ImportOptions { include_optional: true, ..opts() });
    let (_, env, _) = soap(&r, "StockQuoteService/StockQuoteSoap/PlaceOrder");
    assert!(env.contains("<!--Optional:-->"));
    let doc = parse(&env);
    let ns = "urn:example:stockquote";
    assert!(doc.descendants().any(|n| n.has_tag_name((ns, "note"))));
    // Recursive Basket type is cut and reported.
    assert!(doc.descendants().any(|n| n.has_tag_name((ns, "basket"))));
    assert!(has(&r, "recursive_schema"));
    assert!(env.contains("clientRef="), "optional attribute included");
}

#[test]
fn blank_envelopes_have_no_invented_values() {
    let r = run(WSDL, &ImportOptions { mode: SampleMode::Blank, ..opts() });
    let (_, env, _) = soap(&r, "StockQuoteService/StockQuoteSoap/PlaceOrder");
    let doc = parse(&env);
    let ns = "urn:example:stockquote";
    for local in ["side", "quantity", "symbol"] {
        let n = doc.descendants().find(|n| n.has_tag_name((ns, local))).unwrap();
        assert_eq!(n.text(), None, "{local} should be blank");
    }
    // Fixed values are structural, so they stay.
    assert!(env.contains("currency=\"USD\""));
}

#[test]
fn unsupported_bindings_and_external_schemas_are_reported() {
    let r = run(WSDL, &opts());
    assert!(has_at(&r, "wsdl_binding_unsupported", "binding[@name='StockQuoteHttp']"));
    assert_eq!(r.report.counts.skipped_operations, 1);
    let ext = &r.report.external_refs;
    assert_eq!(ext.len(), 1);
    assert_eq!(ext[0].reference, "https://schemas.example.com/common.xsd");
    assert!(ext[0].requires_approval);
}

#[test]
fn xml_entities_and_dtds_are_refused() {
    // XXE: external entity pointing at a local secret.
    let xxe = br#"<?xml version="1.0"?>
<!DOCTYPE definitions [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x"><documentation>&xxe;</documentation></definitions>"#;
    assert!(matches!(import(xxe, &opts()), Err(ImportError::UnsafeXml { .. })));
    // Billion laughs.
    let lol = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/">&lol2;</definitions>"#;
    assert!(matches!(import(lol, &opts()), Err(ImportError::UnsafeXml { .. })));
    // Undeclared entity without a DTD is a syntax error, never a fetch.
    let undeclared = br#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/">&secret;</definitions>"#;
    assert!(matches!(import(undeclared, &opts()), Err(ImportError::Syntax { .. })));
}

#[test]
fn wsdl_imports_are_listed_not_fetched() {
    let doc = br#"<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x" name="Imp">
  <import namespace="urn:y" location="http://10.0.0.5/internal.wsdl"/>
</definitions>"#;
    let r = import(doc, &opts()).unwrap();
    assert_eq!(r.report.external_refs[0].reference, "http://10.0.0.5/internal.wsdl");
    assert!(r.requests.is_empty());
}

#[test]
fn node_limit_applies_to_xml() {
    assert!(matches!(import(&fixture(WSDL), &ImportOptions { max_nodes: 20, ..opts() }), Err(ImportError::LimitExceeded { .. })));
}

#[test]
fn deterministic() {
    assert_eq!(run(WSDL, &opts()), run(WSDL, &opts()));
}

/// A one-operation document/literal WSDL (`S/P/Op`) whose request element is
/// `tns:Req`; `{schema}` is replaced with more inline schema and `{parts}`
/// with the input message's parts.
const WSDL_TEMPLATE: &str = r#"<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:tns="urn:g" targetNamespace="urn:g" name="G">
  <types>
    <xsd:schema targetNamespace="urn:g" elementFormDefault="qualified">{schema}</xsd:schema>
  </types>
  <message name="In">{parts}</message>
  <portType name="PT"><operation name="Op"><input message="tns:In"/></operation></portType>
  <binding name="B" type="tns:PT">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="Op"><soap:operation soapAction="urn:g#Op"/><input><soap:body use="literal"/></input></operation>
  </binding>
  <service name="S"><port name="P" binding="tns:B"><soap:address location="https://example.com/soap"/></port></service>
</definitions>"#;

fn op_envelope(schema: &str) -> (anvil_import::ImportResult, String) {
    op_envelope_with(schema, r#"<part name="body" element="tns:Req"/>"#)
}

fn op_envelope_with(schema: &str, parts: &str) -> (anvil_import::ImportResult, String) {
    let doc = WSDL_TEMPLATE.replace("{schema}", schema).replace("{parts}", parts);
    let r = import(doc.as_bytes(), &opts()).unwrap();
    let (_, env, _) = soap(&r, "S/P/Op");
    (r, env)
}

fn count(env: &str, local: &str) -> usize {
    parse(env).descendants().filter(|n| n.has_tag_name(("urn:g", local))).count()
}

/// Numeric facets bound the sample even outside the default sample range,
/// a single facet included; facets no value of the type satisfies are
/// reported (#538).
#[test]
fn numeric_facets_bound_the_sample() {
    let restricted = |name: &str, base: &str, facets: &str| {
        format!(
            r#"<xsd:element name="{name}"><xsd:simpleType><xsd:restriction base="xsd:{base}">{facets}</xsd:restriction></xsd:simpleType></xsd:element>"#
        )
    };
    let schema = format!(
        r#"<xsd:element name="Req"><xsd:complexType><xsd:sequence>{}{}{}</xsd:sequence></xsd:complexType></xsd:element>"#,
        restricted("negative", "int", r#"<xsd:minInclusive value="-100"/><xsd:maxInclusive value="-1"/>"#),
        restricted("small", "decimal", r#"<xsd:maxInclusive value="0.5"/>"#),
        restricted("large", "long", r#"<xsd:minInclusive value="5000"/>"#),
    );
    let (r, env) = op_envelope(&schema);
    let doc = parse(&env);
    let value = |local: &str| -> f64 {
        let text = doc.descendants().find(|n| n.has_tag_name(("urn:g", local))).and_then(|n| n.text());
        text.unwrap_or_else(|| panic!("no {local} value in {env}")).parse().unwrap()
    };
    assert!((-100.0..=-1.0).contains(&value("negative")), "{env}");
    assert!(value("small") <= 0.5, "{env}");
    assert!((5000.0..=6000.0).contains(&value("large")), "{env}");
    assert!(!has(&r, "contradictory_schema"), "{:?}", codes(&r));

    // No byte is 200 or more: reported, and the declared minimum used.
    let (r, env) = op_envelope(&restricted("Req", "byte", r#"<xsd:minInclusive value="200"/>"#));
    assert!(has(&r, "contradictory_schema"), "{:?}", codes(&r));
    assert!(env.contains(">200<"), "{env}");
}

/// A `Req` element with one member per `(name, type)`, after `types`.
fn typed_members(types: &str, members: &[(&str, &str)]) -> (anvil_import::ImportResult, String) {
    let members: String = members.iter().map(|(name, ty)| format!(r#"<xsd:element name="{name}" type="{ty}"/>"#)).collect();
    op_envelope(&format!(
        r#"{types}<xsd:element name="Req"><xsd:complexType><xsd:sequence>{members}</xsd:sequence></xsd:complexType></xsd:element>"#
    ))
}

fn restriction(name: &str, base: &str, facets: &str) -> String {
    format!(r#"<xsd:simpleType name="{name}"><xsd:restriction base="{base}">{facets}</xsd:restriction></xsd:simpleType>"#)
}

fn member(env: &str, local: &str) -> String {
    let doc = parse(env);
    let node = doc.descendants().find(|n| n.has_tag_name(("urn:g", local))).unwrap_or_else(|| panic!("no {local} in {env}"));
    node.text().unwrap_or_default().to_string()
}

/// A derived type narrows its base: the narrower facet applies, whichever of
/// the two declares it.
#[test]
fn facets_of_a_derived_type_narrow_those_of_its_base() {
    let types = [
        restriction("String50", "xsd:string", r#"<xsd:maxLength value="50"/>"#),
        restriction("Code", "tns:String50", r#"<xsd:maxLength value="3"/>"#),
        restriction("Positive", "xsd:int", r#"<xsd:minInclusive value="1"/><xsd:maxInclusive value="100000"/>"#),
        restriction("Percent", "tns:Positive", r#"<xsd:minInclusive value="90"/><xsd:maxInclusive value="100"/>"#),
        restriction("Ratio", "xsd:decimal", r#"<xsd:minInclusive value="0"/><xsd:maxInclusive value="1"/>"#),
        restriction("OpenRatio", "tns:Ratio", r#"<xsd:minExclusive value="0"/><xsd:maxExclusive value="0.01"/>"#),
    ]
    .concat();
    let (r, env) = typed_members(&types, &[("code", "tns:Code"), ("percent", "tns:Percent"), ("ratio", "tns:OpenRatio")]);
    assert_eq!(member(&env, "code").len(), 3, "{env}");
    assert!((90..=100).contains(&member(&env, "percent").parse::<i64>().unwrap()), "{env}");
    let ratio: f64 = member(&env, "ratio").parse().unwrap();
    assert!(ratio > 0.0 && ratio < 0.01, "{env}");
    assert!(!has(&r, "contradictory_schema"), "{:?}", codes(&r));
    assert!(!has(&r, "schema_keyword_not_enforced"), "{:?}", codes(&r));
}

/// Exclusive bounds leave the bound itself out, and the digit facets limit
/// how a number is written.
#[test]
fn exclusive_bounds_and_digit_facets_bound_the_sample() {
    let types = [
        restriction("Two", "xsd:int", r#"<xsd:minExclusive value="1"/><xsd:maxExclusive value="3"/>"#),
        restriction(
            "Half",
            "xsd:decimal",
            r#"<xsd:minExclusive value="0.4"/><xsd:maxExclusive value="0.6"/><xsd:fractionDigits value="1"/>"#,
        ),
        restriction("Whole", "xsd:decimal", r#"<xsd:fractionDigits value="0"/>"#),
        restriction("Digit", "xsd:int", r#"<xsd:totalDigits value="1"/>"#),
        restriction("Digits", "xsd:decimal", r#"<xsd:totalDigits value="2"/>"#),
    ]
    .concat();
    let members = [("two", "tns:Two"), ("half", "tns:Half"), ("whole", "tns:Whole"), ("digit", "tns:Digit"), ("digits", "tns:Digits")];
    let (r, env) = typed_members(&types, &members);
    assert_eq!(member(&env, "two"), "2");
    assert_eq!(member(&env, "half"), "0.5");
    assert!(member(&env, "whole").parse::<i64>().is_ok(), "{env}");
    assert_eq!(member(&env, "digit").len(), 1, "{env}");
    assert!(member(&env, "digits").bytes().filter(u8::is_ascii_digit).count() <= 2, "{env}");
    assert!(!has(&r, "contradictory_schema"), "{:?}", codes(&r));

    // Nothing lies strictly between 1 and 2.
    let none = restriction("None", "xsd:int", r#"<xsd:minExclusive value="1"/><xsd:maxExclusive value="2"/>"#);
    let (r, _) = typed_members(&none, &[("none", "tns:None")]);
    assert!(has(&r, "contradictory_schema"), "{:?}", codes(&r));
}

/// The length of a binary value counts octets, that of a URI characters.
#[test]
fn length_facets_apply_to_binary_values_and_uris() {
    let types = [
        restriction("Hash", "xsd:hexBinary", r#"<xsd:length value="20"/>"#),
        restriction("Key", "xsd:base64Binary", r#"<xsd:length value="3"/>"#),
        restriction("ShortUri", "xsd:anyURI", r#"<xsd:maxLength value="10"/>"#),
        restriction("LongUri", "xsd:anyURI", r#"<xsd:minLength value="60"/>"#),
    ]
    .concat();
    let members = [("hash", "tns:Hash"), ("blob", "tns:Key"), ("short", "tns:ShortUri"), ("long", "tns:LongUri")];
    let (r, env) = typed_members(&types, &members);
    assert_eq!(member(&env, "hash").len(), 40, "{env}");
    // Three octets are four base64 characters, without padding.
    let blob = member(&env, "blob");
    assert!(blob.len() == 4 && !blob.contains('='), "{env}");
    assert_eq!(member(&env, "short").len(), 10, "{env}");
    assert_eq!(member(&env, "long").len(), 60, "{env}");
    assert!(!has(&r, "schema_keyword_not_enforced"), "{:?}", codes(&r));
}

/// A facet the sample does not follow is reported, never dropped.
#[test]
fn facets_that_are_not_applied_are_reported() {
    let bounded = restriction("Recent", "xsd:date", r#"<xsd:minInclusive value="2040-01-01"/>"#);
    let (r, _) = typed_members(&bounded, &[("since", "tns:Recent")]);
    assert!(has(&r, "schema_keyword_not_enforced"), "{:?}", codes(&r));

    let plain = restriction("Day", "xsd:date", "");
    let (r, _) = typed_members(&plain, &[("since", "tns:Day")]);
    assert!(!has(&r, "schema_keyword_not_enforced"), "{:?}", codes(&r));

    // Padding stops at the cap.
    let long = restriction("Long", "xsd:string", r#"<xsd:minLength value="5000"/>"#);
    let (r, env) = typed_members(&long, &[("text", "tns:Long")]);
    assert_eq!(member(&env, "text").len(), 4096);
    assert!(has(&r, "sample_size_limit"), "{:?}", codes(&r));
}

/// The digit limits apply to a range before the sample is chosen in it.
#[test]
fn digit_facets_narrow_a_range_with_one_bound() {
    for (bound, base) in
        [("maxInclusive", "decimal"), ("maxInclusive", "integer"), ("minInclusive", "decimal"), ("minInclusive", "integer")]
    {
        let value = if bound == "maxInclusive" { "5000" } else { "-5000" };
        let types = [
            restriction("Wide", &format!("xsd:{base}"), &format!(r#"<xsd:{bound} value="{value}"/>"#)),
            restriction("Short", "tns:Wide", r#"<xsd:totalDigits value="2"/>"#),
        ]
        .concat();
        let (r, env) = typed_members(&types, &[("n", "tns:Short")]);
        let n = member(&env, "n");
        assert!(n.parse::<f64>().unwrap().abs() <= 99.0, "{n}");
        // The zero before a point is not a digit of the number.
        let digits = n.trim_start_matches('-').trim_start_matches("0.").bytes().filter(u8::is_ascii_digit).count();
        assert!(digits <= 2, "{n}");
        assert!(codes(&r).is_empty(), "{bound} {base}: {:?}", codes(&r));
    }
}

/// The lowest number that is calculated with is still a value.
#[test]
fn the_lowest_supported_number_is_a_sample() {
    let lowest = i128::MIN.to_string();
    for base in ["integer", "decimal"] {
        let facet = format!(r#"<xsd:maxInclusive value="{lowest}"/>"#);
        let (r, env) = typed_members(&restriction("N", &format!("xsd:{base}"), &facet), &[("n", "tns:N")]);
        assert_eq!(member(&env, "n"), lowest);
        assert!(codes(&r).is_empty(), "{base}: {:?}", codes(&r));
    }
}

/// A type's facets are read for every element that has the type, so a long
/// value is not read, not even to trim it.
#[test]
fn a_long_facet_value_is_not_read() {
    for (padding, reported) in [(8, false), (64, true)] {
        let facet = format!(r#"<xsd:minLength value="{}40"/>"#, " ".repeat(padding));
        let (r, env) = typed_members(&restriction("Padded", "xsd:string", &facet), &[("padded", "tns:Padded")]);
        assert_eq!(has(&r, "schema_keyword_not_enforced"), reported, "{:?}", codes(&r));
        assert_eq!(member(&env, "padded").len() < 40, reported);
    }
}

/// Only a range without any value is contradictory. One that has values the
/// generator cannot calculate is reported as not applied.
#[test]
fn a_range_past_the_supported_precision_is_not_contradictory() {
    let max = i128::MAX;
    let tiny = format!("0.{}1", "0".repeat(37));
    let whole = r#"<xsd:fractionDigits value="0"/>"#;
    for (base, facets, code) in [
        ("integer", format!(r#"<xsd:minExclusive value="{max}"/>"#), "schema_keyword_not_enforced"),
        ("decimal", format!(r#"<xsd:minExclusive value="{max}"/>"#), "schema_keyword_not_enforced"),
        ("decimal", format!(r#"<xsd:minExclusive value="0"/><xsd:maxExclusive value="{tiny}"/>"#), "schema_keyword_not_enforced"),
        ("decimal", format!(r#"<xsd:minExclusive value="0.2"/><xsd:maxExclusive value="0.8"/>{whole}"#), "contradictory_schema"),
        ("decimal", r#"<xsd:minExclusive value="1"/><xsd:maxExclusive value="1"/>"#.to_string(), "contradictory_schema"),
    ] {
        let (r, env) = typed_members(&restriction("N", &format!("xsd:{base}"), &facets), &[("n", "tns:N")]);
        assert_eq!(codes(&r), [code], "{base} {facets}");
        assert!(!member(&env, "n").is_empty(), "{env}");
    }
}

/// A `float` or `double` sample is compared with its bounds as such a value.
#[test]
fn a_float_that_rounds_to_an_excluded_bound_is_reported() {
    // The next `float` is 131072 higher, the next `double` far less than one.
    let above = r#"<xsd:minExclusive value="1099511627776"/>"#;
    for (base, facets, reported) in [
        ("float", above, true),
        ("double", above, false),
        ("float", r#"<xsd:minInclusive value="0"/><xsd:maxInclusive value="1"/>"#, false),
    ] {
        let (r, env) = typed_members(&restriction("N", &format!("xsd:{base}"), facets), &[("n", "tns:N")]);
        assert!(member(&env, "n").parse::<f64>().is_ok(), "{env}");
        let want: &[&str] = if reported { &["schema_keyword_not_enforced"] } else { &[] };
        assert_eq!(codes(&r), want, "{base} {facets}");
    }
}

/// Of the listed values, the first that satisfies the other facets is used,
/// whether the same type or a derived one declares them.
#[test]
fn an_enumeration_value_satisfies_the_other_facets() {
    let colors = r#"<xsd:enumeration value="magenta"/><xsd:enumeration value="red"/>"#;
    let short = r#"<xsd:maxLength value="3"/>"#;
    let types = [
        restriction("Color", "xsd:string", colors),
        restriction("DerivedColor", "tns:Color", short),
        restriction("ShortColor", "xsd:token", &format!("{colors}{short}")),
        restriction("Size", "xsd:int", r#"<xsd:enumeration value="5"/><xsd:enumeration value=" 50 "/><xsd:minInclusive value="10"/>"#),
        // The base is written inside the type.
        format!(
            r#"<xsd:simpleType name="Inline"><xsd:restriction><xsd:simpleType><xsd:restriction base="xsd:string"/></xsd:simpleType>{colors}</xsd:restriction></xsd:simpleType>"#
        ),
        restriction("ShortInline", "tns:Inline", short),
        // A no-break space is not white space in XML: it counts.
        restriction("Letter", "xsd:token", r#"<xsd:enumeration value="A&#160;"/><xsd:enumeration value="B"/><xsd:maxLength value="1"/>"#),
    ]
    .concat();
    let members = [
        ("any", "tns:Color"),
        ("derived", "tns:DerivedColor"),
        ("short", "tns:ShortColor"),
        ("size", "tns:Size"),
        ("inline", "tns:ShortInline"),
        ("letter", "tns:Letter"),
    ];
    let (r, env) = typed_members(&types, &members);
    assert_eq!(member(&env, "any"), "magenta");
    assert_eq!(member(&env, "derived"), "red");
    assert_eq!(member(&env, "short"), "red");
    assert_eq!(member(&env, "size"), " 50 ");
    assert_eq!(member(&env, "inline"), "red");
    assert_eq!(member(&env, "letter"), "B");
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));

    // Not compared: the first value is used and reported.
    for (base, facets, first, code) in [
        (
            "date",
            r#"<xsd:enumeration value="2020-01-01"/><xsd:enumeration value="2041-01-01"/><xsd:minInclusive value="2040-01-01"/>"#,
            "2020-01-01",
            "schema_keyword_not_enforced",
        ),
        ("hexBinary", r#"<xsd:enumeration value="AB"/><xsd:length value="2"/>"#, "AB", "schema_keyword_not_enforced"),
        (
            "string",
            r#"<xsd:whiteSpace value="collapse"/><xsd:enumeration value=" a "/><xsd:enumeration value="red"/><xsd:length value="3"/>"#,
            " a ",
            "schema_keyword_not_enforced",
        ),
        (
            "float",
            r#"<xsd:enumeration value="1"/><xsd:enumeration value="5"/><xsd:minInclusive value="2"/>"#,
            "1",
            "schema_keyword_not_enforced",
        ),
        ("string", r#"<xsd:enumeration value="a"/><xsd:enumeration value="1"/><xsd:pattern value="[0-9]"/>"#, "a", "pattern_not_enforced"),
    ] {
        let (r, env) = typed_members(&restriction("Listed", &format!("xsd:{base}"), facets), &[("listed", "tns:Listed")]);
        assert_eq!(member(&env, "listed"), first);
        assert_eq!(codes(&r), [code], "{base}");
    }

    // The `whiteSpace` facet of a base type counts too, but not for a number.
    let types = [
        restriction("Text", "xsd:string", r#"<xsd:whiteSpace value="collapse"/>"#),
        restriction("Word", "tns:Text", &format!("{colors}{short}")),
        restriction("Whole", "xsd:int", r#"<xsd:whiteSpace value="collapse"/>"#),
        restriction("Even", "tns:Whole", r#"<xsd:enumeration value="2"/><xsd:enumeration value="4"/><xsd:minInclusive value="3"/>"#),
    ]
    .concat();
    let (r, env) = typed_members(&types, &[("word", "tns:Word"), ("even", "tns:Even")]);
    assert_eq!((member(&env, "word").as_str(), member(&env, "even").as_str()), ("magenta", "4"));
    assert_eq!(codes(&r), ["schema_keyword_not_enforced"]);
}

fn simple_content(name: &str, derivation: &str, base: &str, inner: &str) -> String {
    format!(
        r#"<xsd:complexType name="{name}"><xsd:simpleContent><xsd:{derivation} base="{base}">{inner}</xsd:{derivation}></xsd:simpleContent></xsd:complexType>"#
    )
}

/// A type written inside a `simpleContent` restriction narrows its base: it
/// says how the white space of the listed values counts.
#[test]
fn an_inline_type_decides_how_listed_values_are_compared() {
    let inline = |base: &str, facets: &str| {
        format!(r#"<xsd:simpleType><xsd:restriction base="xsd:{base}">{facets}</xsd:restriction></xsd:simpleType>"#)
    };
    for (inline, listed, first, reported) in [
        (
            inline("string", r#"<xsd:whiteSpace value="collapse"/>"#),
            r#"<xsd:enumeration value=" a "/><xsd:enumeration value="red"/><xsd:length value="3"/>"#,
            " a ",
            true,
        ),
        (
            inline("token", ""),
            r#"<xsd:enumeration value="  red  "/><xsd:enumeration value="blue"/><xsd:maxLength value="3"/>"#,
            "  red  ",
            false,
        ),
    ] {
        let types = [
            simple_content("Base", "extension", "xsd:string", ""),
            simple_content("Direct", "restriction", "tns:Base", &format!("{inline}{listed}")),
            simple_content("Inner", "restriction", "tns:Base", &inline),
            simple_content("Deeper", "restriction", "tns:Inner", listed),
        ]
        .concat();
        for ty in ["tns:Direct", "tns:Deeper"] {
            let (r, env) = typed_members(&types, &[("listed", ty)]);
            assert_eq!(member(&env, "listed"), first, "{ty}");
            let want: &[&str] = if reported { &["schema_keyword_not_enforced"] } else { &[] };
            assert_eq!(codes(&r), want, "{ty}");
        }
    }

    // The listed values are charged once, not again for the comparison.
    let many: String = (0..100).map(|i| format!(r#"<xsd:enumeration value="word{i}"/>"#)).collect();
    let schema = format!(
        r#"<xsd:simpleType name="Many"><xsd:restriction>{}{many}<xsd:maxLength value="5"/></xsd:restriction></xsd:simpleType><xsd:element name="Req" type="tns:Many"/>"#,
        inline("token", "")
    );
    let doc = WSDL_TEMPLATE.replace("{schema}", &schema).replace("{parts}", r#"<part name="body" element="tns:Req"/>"#);
    let r = import(doc.as_bytes(), &ImportOptions { max_sample_nodes: 150, ..opts() }).unwrap();
    assert_eq!(member(&soap(&r, "S/P/Op").1, "Req"), "word0");
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));
}

/// A type with text and attributes derived from another such type has the
/// text and the attributes of its base, narrowed by its own facets.
#[test]
fn simple_content_derived_from_a_complex_type_has_a_value() {
    let zone = r#"<xsd:attribute name="zone" type="xsd:string" use="required"/>"#;
    let note = r#"<xsd:attribute name="note" type="xsd:string"/>"#;
    let types = [
        simple_content("Day", "extension", "xsd:date", zone),
        simple_content("LateDay", "restriction", "tns:Day", r#"<xsd:minInclusive value="2040-01-01"/>"#),
        simple_content("Amount", "extension", "xsd:int", &format!("{zone}{note}")),
        simple_content(
            "SmallAmount",
            "restriction",
            "tns:Amount",
            r#"<xsd:minInclusive value="4"/><xsd:maxInclusive value="5"/><xsd:attribute name="note" use="prohibited"/>"#,
        ),
        simple_content("Labeled", "extension", "tns:SmallAmount", r#"<xsd:attribute name="label" type="xsd:string" use="required"/>"#),
        simple_content("Choice", "restriction", "tns:Labeled", r#"<xsd:enumeration value="4"/>"#),
    ]
    .concat();
    let (r, env) = typed_members(&types, &[("small", "tns:Labeled"), ("choice", "tns:Choice")]);
    assert!(["4", "5"].contains(&member(&env, "small").as_str()), "{env}");
    assert_eq!(member(&env, "choice"), "4");
    assert_eq!((env.matches(" zone=\"").count(), env.matches(" label=\"").count()), (2, 2), "{env}");
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));

    // A bound on a date is not applied, and the date is still written.
    let (r, env) = typed_members(&types, &[("since", "tns:LateDay")]);
    assert_eq!(member(&env, "since").len(), 10, "{env}");
    assert!(env.contains(" zone=\""), "{env}");
    assert_eq!(codes(&r), ["schema_keyword_not_enforced"]);

    // A restriction leaves out the attributes it prohibits.
    let schema = format!(r#"{types}<xsd:element name="Req" type="tns:SmallAmount"/>"#);
    let doc = WSDL_TEMPLATE.replace("{schema}", &schema).replace("{parts}", r#"<part name="body" element="tns:Req"/>"#);
    let r = import(doc.as_bytes(), &ImportOptions { include_optional: true, ..opts() }).unwrap();
    let (_, env, _) = soap(&r, "S/P/Op");
    assert!(env.contains(" zone=\"") && !env.contains(" note=\""), "{env}");

    // A base without a value of its own is reported.
    let types = [r#"<xsd:complexType name="Empty"/>"#.to_string(), simple_content("Odd", "extension", "tns:Empty", "")].concat();
    let (r, _) = typed_members(&types, &[("odd", "tns:Odd")]);
    assert!(has(&r, "xsd_construct"), "{:?}", codes(&r));
}

/// An element with text and attributes is left empty like a plain one when
/// its name is a credential's.
#[test]
fn a_credential_with_attributes_is_left_blank() {
    let types = r#"<xsd:complexType name="PasswordString"><xsd:simpleContent><xsd:extension base="xsd:string"><xsd:attribute name="Type" type="xsd:string"/></xsd:extension></xsd:simpleContent></xsd:complexType>"#;
    let (r, env) = typed_members(types, &[("Password", "tns:PasswordString"), ("Comment", "tns:PasswordString")]);
    assert_eq!(member(&env, "Password"), "", "{env}");
    assert!(has(&r, "credential_left_blank"), "{:?}", codes(&r));
    assert!(member(&env, "Comment").starts_with("Comment-"), "{env}");

    // Also when its type lists the values it allows.
    let listed = restriction("Listed", "xsd:string", r#"<xsd:enumeration value="changeme"/>"#);
    let types = [listed, simple_content("WithType", "extension", "tns:Listed", "")].concat();
    let members = [("Password", "tns:WithType"), ("Secret", "tns:Listed"), ("Comment", "tns:WithType")];
    let (r, env) = typed_members(&types, &members);
    assert_eq!((member(&env, "Password"), member(&env, "Secret")), (String::new(), String::new()), "{env}");
    assert_eq!(member(&env, "Comment"), "changeme");
    assert!(has(&r, "credential_left_blank"), "{:?}", codes(&r));
}

/// The server starts an operation whose output comes first, so there is no
/// request to import.
#[test]
fn solicit_response_operations_are_reported_not_imported() {
    let operation = |messages: &str| {
        let doc = WSDL_TEMPLATE
            .replace("{schema}", r#"<xsd:element name="Req" type="xsd:string"/>"#)
            .replace("{parts}", r#"<part name="body" element="tns:Req"/>"#)
            .replace(
                r#"<operation name="Op"><input message="tns:In"/></operation>"#,
                &format!(r#"<operation name="Op">{messages}</operation>"#),
            );
        assert!(doc.contains(messages), "{doc}");
        import(doc.as_bytes(), &opts()).unwrap()
    };
    let r = operation(r#"<output message="tns:In"/><input message="tns:In"/>"#);
    assert!(r.requests.is_empty(), "{:?}", keys(&r));
    assert!(has(&r, "wsdl_notification_operation"), "{:?}", codes(&r));

    let r = operation(r#"<input message="tns:In"/><output message="tns:In"/>"#);
    assert_eq!(keys(&r), ["S/P/Op"]);
    assert!(!has(&r, "wsdl_notification_operation"), "{:?}", codes(&r));
}

/// Of several operations with one name, the binding's input and output names
/// say which one it means.
#[test]
fn overloaded_operations_are_matched_by_their_message_names() {
    let import_ports = |port_type: &[&str], binding: &str, more_ports: &str| {
        let bound = r#"<operation name="Op"><soap:operation soapAction="urn:g#Op"/><input><soap:body use="literal"/></input></operation>"#;
        let doc = WSDL_TEMPLATE
            .replace("{schema}", r#"<xsd:element name="Req" type="xsd:string"/>"#)
            .replace("{parts}", r#"<part name="body" element="tns:Req"/>"#)
            .replace(r#"<operation name="Op"><input message="tns:In"/></operation>"#, &port_type.concat())
            .replace(bound, binding)
            .replace("</service>", &format!("{more_ports}</service>"));
        assert!(doc.contains(binding) && doc.contains(port_type[0]), "{doc}");
        import(doc.as_bytes(), &opts()).unwrap()
    };
    let import_ops = |port_type: &[&str], binding: &str| import_ports(port_type, binding, "");
    let bound = |action: &str, input: &str, output: &str| {
        let body = r#"<soap:body use="literal"/>"#;
        format!(
            r#"<operation name="Op"><soap:operation soapAction="{action}"/><input{input}>{body}</input><output{output}>{body}</output></operation>"#
        )
    };
    let ask = r#"<operation name="Op"><input name="Ask" message="tns:In"/><output name="Answer" message="tns:In"/></operation>"#;
    let push = r#"<operation name="Op"><output name="Push" message="tns:In"/><input name="Ack" message="tns:In"/></operation>"#;
    let [ask_bound, push_bound] =
        [bound("urn:ask", r#" name="Ask""#, r#" name="Answer""#), bound("urn:push", r#" name="Ack""#, r#" name="Push""#)];
    let both = [ask_bound.as_str(), &push_bound].concat();
    let reversed = [push_bound.as_str(), &ask_bound].concat();
    for port_type in [[ask, push], [push, ask]] {
        let r = import_ops(&port_type, &both);
        assert_eq!(keys(&r), ["S/P/Op"]);
        assert_eq!(soap(&r, "S/P/Op").2.as_deref(), Some("urn:ask"));
        assert_eq!(codes(&r), ["wsdl_notification_operation"]);

        // The skipped operation keeps its key, so a reimport finds the other
        // one under the key it had when both were imported.
        let r = import_ops(&port_type, &reversed);
        assert_eq!(keys(&r), ["S/P/Op#2"]);
        assert_eq!(soap(&r, "S/P/Op#2").2.as_deref(), Some("urn:ask"));

        // Without the names either could be meant.
        let r = import_ops(&port_type, &bound("urn:any", "", ""));
        assert!(r.requests.is_empty(), "{:?}", keys(&r));
        assert_eq!(codes(&r), ["unresolved_operation"]);

        // A second port of the binding gets the same result.
        let second = r#"<port name="P2" binding="tns:B"><soap:address location="https://example.com/second"/></port>"#;
        let r = import_ports(&port_type, &reversed, second);
        assert_eq!(keys(&r), ["S/P/Op#2", "S/P2/Op#2"]);
        for key in ["S/P/Op#2", "S/P2/Op#2"] {
            assert_eq!(soap(&r, key).2.as_deref(), Some("urn:ask"));
        }
        assert_eq!(codes(&r), codes(&import_ops(&port_type, &reversed)));
        let r = import_ports(&port_type, &bound("urn:any", "", ""), second);
        assert!(r.requests.is_empty(), "{:?}", keys(&r));
        assert_eq!(codes(&r), ["unresolved_operation"]);
        assert_eq!(r.report.counts.skipped_operations, 2);
    }

    // A message without a name has a default one.
    let unnamed = r#"<operation name="Op"><input message="tns:In"/><output message="tns:In"/></operation>"#;
    let r = import_ops(&[push, unnamed], &bound("urn:ask", r#" name="OpRequest""#, ""));
    assert_eq!(keys(&r), ["S/P/Op"]);
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));

    // More than 64 of one name are not compared, and that is what is reported.
    let many: Vec<String> = (0..65).map(|i| format!(r#"<operation name="Op"><input name="I{i}" message="tns:In"/></operation>"#)).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let one =
        r#"<operation name="Op"><soap:operation soapAction="urn:g#Op"/><input name="I0"><soap:body use="literal"/></input></operation>"#;
    let r = import_ops(&many[..64], one);
    assert_eq!(keys(&r), ["S/P/Op"]);
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));
    let r = import_ops(&many, one);
    assert!(r.requests.is_empty(), "{:?}", keys(&r));
    assert_eq!(codes(&r), ["overload_limit"]);
}

/// `Ids` and `Items` reference themselves where `{refs}` is.
const RECURSIVE_GROUPS: &str = r#"
<xsd:attributeGroup name="Ids">
  <xsd:attribute name="id" type="xsd:string" use="required"/>
  {attr_refs}
</xsd:attributeGroup>
<xsd:group name="Items">
  <xsd:sequence>
    <xsd:element name="item" type="xsd:string"/>
    {group_refs}
  </xsd:sequence>
</xsd:group>
<xsd:element name="Req">
  <xsd:complexType>
    <xsd:group ref="tns:Items"/>
    <xsd:attributeGroup ref="tns:Ids"/>
  </xsd:complexType>
</xsd:element>"#;

#[test]
fn self_referencing_groups_stop_at_the_first_repetition() {
    // One self-reference each (two would branch at every level; the fan-out
    // test below covers branching within a bound).
    let schema = RECURSIVE_GROUPS
        .replace("{attr_refs}", r#"<xsd:attributeGroup ref="tns:Ids"/>"#)
        .replace("{group_refs}", r#"<xsd:group ref="tns:Items"/>"#);
    let (r, env) = op_envelope(&schema);
    assert!(has(&r, "recursive_schema"));
    assert_eq!(env.matches(" id=\"").count(), 1, "{env}");
    assert_eq!(count(&env, "item"), 1, "{env}");
}

/// Groups `X0`..`X15` each reference the next one twice (2^16 leaves, within
/// the nesting limit, without a shared budget); `X16` holds the leaf.
fn fan_out(attributes: bool) -> String {
    let (kind, leaf) = if attributes {
        ("attributeGroup", r#"<xsd:attribute name="leaf" type="xsd:string" use="required"/>"#)
    } else {
        ("group", r#"<xsd:sequence><xsd:element name="leaf" type="xsd:string"/></xsd:sequence>"#)
    };
    let mut schema = String::new();
    for i in 0..16 {
        let next = format!(r#"<xsd:{kind} ref="tns:X{}"/>"#, i + 1);
        let body = if attributes { format!("{next}{next}") } else { format!("<xsd:sequence>{next}{next}</xsd:sequence>") };
        schema.push_str(&format!(r#"<xsd:{kind} name="X{i}">{body}</xsd:{kind}>"#));
    }
    schema.push_str(&format!(r#"<xsd:{kind} name="X16">{leaf}</xsd:{kind}>"#));
    schema.push_str(&format!(r#"<xsd:element name="Req"><xsd:complexType><xsd:{kind} ref="tns:X0"/></xsd:complexType></xsd:element>"#));
    schema
}

#[test]
fn branching_acyclic_groups_hit_the_shared_budget() {
    for attributes in [false, true] {
        let (r, env) = op_envelope(&fan_out(attributes));
        assert!(has(&r, "sample_size_limit"), "attributes: {attributes}");
        assert!(!has(&r, "recursive_schema"), "acyclic groups are not recursive");
        assert!(env.len() < 4 * 1024 * 1024, "envelope is {} bytes", env.len());
        if attributes {
            // Every path reaches the same attribute: it is written once, so
            // the envelope stays well-formed.
            parse(&env);
            assert_eq!(env.matches(" leaf=\"").count(), 1, "{env}");
        } else {
            let leaves = count(&env, "leaf");
            assert!((1..20_000).contains(&leaves), "{leaves} leaves");
        }
    }
}

#[test]
fn branching_extension_bases_hit_the_shared_budget() {
    // Each type extends the next one twice (2^16 bases without a budget).
    let mut schema = String::new();
    for i in 0..16 {
        let ext = format!(r#"<xsd:complexContent><xsd:extension base="tns:T{}"/></xsd:complexContent>"#, i + 1);
        schema.push_str(&format!(r#"<xsd:complexType name="T{i}">{ext}{ext}</xsd:complexType>"#));
    }
    schema.push_str(concat!(
        r#"<xsd:complexType name="T16"><xsd:sequence><xsd:element name="leaf" type="xsd:string"/></xsd:sequence>"#,
        r#"<xsd:attribute name="mark" type="xsd:string" use="required"/></xsd:complexType>"#,
        r#"<xsd:element name="Req" type="tns:T0"/>"#,
    ));
    let (r, env) = op_envelope(&schema);
    assert!(has(&r, "sample_size_limit"));
    assert!(env.len() < 4 * 1024 * 1024, "envelope is {} bytes", env.len());
    let leaves = count(&env, "leaf");
    assert!((1..20_000).contains(&leaves), "{leaves} leaves");
    assert_eq!(env.matches(" mark=\"").count(), 1, "{env}");
}

#[test]
fn message_parts_are_charged_like_elements() {
    let schema = concat!(
        r#"<xsd:simpleType name="S"><xsd:restriction base="xsd:string">"#,
        r#"<xsd:minLength value="4096"/></xsd:restriction></xsd:simpleType>"#,
    );
    let parts = (0..100_000).map(|i| format!(r#"<part name="p{i}" type="tns:S"/>"#)).collect::<Vec<_>>().concat();
    let (r, env) = op_envelope_with(schema, &parts);
    assert!(has(&r, "sample_size_limit"));
    assert!(env.len() < 9 * 1024 * 1024, "envelope is {} bytes", env.len());
    parse(&env);
    // Parts whose element is missing are charged too.
    let parts = (0..100_000).map(|i| format!(r#"<part name="p{i}" element="tns:Missing{i}"/>"#)).collect::<Vec<_>>().concat();
    let (r, env) = op_envelope_with(schema, &parts);
    assert!(has(&r, "sample_size_limit"));
    assert!(env.len() < 4 * 1024 * 1024, "envelope is {} bytes", env.len());
}

/// `{ops}` operations of one binding share the message `In`, whose element
/// repeats `Big` (a fixed value of `{big}`) 200 times.
const MANY_OPERATIONS: &str = r#"<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:tns="urn:g" targetNamespace="urn:g" name="G">
  <types>
    <xsd:schema targetNamespace="urn:g">
      <xsd:element name="Big" type="xsd:string" fixed="{big}"/>
      <xsd:element name="Req"><xsd:complexType><xsd:sequence>{refs}</xsd:sequence></xsd:complexType></xsd:element>
    </xsd:schema>
  </types>
  <message name="In"><part name="body" element="tns:Req"/></message>
  <portType name="PT">{ops}</portType>
  <binding name="B" type="tns:PT">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    {bops}
  </binding>
  <service name="S"><port name="P" binding="tns:B"><soap:address location="https://example.com/soap"/></port></service>
</definitions>"#;

#[test]
fn the_import_wide_envelope_budget_is_shared_by_operations() {
    // Ten operations, each asking for about 20 MB; with a 1 MiB input limit
    // the whole import may generate 4 MiB.
    let ops = (0..10).map(|i| format!(r#"<operation name="Op{i}"><input message="tns:In"/></operation>"#)).collect::<Vec<_>>().concat();
    let body = r#"<input><soap:body use="literal"/></input>"#;
    let bops = (0..10).map(|i| format!(r#"<operation name="Op{i}">{body}</operation>"#)).collect::<Vec<_>>().concat();
    let doc = MANY_OPERATIONS
        .replace("{big}", &"v".repeat(100 * 1024))
        .replace("{refs}", &r#"<xsd:element ref="tns:Big"/>"#.repeat(200))
        .replace("{ops}", &ops)
        .replace("{bops}", &bops);
    let r = import(doc.as_bytes(), &ImportOptions { max_bytes: 1024 * 1024, ..opts() }).unwrap();
    let envelopes: Vec<String> = (0..10).map(|i| soap(&r, &format!("S/P/Op{i}")).1).collect();
    let total: usize = envelopes.iter().map(String::len).sum();
    assert!(total < 5 * 1024 * 1024, "the envelopes hold {total} bytes");
    assert!(has(&r, "sample_size_limit"));
    for env in &envelopes {
        parse(env);
    }
}

#[test]
fn generated_envelope_bytes_are_capped() {
    let big = "v".repeat(100 * 1024);
    let refs = r#"<xsd:element ref="tns:Big"/>"#.repeat(200);
    let mut schema = format!(r#"<xsd:element name="Big" type="xsd:string" fixed="{big}"/>"#);
    schema.push_str(&format!(
        r#"<xsd:element name="Req"><xsd:complexType><xsd:sequence>{refs}</xsd:sequence></xsd:complexType></xsd:element>"#
    ));
    let (r, env) = op_envelope(&schema);
    assert!(has(&r, "sample_size_limit"));
    assert!(env.len() < 9 * 1024 * 1024, "envelope is {} bytes", env.len());
    // What was generated before the limit is kept and stays well-formed.
    let copies = count(&env, "Big");
    assert!((1..200).contains(&copies), "{copies} copies");
}

const REUSED_GROUPS: &str = r#"
<xsd:attributeGroup name="Common"><xsd:attribute name="lang" type="xsd:string" use="required"/></xsd:attributeGroup>
<xsd:attributeGroup name="Both"><xsd:attributeGroup ref="tns:Common"/></xsd:attributeGroup>
<xsd:group name="Pair">
  <xsd:sequence><xsd:element name="a" type="xsd:string"/><xsd:element name="b" type="xsd:int"/></xsd:sequence>
</xsd:group>
<xsd:complexType name="Row"><xsd:group ref="tns:Pair"/><xsd:attributeGroup ref="tns:Both"/></xsd:complexType>
<xsd:element name="Req">
  <xsd:complexType>
    <xsd:sequence>
      <xsd:element name="first" type="tns:Row"/>
      <xsd:element name="second" type="tns:Row"/>
      <xsd:group ref="tns:Pair"/>
    </xsd:sequence>
  </xsd:complexType>
</xsd:element>"#;

#[test]
fn reused_groups_still_expand_at_every_use() {
    let (r, env) = op_envelope(REUSED_GROUPS);
    assert!(!has(&r, "recursive_schema"));
    assert!(!has(&r, "sample_size_limit"));
    parse(&env);
    assert_eq!(count(&env, "a"), 3, "{env}");
    assert_eq!(count(&env, "b"), 3, "{env}");
    assert_eq!(env.matches(" lang=\"").count(), 2, "{env}");
}

#[test]
fn elements_with_too_many_namespaces_in_scope_are_refused() {
    let doc = |n: usize| {
        let decls = (0..n).map(|i| format!(r#" xmlns:p{i}="urn:p{i}""#)).collect::<Vec<_>>().concat();
        format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x"{decls}/>"#)
    };
    match import(doc(300).as_bytes(), &opts()) {
        Err(ImportError::LimitExceeded { limit, .. }) => assert_eq!(limit, 256),
        other => panic!("expected the namespace limit, got {:?}", other.map(|r| r.requests.len())),
    }
    assert!(import(doc(200).as_bytes(), &opts()).is_ok());
}

/// One binding that every port in `{ports}` (of service `{service}`) uses;
/// `{pad}` stands for padding before what an import looks up in the
/// binding, its operation, the operation's input and the portType operation.
const SHARED_BINDING: &str = r#"<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:tns="urn:w" targetNamespace="urn:w" name="W">
  <types><xsd:schema targetNamespace="urn:w"><xsd:element name="Req" type="xsd:string"/></xsd:schema></types>
  <message name="In"><part name="body" element="tns:Req"/></message>
  <portType name="PT"><operation name="Op">{pad}<input message="tns:In"/></operation></portType>
  <binding name="B" type="tns:PT">
    {pad}<soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="Op">{pad}<soap:operation soapAction="urn:w/Op"/><input>{pad}<soap:body use="literal"/></input></operation>
  </binding>
  <service name="{service}">{ports}</service>
</definitions>"#;

fn shared_binding(service: &str, ports: usize, pad: usize) -> String {
    let port = |i: usize| format!(r#"<port name="P{i}" binding="tns:B"><soap:address location="https://example.com/{i}"/></port>"#);
    let ports: String = (0..ports).map(port).collect();
    SHARED_BINDING.replace("{pad}", &"<ext/>".repeat(pad)).replace("{ports}", &ports).replace("{service}", service)
}

#[test]
fn ports_sharing_a_binding_read_it_once() {
    // 2000 ports use a binding padded with 100k elements in four places:
    // looking its children up again for every port and operation took about
    // 1.6e9 steps. The indexes read each list once.
    let r = import(shared_binding("S", 2_000, 100_000).as_bytes(), &opts()).unwrap();
    assert_eq!(r.requests.len(), 2_000);
    for key in ["S/P0/Op", "S/P1999/Op"] {
        let (version, env, action) = soap(&r, key);
        assert_eq!(version, SoapVersion::Soap11);
        assert_eq!(action.as_deref(), Some("urn:w/Op"));
        assert!(parse(&env).descendants().any(|n| n.has_tag_name(("urn:w", "Req"))), "{env}");
    }
    // Once no operation fits, the remaining ports are counted without a
    // folder of their own (each port made one before).
    let r = import(shared_binding("S", 2_000, 0).as_bytes(), &ImportOptions { max_operations: 10, ..opts() }).unwrap();
    assert_eq!(r.requests.len(), 10);
    assert_eq!(r.folders.len(), 11, "one service folder and one per imported port");
    assert_eq!(r.report.counts.operations_found, 2_000);
    assert_eq!(r.report.counts.skipped_operations, 1_990);
}

#[test]
fn names_copied_into_every_port_are_charged() {
    // A 200 KB service name is part of every port's folder and request key:
    // 2000 ports copied it 4000 times. The copies are charged to the text
    // budget (4 MiB for a 1 MiB input limit), so the import stops early.
    let doc = shared_binding(&"s".repeat(200 * 1024), 2_000, 0);
    let r = import(doc.as_bytes(), &ImportOptions { max_bytes: 1024 * 1024, ..opts() }).unwrap();
    assert!(has(&r, "text_size_limit"));
    assert!((1..20).contains(&r.requests.len()), "{} requests", r.requests.len());
    assert_eq!(r.report.counts.operations_found, 2_000);
}

#[test]
fn attributes_per_element_are_counted_before_parsing() {
    let doc = |attrs: usize, wrap: (&str, &str)| {
        let attrs: String = (0..attrs).map(|i| format!(r#" a{i}="{i}""#)).collect();
        let el = format!("{}<x{attrs}/>{}", wrap.0, wrap.1);
        format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x">{el}</definitions>"#)
    };
    assert!(import(doc(256, ("", "")).as_bytes(), &opts()).is_ok());
    // Markup inside comments and CDATA sections is not counted.
    assert!(import(doc(5_000, ("<!--", "-->")).as_bytes(), &opts()).is_ok());
    assert!(import(doc(5_000, ("<documentation><![CDATA[", "]]></documentation>")).as_bytes(), &opts()).is_ok());
    // The parser compares each attribute with every earlier one: 1M
    // attributes on one element are refused before it runs.
    for n in [257, 1_000_000] {
        match import(doc(n, ("", "")).as_bytes(), &opts()) {
            Err(ImportError::LimitExceeded { what, limit }) => {
                assert_eq!(limit, 256);
                assert!(what.contains("attributes"), "{what}");
            }
            other => panic!("expected the attribute limit, got {:?}", other.map(|r| r.requests.len())),
        }
    }
}

#[test]
fn namespace_declarations_are_counted_before_parsing() {
    // The parser copies the root's 200 namespaces for every child that
    // declares one of its own, before any element is checked.
    let doc = |kids: usize| {
        let decls: String = (0..200).map(|i| format!(r#" xmlns:p{i}="urn:p{i}""#)).collect();
        let kids = r#"<x xmlns:q="urn:q"/>"#.repeat(kids);
        format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x"{decls}>{kids}</definitions>"#)
    };
    // 1 + 200 + 823 = 1024 declarations are parsed; one more is refused
    // before parsing, and so is a million.
    assert!(import(doc(823).as_bytes(), &opts()).is_ok());
    for kids in [824, 1_000_000] {
        match import(doc(kids).as_bytes(), &opts()) {
            Err(ImportError::LimitExceeded { what, limit }) => {
                assert_eq!(limit, 1024);
                assert!(what.contains("xmlns"), "{what}");
            }
            other => panic!("expected the declaration limit, got {:?}", other.map(|r| r.requests.len())),
        }
    }
}

/// A WSDL 1.1 `definitions` root around `inner`.
fn definitions(inner: &str) -> String {
    format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x">{inner}</definitions>"#)
}

/// GHSA-mvjp-hhjj-mh63: the most namespace work the importer's limits allow
/// (the deepest chain of the longest prefixes, siblings until the
/// declarations are spent, names the parser finds last in scope) parses
/// promptly. The limits are those of `XML_LIMITS` in src/wsdl.rs.
#[test]
fn a_document_at_the_namespace_limits_imports_promptly() {
    let limits = anvil_xml_limits::XmlLimits {
        attributes_per_element: 256,
        attribute_pairs: 1 << 24,
        attribute_name_bytes: 1_024,
        xmlns_declarations: 1_024,
        xmlns_prefix_bytes: 256,
        xmlns_uri_bytes: 2_048,
        in_scope_namespaces: 256,
        namespace_scope_work: 1 << 26,
    };
    let worst = anvil_xml_limits::test_support::namespace_worst_case(&limits, 1, 1_000);
    let started = std::time::Instant::now();
    assert!(import(definitions(&worst).as_bytes(), &opts()).is_ok());
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "took {:?}", started.elapsed());
    // A chain one declaration deeper than the scope allows is refused before parsing.
    let deeper = definitions(&format!(r#"<c xmlns:x="urn:x">{worst}</c>"#));
    match import(deeper.as_bytes(), &opts()) {
        Err(ImportError::LimitExceeded { what, limit }) => assert!(what.contains("in scope") && limit == 256, "{what} {limit}"),
        other => panic!("expected the in-scope limit, got {:?}", other.map(|r| r.requests.len())),
    }
}

#[test]
fn namespace_uris_and_attribute_pairs_are_bounded_before_parsing() {
    let refused = |doc: &str, word: &str, want: usize| match import(doc.as_bytes(), &opts()) {
        Err(ImportError::LimitExceeded { what, limit }) => {
            assert_eq!(limit, want);
            assert!(what.contains(word), "{what}");
        }
        other => panic!("expected the {word} limit, got {:?}", other.map(|r| r.requests.len())),
    };
    // The parser compares the full namespace URI of every pair of prefixed
    // attributes: one 64 KiB URI shared by 256 of them was about 2 GB per element.
    let uri = format!("urn:{}", "u".repeat(64 * 1024));
    let attrs: String = (0..250).map(|i| format!(r#" p:a{i}="{i}""#)).collect();
    let doc = format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:p="{uri}"><x{attrs}/></definitions>"#);
    refused(&doc, "URI", 2_048);
    // 100 attributes on each of 4000 elements: about 2e7 pairs, over 2^24.
    let attrs: String = (0..100).map(|i| format!(r#" a{i}="{i}""#)).collect();
    let kids = format!("<x{attrs}/>").repeat(4_000);
    let doc = format!(r#"<definitions xmlns="http://schemas.xmlsoap.org/wsdl/">{kids}</definitions>"#);
    refused(&doc, "pairs", 1 << 24);
}

/// Round 7 of #586 (sol F3): a reserved-shape name decoded from a namespace
/// URI that the unresolved-element fallback copies into the envelope is
/// refused.
#[test]
fn a_reserved_name_in_a_namespace_uri_is_refused() {
    let digits = ["0123", "4567", "89ab", "cdef"].concat();
    let part = format!(r#"<part name="body" element="ex:Missing" xmlns:ex="urn:{{{{&#x61;uth_{digits}_password}}}}"/>"#);
    let doc = WSDL_TEMPLATE.replace("{schema}", "").replace("{parts}", &part);
    match import(doc.as_bytes(), &opts()) {
        Err(e) => assert!(e.to_string().contains("reserves"), "{e}"),
        Ok(_) => panic!("a reserved name in a namespace URI was accepted"),
    }
}
