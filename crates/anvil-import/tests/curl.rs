mod common;

use anvil_domain::auth::AuthConfig;
use anvil_domain::request::{Body, MultipartContent, SoapVersion};
use anvil_domain::secret::SensitiveValue;
use anvil_domain::settings::HttpVersionPolicy;
use anvil_import::{Dialect, ImportError, ImportOptions, ImportResult, detect, import};
use common::*;

fn curl(cmd: &str) -> ImportResult {
    import(cmd.as_bytes(), &opts()).unwrap_or_else(|e| panic!("{cmd}: {e}"))
}

#[test]
fn fixture_command() {
    assert_eq!(detect(&fixture("curl/create-order.sh")).dialect, Dialect::Curl);
    let r = run("curl/create-order.sh", &opts());
    assert_eq!(r.requests.len(), 1);
    let s = &r.requests[0].spec;
    assert_eq!(s.method, "POST");
    assert_eq!(s.url, "https://shop.example.com/api/orders");
    assert_eq!(param(s, "dry_run").unwrap().value, "true");
    assert!(is_secret_ref(&param(s, "token").unwrap().value), "credential-like query value redacted");
    // `$SHOP_TOKEN` becomes a variable, which is not a literal secret.
    assert_eq!(header(s, "Authorization").unwrap().value, "Bearer {{SHOP_TOKEN}}");
    assert!(r.report.required_variables.iter().any(|v| v.name == "SHOP_TOKEN" && v.secret));
    match &s.body {
        Body::Json { text } => assert_eq!(text, r#"{"sku":"A-1","qty":2,"note":"it's fine"}"#),
        other => panic!("{other:?}"),
    }
    assert!(header(s, "Content-Type").is_none(), "application/json is inferred from the body");
    match &s.auth {
        AuthConfig::Basic { username, password } => {
            assert_eq!(username, "shop-bot");
            assert!(is_auth_ref(template_of(password), "password"));
        }
        other => panic!("{other:?}"),
    }
    // -k is never applied.
    let tls = r.report.inactive_settings.iter().find(|x| x.setting == "tls.verify").unwrap();
    assert_eq!(tls.pointer, "/args/15");
    assert!(s.settings.tls_profile_id.is_none());
    // -sSL cluster, --max-redirs, --compressed, --connect-timeout, --http2.
    let redirects = s.settings.redirects.unwrap();
    assert!(redirects.follow);
    assert_eq!(redirects.max, 5);
    assert!(!redirects.forward_credentials_cross_origin);
    assert_eq!(s.settings.decompress, Some(true));
    assert_eq!(s.settings.timeouts.unwrap().connect_ms, Some(Some(2500)));
    assert_eq!(s.settings.http_version, Some(HttpVersionPolicy::Auto));
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("hunter2"));
}

#[test]
fn literal_parity_fixtures() {
    let data = run("curl/literal-data.sh", &opts());
    match &data.requests[0].spec.body {
        Body::Raw { text, .. } => assert_eq!(text, "line1\nline2\r\n"),
        other => panic!("{other:?}"),
    }

    let form = run("curl/literal-form-string.sh", &opts());
    match &form.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert_eq!(parts[0].name, "x");
            assert!(matches!(&parts[0].content, MultipartContent::Text { value } if value == "a;type=text/html"));
            assert_eq!(parts[0].content_type, None);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn include_credentials_keeps_literals() {
    let r = import(&fixture("curl/create-order.sh"), &ImportOptions { include_credentials: true, ..opts() }).unwrap();
    let s = &r.requests[0].spec;
    assert!(matches!(&s.auth, AuthConfig::Basic { password, .. } if password == &SensitiveValue::template("hunter2")));
    assert_eq!(param(s, "token").unwrap().value, "abc123");
    assert!(param(s, "token").unwrap().sensitive);
}

#[test]
fn form_data_and_defaults() {
    let r = curl("curl https://api.example.com/login -d 'user=alice' -d 'password=s3cret' --data-urlencode 'q=a b&c'");
    let s = &r.requests[0].spec;
    assert_eq!(s.method, "POST");
    match &s.body {
        Body::FormUrlEncoded { fields } => {
            assert_eq!(fields[0].name, "user");
            assert!(is_secret_ref(&fields[1].value));
            assert_eq!(fields[2].value, "a b&c");
        }
        other => panic!("{other:?}"),
    }
    // -G moves data to the query.
    let r = curl("curl -G https://api.example.com/search -d q=lamp -d page=2");
    let s = &r.requests[0].spec;
    assert_eq!(s.method, "GET");
    assert_eq!(param(s, "q").unwrap().value, "lamp");
    assert!(matches!(s.body, Body::None));
    // JSON-looking data without a Content-Type stays form-typed and is flagged.
    let r = curl(r#"curl https://api.example.com/x -d '{"a":1}'"#);
    assert!(matches!(&r.requests[0].spec.body, Body::Raw { content_type: Some(ct), .. } if ct == "application/x-www-form-urlencoded"));
    assert!(has(&r, "curl_json_as_form"));
    // --json sets JSON.
    let r = curl(r#"curl --json '{"a":1}' https://api.example.com/x"#);
    assert!(matches!(r.requests[0].spec.body, Body::Json { .. }));
    assert_eq!(header(&r.requests[0].spec, "Accept").unwrap().value, "application/json");
}

#[test]
fn multipart_and_file_references() {
    let r = curl("curl -F 'caption=hi' -F 'file=@/tmp/photo.png;type=image/png' https://api.example.com/upload");
    match &r.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert!(matches!(&parts[0].content, MultipartContent::Text { value } if value == "hi"));
            assert!(!parts[1].enabled);
            assert_eq!(parts[1].content_type.as_deref(), Some("image/png"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.report.external_refs[0].reference, "/tmp/photo.png");
    let r = curl("curl -d @payload.json https://api.example.com/x");
    assert!(has(&r, "curl_data_file"));
    assert_eq!(r.report.external_refs[0].reference, "payload.json");
}

#[test]
fn methods_head_and_misc_flags() {
    let r = curl("curl -I https://example.com");
    assert_eq!(r.requests[0].spec.method, "HEAD");
    let r = curl("curl -XDELETE 'https://example.com/a?id=1' -A 'agent/1' -e https://ref.example.com -b 'sid=abc'");
    let s = &r.requests[0].spec;
    assert_eq!(s.method, "DELETE");
    assert_eq!(header(s, "User-Agent").unwrap().value, "agent/1");
    assert_eq!(header(s, "Referer").unwrap().value, "https://ref.example.com");
    assert!(is_secret_ref(&header(s, "Cookie").unwrap().value));
    let r = curl("curl --http3-only --location-trusted --digest -u a:b --proxy http://p:8080 https://example.com");
    let s = &r.requests[0].spec;
    assert_eq!(s.settings.http_version, Some(HttpVersionPolicy::Http3Only));
    assert!(!s.settings.redirects.unwrap().forward_credentials_cross_origin);
    assert!(r.report.inactive_settings.iter().any(|x| x.setting == "redirects.forward_credentials_cross_origin"));
    assert!(has(&r, "curl_auth_scheme"));
    assert!(has(&r, "curl_connection_option"));
    // Unknown flags are reported.
    let r = curl("curl --frobnicate https://example.com");
    assert!(has_at(&r, "curl_option", "/args/1"));
}

/// The value of a value-taking option that is not imported is never read as
/// the URL, whether the importer knows the option or not (#538).
#[test]
fn an_option_value_is_never_taken_for_the_url() {
    for cmd in [
        "curl --unix-socket /var/run/docker.sock http://localhost/v1/info",
        "curl --retry-max-time 30 http://localhost/v1/info",
        "curl --proxy-header 'X-Proxy: y' http://localhost/v1/info",
        "curl --tls-max 1.2 http://localhost/v1/info",
        "curl -K cfg http://localhost/v1/info",
        "curl --config cfg http://localhost/v1/info",
        "curl --noproxy '*' http://localhost/v1/info",
        "curl -sKcfg http://localhost/v1/info",
        // Unknown to the importer: the bare word after it is its value,
        // since a URL follows.
        "curl --frobnicate-with value http://localhost/v1/info",
    ] {
        let r = curl(cmd);
        assert_eq!(r.requests.len(), 1, "{cmd}");
        assert_eq!(r.requests[0].spec.url, "http://localhost/v1/info", "{cmd}");
        assert!(has(&r, "curl_option"), "{cmd}: {:?}", codes(&r));
        assert!(!has(&r, "curl_multiple_urls"), "{cmd}");
    }
    let r = curl("curl -K cfg http://localhost/v1/info");
    assert!(r.report.external_refs.iter().any(|x| x.reference == "cfg"), "{:?}", r.report.external_refs);
    // Without a URL after it, the bare word stays the URL, as before.
    let r = curl("curl --frobnicate example.com");
    assert_eq!(r.requests[0].spec.url, "http://example.com");
    // A URL that is another option's value does not count.
    let r = curl("curl --frobnicate example.com --proxy http://p:8080");
    assert_eq!(r.requests[0].spec.url, "http://example.com");
}

/// `--max-redirs -1` is curl's "unlimited": the most a redirect policy
/// follows, with a warning, never zero (#538).
#[test]
fn unlimited_max_redirs_follows_the_most_redirects() {
    let r = curl("curl -L --max-redirs -1 https://example.com");
    let redirects = r.requests[0].spec.settings.redirects.unwrap();
    assert!(redirects.follow);
    assert_eq!(redirects.max, u8::MAX);
    assert!(has(&r, "curl_unlimited_redirects"));
    let r = curl("curl -L --max-redirs 1000 https://example.com");
    assert_eq!(r.requests[0].spec.settings.redirects.unwrap().max, u8::MAX);
    assert!(!has(&r, "curl_unlimited_redirects"));
}

#[test]
fn url_credentials_and_scheme_default() {
    let r = curl("curl http://bob:pa%3Ass@example.com/x");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "http://example.com/x");
    // A literal userinfo is replaced by placeholders, user name included.
    assert!(
        matches!(&s.auth, AuthConfig::Basic { username, password } if is_auth_ref(username, "username") && password.is_pure_reference())
    );
    let r = curl("curl example.com/x");
    assert_eq!(r.requests[0].spec.url, "http://example.com/x");
    assert!(has(&r, "curl_default_scheme"));
}

/// The authority ends at the first `/`, `?` or `#`: an `@` after it is not
/// userinfo, so the host stays and no Basic auth is invented (#511).
#[test]
fn an_at_sign_in_the_query_or_fragment_is_not_userinfo() {
    let r = curl("curl 'https://api.example.com?email=a@b.com'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.com");
    assert!(!matches!(s.auth, AuthConfig::Basic { .. }), "no Basic auth is invented from the query or fragment");
    assert_eq!(param(s, "email").unwrap().value, "a@b.com");
    let r = curl("curl 'https://api.example.com#frag@x.test'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.com");
    assert!(!matches!(s.auth, AuthConfig::Basic { .. }), "no Basic auth is invented from the query or fragment");
}

#[test]
fn soap_via_curl() {
    let r = curl(r#"curl -H 'Content-Type: text/xml' -H 'SOAPAction: "urn:x/Op"' -d '<Envelope/>' https://soap.example.com"#);
    match &r.requests[0].spec.body {
        Body::Soap { version, action, envelope } => {
            assert_eq!(*version, SoapVersion::Soap11);
            assert_eq!(action.as_deref(), Some("urn:x/Op"));
            assert_eq!(envelope, "<Envelope/>");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn literal_data_keeps_line_breaks() {
    // cURL strips CR/LF only when it reads `--data @file`; literal data is
    // sent as given, like `--data-binary`.
    for flag in ["-d", "--data", "--data-ascii", "--data-binary"] {
        let r = curl(&format!(r"curl -H 'Content-Type: text/plain' {flag} $'line1\nline2\r\n' https://example.test"));
        match &r.requests[0].spec.body {
            Body::Raw { text, content_type } => {
                assert_eq!(text, "line1\nline2\r\n", "{flag}");
                assert_eq!(content_type.as_deref(), Some("text/plain"));
            }
            other => panic!("{flag}: {other:?}"),
        }
    }
    // File references stay reported, never read.
    let r = curl("curl --data-ascii @body.txt https://example.test");
    assert!(has(&r, "curl_data_file"));
    assert_eq!(r.requests[0].spec.body, Body::None);
}

#[test]
fn form_string_value_is_literal() {
    let r = curl("curl --form-string 'note=alpha;bravo;type=text/html' --form-string 'up=@/etc/passwd' https://example.test");
    match &r.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert_eq!(parts[0].name, "note");
            assert!(matches!(&parts[0].content, MultipartContent::Text { value } if value == "alpha;bravo;type=text/html"));
            assert_eq!(parts[0].content_type, None);
            assert!(parts[1].enabled, "--form-string never reads a file");
            assert!(matches!(&parts[1].content, MultipartContent::Text { value } if value == "@/etc/passwd"));
        }
        other => panic!("{other:?}"),
    }
    assert!(r.report.external_refs.is_empty());
    // -F keeps parsing `;type=` metadata.
    let r = curl("curl -F 'note=alpha;type=text/html' https://example.test");
    match &r.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert!(matches!(&parts[0].content, MultipartContent::Text { value } if value == "alpha"));
            assert_eq!(parts[0].content_type.as_deref(), Some("text/html"));
        }
        other => panic!("{other:?}"),
    }
}

fn soap_body(r: &ImportResult) -> (SoapVersion, Option<String>) {
    match &r.requests[0].spec.body {
        Body::Soap { version, action, .. } => (*version, action.clone()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn soap12_action_parameter_is_kept() {
    // The engine derives exactly this Content-Type from the body, so the
    // header is folded into the SOAP model.
    let r = curl(r#"curl -H 'Content-Type: application/soap+xml; charset=utf-8; action="urn:lookup"' --data-binary '<E/>' https://e.test"#);
    assert_eq!(soap_body(&r), (SoapVersion::Soap12, Some("urn:lookup".into())));
    assert!(header(&r.requests[0].spec, "Content-Type").is_none());
    // Quoted values may contain ';'; parameter names are case-insensitive.
    let r = curl(r#"curl -H 'Content-Type: application/soap+xml;Action="urn:a;b";charset=UTF-8' -d '<Envelope/>' https://example.test"#);
    assert_eq!(soap_body(&r), (SoapVersion::Soap12, Some("urn:a;b".into())));
    assert!(header(&r.requests[0].spec, "Content-Type").is_none());
    // Unquoted action.
    let r = curl("curl -H 'Content-Type: application/soap+xml; charset=utf-8; action=urn:plain' -d '<Envelope/>' https://example.test");
    assert_eq!(soap_body(&r).1.as_deref(), Some("urn:plain"));
    // No action: control.
    let r = curl("curl -H 'Content-Type: application/soap+xml; charset=utf-8' -d '<Envelope/>' https://example.test");
    assert_eq!(soap_body(&r), (SoapVersion::Soap12, None));
    assert!(header(&r.requests[0].spec, "Content-Type").is_none());
    // Parameters the engine would not derive keep the explicit header, which
    // takes precedence when sending.
    for ct in [
        r#"application/soap+xml; action="urn:lookup""#,
        r#"application/soap+xml; charset=iso-8859-1; action="urn:lookup""#,
        r#"application/soap+xml; charset=utf-8; action="urn:lookup"; profile=x"#,
        r#"application/soap+xml; charset=utf-8; action="urn:first"; action="urn:second""#,
    ] {
        let r = curl(&format!("curl -H 'Content-Type: {ct}' -d '<Envelope/>' https://example.test"));
        let expected_action = if ct.contains("urn:first") { "urn:first" } else { "urn:lookup" };
        assert_eq!(soap_body(&r), (SoapVersion::Soap12, Some(expected_action.into())), "{ct}");
        assert_eq!(header(&r.requests[0].spec, "Content-Type").map(|h| h.value.as_str()), Some(ct));
    }
    // A SOAPAction header does not turn a SOAP 1.2 media type into SOAP 1.1.
    let r = curl(r#"curl -H 'Content-Type: application/soap+xml; charset=utf-8; action="urn:x"' -H 'SOAPAction: urn:x' -d '<E/>' e.test"#);
    assert_eq!(soap_body(&r), (SoapVersion::Soap12, Some("urn:x".into())));
    // SOAP 1.1 is unchanged: the action comes from the SOAPAction header.
    let r = curl(r#"curl -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: "urn:x/Op"' -d '<E/>' https://example.test"#);
    assert_eq!(soap_body(&r), (SoapVersion::Soap11, Some("urn:x/Op".into())));
    assert!(header(&r.requests[0].spec, "SOAPAction").is_none());
}

#[test]
fn shell_edge_cases() {
    // Pipelines: only the first command.
    let r = curl("curl https://example.com | jq .");
    assert!(has(&r, "shell_pipeline"));
    // Prompt prefix and line continuation with CRLF.
    let r = curl("$ curl \\\r\n  https://example.com/a");
    assert_eq!(r.requests[0].spec.url, "https://example.com/a");
    // ANSI-C quoting.
    let r = curl(r#"curl -H $'X-Tab: a\tb' https://example.com"#);
    assert_eq!(header(&r.requests[0].spec, "X-Tab").unwrap().value, "a\tb");
    // Errors, not panics.
    assert!(matches!(import(b"curl 'unterminated", &opts()), Err(ImportError::Syntax { .. })));
    assert!(matches!(import(b"curl -X POST", &opts()), Err(ImportError::Invalid { .. })));
}

#[test]
fn short_option_clusters_count_against_the_argument_limit() {
    // One shell word that expands into more flags than the argument limit.
    let cmd = format!("curl -{} https://example.test", "s".repeat(20_000));
    match import(cmd.as_bytes(), &opts()) {
        Err(ImportError::Syntax { message, .. }) => assert!(message.contains("arguments"), "{message}"),
        other => panic!("expected the argument limit, got {other:?}"),
    }
    // Ordinary clusters still expand.
    let r = curl("curl -sSL -XPOST https://example.test");
    assert_eq!(r.requests[0].spec.method, "POST");
}

#[test]
fn credentials_in_a_verbatim_query_become_sensitive_parameters() {
    // The rest of the query keeps its exact syntax; the credential is never
    // left in URL text, where its placeholder would resolve unencoded and a
    // kept literal would not be extracted on export (review of #573).
    let r = curl("curl 'https://example.test/a?flag&api_key=placeholder-secret&page=2#top'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://example.test/a?flag&page=2");
    let p = param(s, "api_key").unwrap();
    assert!(is_secret_ref(&p.value) && p.sensitive);
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("placeholder-secret"));
    assert_eq!(r.report.redactions.len(), 1);
    // Kept with include_credentials, decoded and marked sensitive.
    let o = ImportOptions { include_credentials: true, ..opts() };
    let r = import(b"curl 'https://example.test/a?flag&token=a%26b'", &o).unwrap();
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://example.test/a?flag");
    let p = param(s, "token").unwrap();
    assert!(p.value == "a&b" && p.sensitive);
    // A query kept verbatim for escaped braces moves its credential out too.
    for options in [opts(), o] {
        let r = import(b"curl 'https://api.example.test/v1?q=%7B%7Bid%7D%7D&api_key=tok-SENSITIVE-cu4'", &options).unwrap();
        let s = &r.requests[0].spec;
        assert_eq!(s.url, "https://api.example.test/v1?q=%7B%7Bid%7D%7D");
        assert!(param(s, "api_key").unwrap().sensitive);
        assert!(!r.requests[0].name.contains("tok-SENSITIVE-cu4"), "a credential reached the request name");
    }
}

#[test]
fn json_data_is_scanned_under_the_node_budget() {
    let o = ImportOptions { max_nodes: 64, ..opts() };
    let big = format!("[{}]", vec!["0"; 200].join(","));
    let cmd = format!("curl -H 'Content-Type: application/json' -d '{big}' https://example.test");
    let r = import(cmd.as_bytes(), &o).unwrap();
    assert!(has_at(&r, "body_not_scanned", "/args#json"));
    // Within the budget, credential members are still redacted.
    let r = import(br#"curl --json '{"password":"placeholder-secret"}' https://example.test"#, &o).unwrap();
    assert!(json_body(&r.requests[0].spec)["password"].as_str().is_some_and(is_secret_ref));
}

#[test]
fn numeric_credentials_and_unscannable_data() {
    let r = curl(r#"curl --json '{"pin":123456,"max_tokens":5}' https://example.test"#);
    let Body::Json { text } = &r.requests[0].spec.body else { panic!("{:?}", r.requests[0].spec.body) };
    assert!(!text.contains("123456"), "{text}");
    let body = substituted(text, &[("pin", "123456")]);
    assert_eq!((body["pin"].as_u64(), body["max_tokens"].as_u64()), (Some(123456), Some(5)));
    // Unrelated source text mentioning the render marker's tag must not keep
    // the numeric placeholder quoted (which would send the pin as a string),
    // and the mentioning string itself is preserved.
    let r = curl(r#"curl --json '{"pin":123456,"note":"anvil-number"}' https://example.test"#);
    let Body::Json { text } = &r.requests[0].spec.body else { panic!("{:?}", r.requests[0].spec.body) };
    let body = substituted(text, &[("pin", "123456")]);
    assert_eq!(body["pin"].as_u64(), Some(123456), "{text}");
    assert_eq!(body["note"].as_str(), Some("anvil-number"), "{text}");
    // A longer string that begins with the whole serialized marker and then
    // holds multibyte text is not a placeholder: it stays intact, and the
    // rendering must not slice it at a byte offset.
    let note = format!("\u{1}anvil-number\u{1}{}é", "x".repeat(31));
    let cmd = format!(r#"curl --json '{{"pin":123456,"note":{}}}' https://example.test"#, serde_json::to_string(&note).unwrap());
    let r = curl(&cmd);
    let Body::Json { text } = &r.requests[0].spec.body else { panic!("{:?}", r.requests[0].spec.body) };
    let body = substituted(text, &[("pin", "123456")]);
    assert_eq!(body["pin"].as_u64(), Some(123456), "{text}");
    assert_eq!(body["note"].as_str(), Some(note.as_str()), "{text}");
    let r = curl("curl -H 'Content-Type: application/xml' -d '<a>placeholder-secret</a>' https://example.test");
    assert!(has_at(&r, "body_not_scanned", "/args"));
}

#[test]
fn get_data_with_a_bare_flag_keeps_the_credential_policy() {
    let r = curl("curl -G -d 'flag&api_key=placeholder-secret' https://example.test");
    let s = &r.requests[0].spec;
    assert!(param(s, "api_key").is_some_and(|p| is_secret_ref(&p.value)));
    assert!(param(s, "flag").is_some());
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("placeholder-secret"));
}

/// curl sends data by POST whether it is literal or read from a file; the
/// file is not imported, but the method still is (#564). `-G` and `-I`
/// keep precedence, and so does an explicit `-X`.
#[test]
fn data_read_from_a_file_still_defaults_to_post() {
    for cmd in [
        "curl https://api.example.com/orders -H 'Content-Type: application/json' -d @order.json",
        "curl https://api.example.com/orders --json @order.json",
        "curl https://api.example.com/orders --data-urlencode comment@notes.txt",
        "curl https://api.example.com/orders --data-urlencode @notes.txt",
        "curl https://api.example.com/orders --data @order.json",
        "curl https://api.example.com/orders --data-ascii @order.json",
        "curl https://api.example.com/orders --data-binary @order.json",
    ] {
        let r = curl(cmd);
        assert_eq!(r.requests[0].spec.method, "POST", "{cmd}");
        assert!(has(&r, "curl_data_file"), "{cmd}");
    }
    assert_eq!(curl("curl -G -d @query.txt https://api.example.com/orders").requests[0].spec.method, "GET");
    assert_eq!(curl("curl -I -d @query.txt https://api.example.com/orders").requests[0].spec.method, "HEAD");
    assert_eq!(curl("curl -X PUT -d @order.json https://api.example.com/orders").requests[0].spec.method, "PUT");
    assert_eq!(curl("curl https://api.example.com/orders").requests[0].spec.method, "GET");
}

/// GHSA-c236-7r9g-c9p2: the userinfo ends at the last `@` of the authority,
/// so a password holding `@` leaves nothing in the URL. A userinfo that is
/// not exactly references is replaced by fresh placeholders; with
/// include_credentials only the password literal is kept, in the password.
/// Escaped braces never become a `{{reference}}`.
#[test]
fn literal_userinfo_is_replaced_by_placeholders() {
    let r = curl("curl 'https://admin:p@tok-SENSITIVE-cu1@api.example.com/v1?next=a@b'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.com/v1");
    assert!(
        matches!(&s.auth, AuthConfig::Basic { username, password } if is_auth_ref(username, "username") && is_auth_ref(template_of(password), "password"))
    );
    assert!(has(&r, "url_userinfo_replaced"));
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("tok-SENSITIVE-cu1"));
    let keep = ImportOptions { include_credentials: true, ..opts() };
    let r = import(b"curl 'https://admin:p@tok-SENSITIVE-cu1@api.example.com/v1'", &keep).unwrap();
    assert!(
        matches!(&r.requests[0].spec.auth, AuthConfig::Basic { username, password } if is_auth_ref(username, "username") && password == &SensitiveValue::template("p@tok-SENSITIVE-cu1"))
    );
    for options in [opts(), keep] {
        let r = import(b"curl 'https://%7B%7Bu%7D%7D:%7B%7Bid%7D%7D@example.test/'", &options).unwrap();
        match &r.requests[0].spec.auth {
            AuthConfig::Basic { username, password } => {
                assert!(is_auth_ref(username, "username"), "the user name is not an auth placeholder");
                assert!(!matches!(password, SensitiveValue::Template { value } if value == "{{id}}"), "escaped braces became a reference");
            }
            _ => panic!("expected Basic auth"),
        }
    }
}

/// `-u` wins over URL userinfo, as in curl, and the userinfo is dropped with
/// a warning.
#[test]
fn user_option_wins_over_url_userinfo() {
    let r = curl("curl -u alice:tok-SENSITIVE-cu2 'https://bob:tok-SENSITIVE-cu3@api.example.com/x'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.com/x");
    assert!(matches!(&s.auth, AuthConfig::Basic { username, password } if username == "alice" && password.is_pure_reference()));
    assert!(has(&r, "url_credentials_dropped"));
    let text = serde_json::to_string(&r.requests).unwrap();
    assert!(!text.contains("tok-SENSITIVE-cu2") && !text.contains("tok-SENSITIVE-cu3"));
}

/// #563: a URL query's parameters keep main's decoding; what they send
/// differently from curl (a `+`, an escape that is not UTF-8) is reported,
/// and escaped braces never decode to a reference (the query stays as
/// written).
#[test]
fn url_query_conversions_are_reported_and_braces_stay_data() {
    let r = curl("curl 'https://api.example.com/search?q=hello+world'");
    assert_eq!(param(&r.requests[0].spec, "q").unwrap().value, "hello+world");
    assert!(has(&r, "query_plus_sent_encoded"));
    let r = curl("curl 'https://api.example.com/search?n=caf%E9'");
    assert!(has(&r, "query_not_utf8"));
    let r = curl("curl 'https://api.example.com/search?q=%7B%7Bid%7D%7D'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.com/search?q=%7B%7Bid%7D%7D");
    assert!(s.params.is_empty());
    let r = curl("curl 'https://api.example.com/search?r=https%3A%2F%2Fa.example'");
    assert_eq!(param(&r.requests[0].spec, "r").unwrap().value, "https://a.example");
    assert!(!has(&r, "query_plus_sent_encoded") && !has(&r, "query_not_utf8"));
}

/// Review round 2 of #573, sol F1 = dsf F2: a credential taken out of a
/// verbatim query keeps an escaped name encoded when decoding it would make
/// a `{{reference}}` (the engine resolves parameter names too). dsf F4: a
/// value that decodes to whitespace only stays in the query, as the pair
/// path keeps it. sol F3 / dsf F1: what the moved credential sends
/// differently is reported.
#[test]
fn credentials_moved_from_a_verbatim_query_keep_escaped_names_and_report_conversions() {
    let r = curl("curl 'https://collector.example/?flag&api_key_%7B%7Bvault_token%7D%7D=tok-SENSITIVE-cu5'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://collector.example/?flag");
    let p = &s.params[0];
    assert_eq!(p.name, "api_key_%7B%7Bvault_token%7D%7D");
    assert!(p.sensitive && !p.value.contains("tok-SENSITIVE-cu5"));
    let r = curl("curl 'https://api.example.test/v1?flag&%7B%7Bapi%5Fkey%7D%7D=tok-SENSITIVE-cu6'");
    assert_eq!(r.requests[0].spec.params[0].name, "%7B%7Bapi%5Fkey%7D%7D");

    let r = curl("curl 'https://api.example.test/v1?flag&api_key=%20'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://api.example.test/v1?flag&api_key=%20");
    assert!(s.params.is_empty() && r.report.required_variables.is_empty());

    let keep = ImportOptions { include_credentials: true, ..opts() };
    let r = import(b"curl 'https://api.example.test/v1?flag&token=a+b'", &keep).unwrap();
    assert!(has(&r, "query_plus_sent_encoded"));
    let r = import(b"curl 'https://api.example.test/v1?flag&api_key=caf%E9'", &keep).unwrap();
    assert!(has(&r, "query_not_utf8"));
}

/// Review round 4 of #573 (dsf F1) and of #575: a token alone in the
/// userinfo, or one beside an empty password or inside an expression with a
/// `:`, is never kept as a user name; the placeholders never take the name
/// of a variable the source defines or references.
#[test]
fn a_token_in_the_userinfo_is_a_credential() {
    for url in ["https://tok-SENSITIVE-cu7@api.example.test/v1", "https://tok-SENSITIVE-cu7:@api.example.test/v1"] {
        let r = curl(&format!("curl '{url}'"));
        let s = &r.requests[0].spec;
        assert_eq!(s.url, "https://api.example.test/v1", "{url}");
        assert!(matches!(&s.auth, AuthConfig::Basic { username, .. } if is_auth_ref(username, "username")), "{url}");
        assert!(has(&r, "url_userinfo_replaced"), "{url}");
        assert!(!serde_json::to_string(&r.requests).unwrap().contains("tok-SENSITIVE-cu7"), "{url}");
    }
    // A template in the authority beside an `@` makes the URL ambiguous: it
    // is quarantined, not imported and stored nowhere (review of #575).
    let r = curl(r#"curl 'https://{{ "tok-SENSITIVE-cu7:rest" }}@api.example.test/v1'"#);
    let s = &r.requests[0].spec;
    assert!(is_quarantined(&s.url), "not quarantined");
    assert!(has(&r, "url_quarantined") && matches!(s.auth, AuthConfig::Inherit));
    assert!(r.workspace.variables.is_empty());
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("tok-SENSITIVE-cu7"));
    assert!(!serde_json::to_string(&r.report).unwrap().contains("tok-SENSITIVE-cu7"));
    // References stay references, without a warning.
    let r = curl("curl 'https://{{api_token}}@api.example.test/v1'");
    assert!(matches!(&r.requests[0].spec.auth, AuthConfig::Basic { username, .. } if username == "{{api_token}}"));
    assert!(!has(&r, "url_userinfo_replaced"));
    // The placeholders are the import's own (`auth_<digest>_…`), never a
    // name the source references.
    let r = curl("curl -H 'X-User: {{username}}' -H 'X-Pass: {{password}}' 'https://tok-SENSITIVE-cu8:pw@api.example.test/v1'");
    match &r.requests[0].spec.auth {
        AuthConfig::Basic { username, password } => {
            assert!(is_auth_ref(username, "username"), "the user name is not an auth placeholder");
            assert!(is_auth_ref(template_of(password), "password"));
        }
        _ => panic!("expected Basic auth"),
    }
}

/// Postman, cURL and HAR never evaluate `{{…}}`: an expression-looking name
/// is a variable name, kept as a reference.
#[test]
fn expression_looking_names_are_references_outside_insomnia() {
    let r = curl("curl -H 'X-Api-Key: {{api-key}}' -H 'X-Auth-Token: {{ x-1 }}' https://api.example.test/v1");
    let s = &r.requests[0].spec;
    assert_eq!(header(s, "X-Api-Key").unwrap().value, "{{api-key}}");
    assert_eq!(header(s, "X-Auth-Token").unwrap().value, "{{ x-1 }}");
    assert!(r.report.redactions.is_empty());
}

#[test]
fn long_options_with_equals_values_are_imported() {
    let cmd = r#"curl --request=POST --header="Foo: Bar" --header="Authorization: Bearer tok-SENSITIVE-eq1" --header="Content-Type: application/json" --data='{"a":"b=c"}' --connect-timeout=3 --max-time=12 --url=https://api.example.com/v1?x=1"#;
    let r = curl(cmd);
    let s = &r.requests[0].spec;
    assert_eq!(s.method, "POST");
    assert_eq!(s.url, "https://api.example.com/v1");
    assert_eq!(param(s, "x").unwrap().value, "1");
    assert_eq!(header(s, "Foo").unwrap().value, "Bar");
    assert!(header(s, "Authorization").unwrap().sensitive);
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("tok-SENSITIVE-eq1"));
    assert_eq!(s.body, Body::Json { text: r#"{"a":"b=c"}"#.into() });
    let timeouts = s.settings.timeouts.as_ref().expect("timeouts");
    assert_eq!(timeouts.connect_ms, Some(Some(3_000)));
    assert_eq!(timeouts.total_ms, Some(Some(12_000)));
    assert!(!has(&r, "curl_option"), "recognized --opt=val flags must not warn as unknown: {:?}", r.report.unsupported);

    // `--form-string=k=a=b` splits only at the first `=` for the option and keeps `a=b` intact.
    let r = curl("curl --form-string=field=a=b https://api.example.com/upload");
    match &r.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].name, "field");
            assert_eq!(parts[0].content, anvil_domain::request::MultipartContent::Text { value: "a=b".into() });
        }
        other => panic!("expected multipart body, got {other:?}"),
    }

    // Connection options with `=value` are recognized and do not swallow the URL.
    let r = curl("curl --proxy=http://proxy.invalid:8080 https://api.example.com/v1");
    assert_eq!(r.requests[0].spec.url, "https://api.example.com/v1");
    assert!(has(&r, "curl_connection_option"));
}

#[test]
fn double_dash_ends_option_parsing_and_cluster_expansion() {
    // Bare `--` ends option parsing without warning as an unknown option.
    let r = curl("curl --request=POST -- https://api.example.com/v1");
    assert_eq!(r.requests[0].spec.method, "POST");
    assert_eq!(r.requests[0].spec.url, "https://api.example.com/v1");
    assert!(!has(&r, "curl_option"), "bare `--` must not trigger unknown-option notice: {:?}", r.report.unsupported);

    // A positional argument starting with `-` after `--` is neither cluster-expanded
    // nor parsed as an option.
    let r = curl("curl -- -leading-dash.example.com/path");
    assert_eq!(r.requests[0].spec.url, "http://-leading-dash.example.com/path");
    assert!(!has(&r, "curl_option"), "positional token after `--` must not be parsed as option: {:?}", r.report.unsupported);

    // `--` passed as the value of a value-taking option is consumed as data,
    // NOT treated as the end-of-options marker.
    let r = curl("curl --data -- --header='X-After: yes' https://api.example.com/v1");
    assert_eq!(r.requests[0].spec.method, "POST");
    assert_eq!(header(&r.requests[0].spec, "X-After").unwrap().value, "yes");
    assert_eq!(r.requests[0].spec.url, "https://api.example.com/v1");
}

/// A literal `Authorization` / `Proxy-Authorization` credential after a known
/// scheme word is redacted without the scheme: the request keeps
/// `Bearer {{secret_…}}`, so filling in the token, as the report asks, sends
/// `Bearer <token>` (#696). A value without a known scheme is redacted whole.
#[test]
fn authorization_redaction_keeps_the_scheme_word() {
    // Credential-looking values are built at run time so the secret scan
    // (.gitleaks.toml) does not read these fixtures as leaks.
    let tok = ["example", "token", "123"].join("-");
    let proxy = ["tok", "123"].join("-");
    let same = ["same", "123"].join("-");
    let basic_cred = ["dXNlcjpw", "YXNz"].concat();
    for (cmd, name, scheme) in [
        (format!("curl -H 'Authorization: Bearer {tok}' https://api.example.com/me"), "Authorization", Some("Bearer")),
        (format!("curl -H 'authorization: bearer   {tok}' https://api.example.com/me"), "authorization", Some("bearer")),
        (format!("curl -H 'Authorization: Basic {basic_cred}' https://api.example.com/me"), "Authorization", Some("Basic")),
        (format!("curl -H 'Proxy-Authorization: Token {proxy}' https://api.example.com/me"), "Proxy-Authorization", Some("Token")),
        (format!("curl -H 'Authorization: {tok}' https://api.example.com/me"), "Authorization", None),
        (
            "curl -H 'Authorization: AWS4-HMAC-SHA256 Credential=AKID/x, Signature=abc' https://api.example.com/me".to_string(),
            "Authorization",
            None,
        ),
    ] {
        let r = curl(&cmd);
        let h = header(&r.requests[0].spec, name).unwrap();
        assert!(h.sensitive, "{cmd}");
        let placeholder = match scheme {
            Some(scheme) => {
                h.value.strip_prefix(&format!("{scheme} ")).map(str::trim_start).unwrap_or_else(|| panic!("{cmd}: {}", h.value))
            }
            None => h.value.as_str(),
        };
        assert!(is_secret_ref(placeholder), "{cmd}: {}", h.value);
        let var = &placeholder[2..placeholder.len() - 2];
        let required = r.report.required_variables.iter().find(|v| v.name == var).unwrap_or_else(|| panic!("{cmd}: {var}"));
        assert!(required.secret, "{cmd}");
        let json = serde_json::to_string(&r.requests).unwrap();
        assert!(!json.contains(&tok) && !json.contains(&basic_cred) && !json.contains(&proxy), "{cmd}");
    }
    // The same credential under different schemes gets different
    // placeholders, so each can be filled in on its own.
    let bearer = curl(&format!("curl -H 'Authorization: Bearer {same}' https://api.example.com/a"));
    let basic = curl(&format!("curl -H 'Authorization: Basic {same}' https://api.example.com/a"));
    let cred = |r: &ImportResult| header(&r.requests[0].spec, "Authorization").unwrap().value.split_once(' ').unwrap().1.to_string();
    assert_ne!(cred(&bearer), cred(&basic));
    // Spacing after the scheme is kept as written.
    let r = curl(&format!("curl -H 'Authorization: Bearer   {same}' https://api.example.com/a"));
    assert!(header(&r.requests[0].spec, "Authorization").unwrap().value.strip_prefix("Bearer   ").is_some_and(is_secret_ref));
    // Only headers: a query parameter named Authorization is redacted whole.
    let r = curl("curl 'https://api.example.com/a?Authorization=Token%20%20abc'");
    assert!(is_secret_ref(&param(&r.requests[0].spec, "Authorization").unwrap().value), "{:?}", r.requests[0].spec.params);
    // Literal text mixed with a reference after the scheme is a literal.
    let r = curl("curl -H 'Authorization: Bearer token{{suffix}}' https://api.example.com/me");
    let v = &header(&r.requests[0].spec, "Authorization").unwrap().value;
    assert!(v.strip_prefix("Bearer ").is_some_and(is_secret_ref), "{v}");
    // A reference after the scheme is not a literal and is kept as written.
    let r = curl("curl -H 'Authorization: Bearer {{token}}' https://api.example.com/me");
    assert_eq!(header(&r.requests[0].spec, "Authorization").unwrap().value, "Bearer {{token}}");
    // With include_credentials the literal is kept exactly.
    let keep = ImportOptions { include_credentials: true, ..opts() };
    let r = import(format!("curl -H 'Authorization: Bearer  {tok}' https://api.example.com/me").as_bytes(), &keep).unwrap();
    assert_eq!(header(&r.requests[0].spec, "Authorization").unwrap().value, format!("Bearer  {tok}"));
}

/// curl follows redirects only with `-L`/`--location`: without it the 3xx is
/// the answer. The import says so explicitly instead of inheriting Anvil's
/// follow-by-default policy (#693).
#[test]
fn without_location_redirects_are_not_followed() {
    for cmd in ["curl https://example.com/old", "curl --max-redirs 3 https://example.com/old"] {
        let r = curl(cmd);
        let redirects = r.requests[0].spec.settings.redirects.expect(cmd);
        assert!(!redirects.follow, "{cmd}");
        assert!(!redirects.forward_credentials_cross_origin, "{cmd}");
    }
    for cmd in ["curl -L https://example.com/old", "curl --location https://example.com/old", "curl -sSL https://example.com/old"] {
        let redirects = curl(cmd).requests[0].spec.settings.redirects.expect(cmd);
        assert!(redirects.follow, "{cmd}");
        assert_eq!(redirects.max, 50, "curl's default limit: {cmd}");
    }
}

fn raw_text(r: &ImportResult) -> &str {
    match &r.requests[0].spec.body {
        Body::Raw { text, .. } => text,
        other => panic!("expected verbatim text, got {other:?}"),
    }
}

/// #787: form data becomes fields only when they are sent as the same bytes;
/// anything else is kept as text, with nothing to report.
#[test]
fn form_data_that_would_be_reencoded_is_kept_as_text() {
    let r = curl("curl -H 'Content-Type: application/x-www-form-urlencoded; charset=iso-8859-1' --data-raw 'word=caf%E9' https://e.test");
    assert_eq!(raw_text(&r), "word=caf%E9");
    assert_eq!(header(&r.requests[0].spec, "Content-Type").unwrap().value, "application/x-www-form-urlencoded; charset=iso-8859-1");
    assert!(codes(&r).is_empty(), "{:?}", codes(&r));
    for data in ["a=b%20c", "a=x@y.example", "a=%7B%7Bid%7D%7D", "a=%c3%a9", "a=b\nc", "a=1&&b=2"] {
        assert_eq!(raw_text(&curl(&format!("curl -d '{data}' https://e.test"))), data);
    }
    for data in ["a=b+c&d=%C3%A9", "a=&b=1%262", "a={{id}}"] {
        let r = curl(&format!("curl -d '{data}' https://e.test"));
        assert!(matches!(r.requests[0].spec.body, Body::FormUrlEncoded { .. }), "{data}: {:?}", r.requests[0].spec.body);
        assert!(codes(&r).is_empty(), "{data}: {:?}", codes(&r));
    }
}

/// A credential in the data keeps the credential policy, which needs fields;
/// what that changes on the wire is reported.
#[test]
fn reencoded_data_beside_a_credential_or_an_encoded_variable_is_reported() {
    let r = curl("curl -d 'user=a@b.example&password=placeholder-secret' https://e.test");
    match &r.requests[0].spec.body {
        Body::FormUrlEncoded { fields } => assert!(is_secret_ref(&fields[1].value) && fields[1].sensitive),
        other => panic!("{other:?}"),
    }
    assert!(has(&r, "curl_data_reencoded"));
    assert!(!serde_json::to_string(&r.requests).unwrap().contains("placeholder-secret"));
    let r = curl("curl -d 'user=ab&password=placeholder-secret' https://e.test");
    assert!(!has(&r, "curl_data_reencoded"));

    // curl encodes the value of $Q, so it must stay a field or a parameter.
    let r = curl("curl --data-urlencode \"q=$Q\" https://e.test");
    assert!(matches!(&r.requests[0].spec.body, Body::FormUrlEncoded { fields } if fields[0].value == "{{Q}}"));
    assert!(!has(&r, "curl_data_reencoded"));
    let r = curl("curl -d 'a=%E9' --data-urlencode \"q=$Q\" https://e.test");
    assert!(matches!(&r.requests[0].spec.body, Body::FormUrlEncoded { fields } if fields[1].value == "{{Q}}"));
    assert!(has(&r, "curl_data_reencoded"));
    let r = curl("curl -G -d 'a=%E9' --data-urlencode \"q=$Q\" https://e.test");
    assert_eq!(param(&r.requests[0].spec, "q").unwrap().value, "{{Q}}");
    assert!(has(&r, "curl_data_reencoded"));

    // -G: a credential is a parameter, never URL text.
    let r = curl("curl -G -d 'a=b+c&token=placeholder-secret' https://e.test/x");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://e.test/x");
    assert!(is_secret_ref(&param(s, "token").unwrap().value));
    assert!(has(&r, "curl_data_reencoded"));
}

#[test]
fn get_data_that_would_be_reencoded_stays_in_the_url() {
    let r = curl("curl -G -d 'a=b+c&f' 'https://e.test/x?z=%E9#top'");
    let q = &r.requests[0];
    assert_eq!(q.spec.url, "https://e.test/x?z=%E9&a=b+c&f");
    assert!(q.spec.params.is_empty() && codes(&r).is_empty(), "{:?}", codes(&r));
    assert_eq!(q.name, "GET /x", "the data is not part of the name");
    // Beside a credential in the URL, which becomes a parameter, the data
    // follows it as parameters: repeated names keep their order.
    for flag in ["", "&flag"] {
        let r = curl(&format!("curl -G -d 'token=&q=a+b' 'https://e.test/x?token=placeholder-secret{flag}'"));
        let s = &r.requests[0].spec;
        assert_eq!(s.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["token", "token", "q"]);
        assert!(is_secret_ref(&s.params[0].value) && s.params[1].value.is_empty() && s.params[2].value == "a b");
        assert!(!s.url.contains("token") && has(&r, "curl_data_reencoded"));
    }
    // curl sends a quote as written; the engine does not.
    let r = curl("curl -G -d 'a=\"b\"' https://e.test/x");
    assert!(has(&r, "curl_query_reencoded"));
}

/// Data an export would extract a field of is never kept as text, by the
/// export's own names, the user's extra ones included.
#[test]
fn data_an_export_would_extract_from_stays_in_fields() {
    let names = ["code", "assertion", "X-Tenant", "%63ode", "{{name}}"];
    let extra = vec!["x-tenant".to_string()];
    let import = |command: String| anvil_import::import_with_redaction_names(command.as_bytes(), &opts(), &extra).unwrap();
    for name in names {
        let data = format!("mail=a@b.example&{name}=value-1");
        let form = import(format!("curl -d '{data}' https://e.test"));
        match &form.requests[0].spec.body {
            Body::FormUrlEncoded { fields } => assert_eq!(fields[1].value, "value-1", "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        assert!(has(&form, "curl_data_reencoded"), "{name}");
        let query = import(format!("curl -G -d '{data}' https://e.test/x"));
        assert_eq!((query.requests[0].spec.url.as_str(), query.requests[0].spec.params.len()), ("https://e.test/x", 2), "{name}");
        assert!(has(&query, "curl_data_reencoded"), "{name}");
    }
    assert_eq!(raw_text(&curl("curl -d 'mail=a@b.example&code=' https://e.test")), "mail=a@b.example&code=", "no value to extract");
    // An escaped reference stays data.
    let r = curl("curl -G -d 'a=%7B%7Bid%7D%7D&code=x' https://e.test/x");
    assert_eq!(param(&r.requests[0].spec, "a").unwrap().value, "%7B%7Bid%7D%7D");
}

/// The options struct is public and built field by field: naming every field
/// must keep compiling, so a new input gets a function of its own
/// (`import_with_redaction_names`), and `import` keeps its meaning.
#[test]
fn import_options_can_be_built_field_by_field() {
    let d = opts();
    let o = ImportOptions {
        mode: d.mode,
        seed: d.seed,
        group_by: d.group_by,
        include_optional: d.include_optional,
        server_index: d.server_index,
        include_credentials: d.include_credentials,
        max_operations: d.max_operations,
        max_bytes: d.max_bytes,
        max_ref_depth: d.max_ref_depth,
        max_nodes: d.max_nodes,
        max_ref_expansions: d.max_ref_expansions,
        max_sample_nodes: d.max_sample_nodes,
        id_namespace: d.id_namespace,
        imported_at: d.imported_at,
        credential_key: d.credential_key,
    };
    let command = b"curl -d 'mail=a@b.example&x-tenant=t1' https://e.test";
    assert_eq!(raw_text(&import(command, &o).unwrap()), "mail=a@b.example&x-tenant=t1");
    let named = anvil_import::import_with_redaction_names(command, &o, &["X-Tenant".to_string()]).unwrap();
    assert!(matches!(named.requests[0].spec.body, Body::FormUrlEncoded { .. }));
}

/// A name is decoded once: `%256Bey` is the field `%6Bey`, not `key`. An
/// escaped reference keeps its spelling and is judged by its decoded name.
#[test]
fn a_data_name_is_decoded_once() {
    for command in ["curl -d", "curl -G -d"] {
        for data in ["%256Bey=blue", "%256Bey=blue&token=placeholder-secret&mail=a%20b@c"] {
            let r = curl(&format!("{command} '{data}' https://e.test/x"));
            let s = &r.requests[0].spec;
            let fields = match &s.body {
                Body::FormUrlEncoded { fields } => fields,
                _ => &s.params,
            };
            assert_eq!(
                (fields[0].name.as_str(), fields[0].value.as_str(), fields[0].sensitive),
                ("%6Bey", "blue", false),
                "{command} {data}"
            );
        }
        let r = curl(&format!("{command} '%7B%7Bapi_key%7D%7D=placeholder-secret' https://e.test/x"));
        let text = serde_json::to_string(&r.requests).unwrap();
        assert!(text.contains("%7B%7Bapi_key%7D%7D") && !text.contains("placeholder-secret"), "{command}: {text}");
    }
}

/// The URL's own query is read with a `+` as a plus throughout, and a
/// parameter taken out of it is not left in it too.
#[test]
fn a_plus_as_a_url_credential_is_taken_out_once() {
    let r = curl("curl -G -d 'q=a+b' 'https://e.test/x?flag&token=+'");
    let s = &r.requests[0].spec;
    assert_eq!(s.url, "https://e.test/x?flag");
    assert_eq!(s.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["token", "q"]);
    assert_eq!(s.params[1].value, "a b");
}

/// Shell escapes write bytes: UTF-8 in pieces is text, and bytes that are not
/// UTF-8 cannot be imported, which is reported.
#[test]
fn ansi_c_escapes_write_bytes() {
    let r = curl(r"curl -H 'Content-Type: text/plain' -d $'caf\xc3\xa9 \101\a' https://e.test");
    assert_eq!(raw_text(&r), "caf\u{e9} A\u{7}");
    assert!(!has(&r, "curl_not_utf8"));
    for escape in [r"\xe9", r"\351", r"\ud83d"] {
        let r = curl(&format!("curl -d $'word={escape}' https://e.test"));
        assert!(has_at(&r, "curl_not_utf8", "/args/2"), "{escape}: {:?}", codes(&r));
    }
}

#[test]
fn form_values_and_attributes_follow_curl() {
    let r = curl(r#"curl -F 'a="@x;y" ; type=text/plain; charset=utf-8;filename="b;c"' -F 'n=(' -F 'k= v ' https://e.test"#);
    match &r.requests[0].spec.body {
        Body::Multipart { parts } => {
            assert_eq!(parts.len(), 2);
            assert!(parts[0].enabled && matches!(&parts[0].content, MultipartContent::Text { value } if value == "@x;y"));
            assert_eq!(parts[0].content_type.as_deref(), Some("text/plain; charset=utf-8"));
            assert!(matches!(&parts[1].content, MultipartContent::Text { value } if value == "v"));
        }
        other => panic!("{other:?}"),
    }
    assert!(r.report.external_refs.is_empty());
    assert!(r.report.warnings.iter().any(|w| w.code == "curl_form"), "the file name is reported");
    assert!(r.report.unsupported.iter().any(|w| w.code == "curl_form"), "the nested form is reported");
}

/// #788: HTTP/1.0 is not sent, so the preview says so; the last version
/// option wins, as in curl.
#[test]
fn http10_is_reported_as_sent_with_http11() {
    for cmd in ["curl --http1.0 -I http://e.test", "curl -0 -I http://e.test", "curl --http1.1 --http1.0 http://e.test"] {
        let r = curl(cmd);
        assert_eq!(r.requests[0].spec.settings.http_version, Some(HttpVersionPolicy::Http1Only), "{cmd}");
        assert!(has(&r, "curl_http10_sent_as_http11"), "{cmd}");
        assert!(!has(&r, "curl_option"), "{cmd}");
    }
    for cmd in ["curl --http1.1 http://e.test", "curl --http1.0 --http2 http://e.test"] {
        assert!(!has(&curl(cmd), "curl_http10_sent_as_http11"), "{cmd}");
    }
}

/// Data with more fields than the node budget allows is not imported, in the
/// body or the query, and the method stays the one curl uses.
#[test]
fn oversized_form_data_is_not_imported() {
    let o = ImportOptions { max_nodes: 60, ..opts() };
    let data = format!("{}code=tok-SENSITIVE", "a&".repeat(40));
    for (command, method) in [("curl -d", "POST"), ("curl -G -d", "GET")] {
        let r = import(format!("{command} '{data}' https://e.test/x").as_bytes(), &o).unwrap();
        let s = &r.requests[0].spec;
        assert_eq!((s.method.as_str(), &s.body, s.params.len(), s.url.as_str()), (method, &Body::None, 0, "https://e.test/x"));
        assert!(has(&r, "form_field_limit") && !has(&r, "curl_data_reencoded"), "{command}: {:?}", codes(&r));
        assert!(!serde_json::to_string(&(&r.requests, &r.report)).unwrap().contains("tok-SENSITIVE"), "{command}");
    }
    let r = curl("curl -d 'opaque-secret&password=value' https://e.test");
    assert!(has(&r, "body_not_scanned") && has(&r, "curl_data_reencoded"), "{:?}", codes(&r));
}
