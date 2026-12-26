//! An imported cURL command puts its data on the wire as written (#787), as
//! does the form text of the other importers (at the end), and
//! says so when it cannot (#788). Real loopback sockets, no mocks. The
//! expected bytes follow curl 8.7.1, observed on loopback for the joining,
//! encoding, `-G` and `-F` rules, with one difference: curl lowercases the
//! hex digits of escapes in `-G` data (`caf%E9` arrives as `caf%e9`), while
//! Anvil sends them as the command has them. Both spell the same byte.

use anvil_engine::{Engine, ExecutionContext};
use anvil_import::{ImportOptions, ImportResult, import};
use anvil_transport::recorder::EventCtx;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// One request as it arrived.
struct Wire {
    line: String,
    content_type: Option<String>,
    body: Vec<u8>,
}

async fn receive(listener: tokio::net::TcpListener) -> Wire {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0, "the connection closed inside the request head");
        bytes.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8(bytes[..head_end].to_vec()).unwrap();
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
    };
    let length = header("content-length").map_or(0, |v| v.parse::<usize>().unwrap());
    while bytes.len() < head_end + length {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0, "the connection closed inside the request body");
        bytes.extend_from_slice(&buf[..n]);
    }
    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    Wire { line: head.lines().next().unwrap().to_string(), content_type: header("content-type"), body: bytes[head_end..].to_vec() }
}

/// Import `curl <args>` with `URL` standing for a loopback server's
/// `/wire`, send it, and return what arrived.
async fn replay(args: &str) -> (ImportResult, Wire) {
    replay_with(args, &ImportOptions::default()).await
}

async fn replay_with(args: &str, options: &ImportOptions) -> (ImportResult, Wire) {
    replay_source(|url| format!("curl {}", args.replace("URL", url)), options).await
}

/// Import the source that `source` writes for a loopback URL, send its first
/// request, and return what arrived.
async fn replay_source(source: impl Fn(&str) -> String, options: &ImportOptions) -> (ImportResult, Wire) {
    anvil_transport::init();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/wire", listener.local_addr().unwrap());
    let source = source(&url);
    let imported = import(source.as_bytes(), options).unwrap();
    let context = ExecutionContext::standalone(imported.requests[0].spec.clone());
    let engine = Engine::new();
    let exchange = async { tokio::join!(engine.execute(&context, EventCtx::none(), CancellationToken::new()), receive(listener)) };
    let (sent, wire) = tokio::time::timeout(std::time::Duration::from_secs(20), exchange).await.expect("the request arrives");
    assert!(sent.record.attempts[0].failure.is_none(), "{source}: {:?}", sent.record.attempts[0].failure);
    (imported, wire)
}

const FORM: &str = "application/x-www-form-urlencoded";
/// Insomnia sends a form's text only for a type that is not exactly [`FORM`],
/// and its parameter list only for that one.
const INSOMNIA_TEXT_FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";

#[tokio::test]
async fn literal_data_arrives_byte_for_byte() {
    for (args, content_type, body) in [
        // The report's case, and its ASCII control.
        (
            "-H 'Content-Type: application/x-www-form-urlencoded; charset=iso-8859-1' --data-raw 'word=caf%E9' URL",
            "application/x-www-form-urlencoded; charset=iso-8859-1",
            "word=caf%E9",
        ),
        (
            "-H 'Content-Type: application/x-www-form-urlencoded; charset=iso-8859-1' --data-raw 'word=cafe' URL",
            "application/x-www-form-urlencoded; charset=iso-8859-1",
            "word=cafe",
        ),
        ("-d 'mail=a@b.example&t=10:30&s=a%20b&l=%c3%a9' URL", FORM, "mail=a@b.example&t=10:30&s=a%20b&l=%c3%a9"),
        ("--data 'a=b c&d=é' URL", FORM, "a=b c&d=é"),
        ("--data-ascii 'a=b+c' URL", FORM, "a=b+c"),
        ("--data-binary $'a=1\\r\\n' URL", FORM, "a=1\r\n"),
        ("--data-raw '@x' URL", FORM, "@x"),
        ("-d 'q=%7B%7Bid%7D%7D' URL", FORM, "q=%7B%7Bid%7D%7D"),
        // curl encodes --data-urlencode content, not its name; an '=' wins
        // over an '@'.
        ("--data-urlencode 'q=a b~*é&(x)' URL", FORM, "q=a+b~%2A%C3%A9%26%28x%29"),
        ("--data-urlencode 'a@b=c d' URL", FORM, "a@b=c+d"),
        ("--data-urlencode 'a%20b=c' URL", FORM, "a%20b=c"),
        ("--data-urlencode '=c d' --data-urlencode 'x y' URL", FORM, "c+d&x+y"),
        // How several options are joined.
        ("-d '' -d b URL", FORM, "b"),
        ("-d a -d '' URL", FORM, "a&"),
        ("-H 'Content-Type: text/plain' -d a -d b --json c -d d URL", "text/plain", "a&bc&d"),
        ("--json '{\"a\": 1.0}' URL", "application/json", "{\"a\": 1.0}"),
        ("--data-raw 'x=%E9' --data-urlencode 'y=1 2' -d z=3 URL", FORM, "x=%E9&y=1+2&z=3"),
        // Bytes written by shell escapes.
        ("-d $'a=\\xc3\\xa9\\101' URL", FORM, "a=éA"),
    ] {
        let (_, wire) = replay(args).await;
        assert_eq!(wire.line, "POST /wire HTTP/1.1", "{args}");
        assert_eq!(wire.content_type.as_deref(), Some(content_type), "{args}");
        assert_eq!(String::from_utf8_lossy(&wire.body), body, "{args}");
    }
}

#[tokio::test]
async fn get_data_arrives_as_written_in_the_query() {
    for (args, target) in [
        ("-G -d a=1 -d b=2 URL", "/wire?a=1&b=2"),
        ("-G -d 'word=caf%E9' URL", "/wire?word=caf%E9"),
        ("-G -d 'a=b+c&f' -d \"x='\" --data-urlencode 'q=a b' 'URL?z=1#frag'", "/wire?z=1&a=b+c&f&x='&q=a+b"),
        ("-G -d 'a=1&b' 'URL?x=%2f&'", "/wire?x=%2f&a=1&b"),
        ("-G -d 'a=b#c' URL", "/wire?a=b"),
        ("-G -d '' URL", "/wire"),
    ] {
        let (_, wire) = replay(args).await;
        assert_eq!(wire.line, format!("GET {target} HTTP/1.1"), "{args}");
        assert!(wire.body.is_empty(), "{args}");
    }
}

/// A credential in the URL's query becomes a parameter, which is sent after
/// the URL's text. The data then follows it as parameters, so repeated names
/// arrive in curl's order; the changed encoding is reported.
#[tokio::test]
async fn repeated_names_keep_their_order_beside_a_credential_in_the_url() {
    let keep = ImportOptions { include_credentials: true, ..ImportOptions::default() };
    for (args, target) in [
        ("-G -d 'token=&q=a+b' 'URL?token=value'", "/wire?token=value&token=&q=a%20b"),
        ("-G -d 'token=&q=a+b' 'URL?flag&token=value'", "/wire?flag&token=value&token=&q=a%20b"),
        ("-G -d 'z=2&z=a+b' 'URL?z=1&code=x&flag'", "/wire?z=1&code=x&flag&z=2&z=a%20b"),
    ] {
        let (imported, wire) = replay_with(args, &keep).await;
        assert_eq!(wire.line, format!("GET {target} HTTP/1.1"), "{args}");
        assert!(imported.report.warnings.iter().any(|w| w.code == "curl_data_reencoded"), "{args}");
    }
}

#[tokio::test]
async fn form_parts_arrive_as_curl_sends_them() {
    let (_, wire) = replay(
        "-F 'a= x ;type=text/plain;charset=utf-8' -F 'b=\"p;q\\\"r\" ;type=text/html' -F 'c=caf%E9 é+&' --form-string 'd= x;type=a/b ' URL",
    )
    .await;
    let content_type = wire.content_type.unwrap();
    let boundary = content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
    let expected = [
        "name=\"a\"\r\nContent-Type: text/plain;charset=utf-8\r\n\r\nx",
        "name=\"b\"\r\nContent-Type: text/html\r\n\r\np;q\"r",
        "name=\"c\"\r\n\r\ncaf%E9 é+&",
        "name=\"d\"\r\n\r\n x;type=a/b ",
    ]
    .map(|part| format!("--{boundary}\r\nContent-Disposition: form-data; {part}\r\n"))
    .concat();
    assert_eq!(String::from_utf8(wire.body).unwrap(), format!("{expected}--{boundary}--\r\n"));
}

/// Anvil cannot send HTTP/1.0, so the import says what is sent instead.
#[tokio::test]
async fn http10_is_sent_as_http11_and_reported() {
    for (args, reported) in [("--http1.0 -I URL", true), ("--http1.1 -I URL", false)] {
        let (imported, wire) = replay(args).await;
        assert_eq!(wire.line, "HEAD /wire HTTP/1.1", "{args}");
        assert_eq!(imported.report.warnings.iter().any(|w| w.code == "curl_http10_sent_as_http11"), reported, "{args}");
    }
}

/// A document of each other importer whose request posts the form text `text`
/// to `url`, and its `Content-Type`.
fn form_documents(url: &str, text: &str) -> [(&'static str, String); 3] {
    use serde_json::json;
    let har = json!({ "log": { "version": "1.2", "entries": [{ "request": {
        "method": "POST", "url": url, "headers": [{ "name": "Content-Type", "value": FORM }], "postData": { "mimeType": FORM, "text": text }
    } }] } });
    let postman = json!({
        "info": { "name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
        "item": [{ "name": "r", "request": {
            "method": "POST", "url": url, "header": [{ "key": "Content-Type", "value": FORM }], "body": { "mode": "raw", "raw": text }
        } }]
    });
    let insomnia = json!({ "_type": "export", "__export_format": 4, "resources": [
        { "_id": "wrk_1", "_type": "workspace", "parentId": null, "name": "W", "scope": "collection" },
        { "_id": "req_1", "_type": "request", "parentId": "wrk_1", "name": "R", "method": "POST", "url": url,
          "headers": [{ "name": "Content-Type", "value": INSOMNIA_TEXT_FORM }],
          "body": { "mimeType": INSOMNIA_TEXT_FORM, "text": text } }
    ] });
    [(FORM, har.to_string()), (FORM, postman.to_string()), (INSOMNIA_TEXT_FORM, insomnia.to_string())]
}

#[tokio::test]
async fn form_text_of_the_other_importers_arrives_byte_for_byte() {
    for text in [
        "a=b+c&d=e%20f",
        "l=%c3%a9&u=%C3%A9&m=a@b.example",
        "=v&a=&a=1&b=2&a=3",
        "x=1&flag&&y=",
        "word=caf%E9",
        "q=%7B%7Bid%7D%7D",
        "a=1&\r\nb=2",
    ] {
        for n in 0..3 {
            let (_, wire) = replay_source(|url| form_documents(url, text)[n].1.clone(), &ImportOptions::default()).await;
            assert_eq!(String::from_utf8_lossy(&wire.body), text, "importer {n}");
            assert_eq!(wire.content_type.as_deref(), Some(form_documents("", text)[n].0), "importer {n}: {text}");
        }
    }
}

/// Insomnia's sender encodes the list with `URLSearchParams` and skips no
/// enabled entry.
#[tokio::test]
async fn insomnia_form_parameters_arrive_as_insomnia_sends_them() {
    let source = |url: &str| {
        serde_json::json!({ "_type": "export", "__export_format": 4, "resources": [
            { "_id": "wrk_1", "_type": "workspace", "parentId": null, "name": "W", "scope": "collection" },
            { "_id": "req_1", "_type": "request", "parentId": "wrk_1", "name": "R", "method": "POST", "url": url,
              "body": { "mimeType": FORM, "params": [
                { "name": "a b", "value": "x+y%20~*" }, { "name": "", "value": "" }, { "name": "off", "value": "1", "disabled": true },
                { "name": "", "value": "v" }, { "name": "a b", "value": "" }
              ] } }
        ] })
        .to_string()
    };
    let (_, wire) = replay_source(source, &ImportOptions::default()).await;
    assert_eq!(String::from_utf8_lossy(&wire.body), "a+b=x%2By%2520%7E*&=&=v&a+b=");
}
