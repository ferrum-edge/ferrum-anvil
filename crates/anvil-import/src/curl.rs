//! cURL command lines (bash/zsh quoting).
//!
//! Supported: `-X`, `-H`, `-d`/`--data`/`--data-ascii`/`--data-raw`/
//! `--data-binary`/`--data-urlencode`/`--json`, `-F`/`--form`/
//! `--form-string`, `-G`, `-u`, `-A`, `-e`, `-b`, `-I`, `-L`,
//! `--max-redirs`, `--compressed`, `--oauth2-bearer`, HTTP-version flags,
//! `--connect-timeout`, `-m`, `--url`. `--http1.0` is sent as HTTP/1.1 and
//! reported. Literal data is imported so that the engine sends curl's own
//! bytes; what cannot be is reported. `-k`/`--insecure` is reported and
//! never applied (imports never weaken TLS). File references (`@file`,
//! `-T`, `<file`) are reported, never read. Shell `$VAR` references become
//! `{{VAR}}` placeholders.

use crate::builder::Builder;
use crate::common::{
    auth_credential, body_from_text, dedupe_content_type, encodes_back, engine_form_encode, engine_query_encode, form_decode,
    map_literal_text, maybe_redact, query_decode, redact_raw_query, same_references, split_query, strip_fragment,
};
use crate::report::Message;
use crate::util::is_json_media;
use crate::{Dialect, ImportError};
use anvil_domain::auth::AuthConfig;
use anvil_domain::request::{Body, KeyValue, MultipartContent, MultipartPart, RequestSpec, SoapVersion};
use anvil_domain::settings::{HttpVersionPolicy, RedirectPolicy, SettingsOverrides, TimeoutOverrides};

const MAX_ARGS: usize = 10_000;

/// A shell word plus whether it contained an unexpanded `$VAR` reference.
#[derive(Debug, Clone, PartialEq)]
struct Word {
    text: String,
    vars: Vec<String>,
    /// A `$'…'` string of the word holds bytes that are not UTF-8, replaced
    /// by U+FFFD in `text`.
    lossy: bool,
}

/// Tokenize one command line with POSIX shell quoting rules: single quotes,
/// double quotes (with `\` escapes), `$'…'` ANSI-C strings, backslash
/// escapes and line continuations. Parsing stops at the first unquoted
/// control operator (`|`, `;`, `&`, `>`, `<`) — the rest is returned.
fn tokenize(input: &str) -> Result<(Vec<Word>, Option<String>), String> {
    let chars: Vec<char> = input.chars().collect();
    let mut words = vec![];
    let mut cur = String::new();
    let mut vars = vec![];
    let mut lossy = false;
    let mut in_word = false;
    let mut i = 0;
    let push = |cur: &mut String, vars: &mut Vec<String>, lossy: &mut bool, in_word: &mut bool, words: &mut Vec<Word>| {
        if *in_word {
            words.push(Word { text: std::mem::take(cur), vars: std::mem::take(vars), lossy: std::mem::take(lossy) });
            *in_word = false;
        }
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if i + 1 < chars.len() && (chars[i + 1] == '\n' || (chars[i + 1] == '\r' && chars.get(i + 2) == Some(&'\n'))) => {
                i += if chars[i + 1] == '\r' { 3 } else { 2 };
            }
            '\\' if i + 1 < chars.len() => {
                cur.push(chars[i + 1]);
                in_word = true;
                i += 2;
            }
            ' ' | '\t' | '\n' | '\r' => {
                push(&mut cur, &mut vars, &mut lossy, &mut in_word, &mut words);
                i += 1;
            }
            '#' if !in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\'' => {
                in_word = true;
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err("unterminated single quote".into());
                }
                cur.extend(&chars[start..i]);
                i += 1;
            }
            '$' if chars.get(i + 1) == Some(&'\'') => {
                in_word = true;
                i += 2;
                // The escapes write bytes, which need not be UTF-8.
                let mut bytes: Vec<u8> = vec![];
                loop {
                    let Some(&ch) = chars.get(i) else { return Err("unterminated $'…' string".into()) };
                    i += 1;
                    match ch {
                        '\'' => break,
                        '\\' => {
                            let Some(&e) = chars.get(i) else { return Err("unterminated $'…' string".into()) };
                            i += 1;
                            match e {
                                'n' => bytes.push(b'\n'),
                                't' => bytes.push(b'\t'),
                                'r' => bytes.push(b'\r'),
                                'a' => bytes.push(0x07),
                                'b' => bytes.push(0x08),
                                'v' => bytes.push(0x0b),
                                'f' => bytes.push(0x0c),
                                'e' | 'E' => bytes.push(0x1b),
                                '0'..='7' => {
                                    let octal: String = chars[i - 1..].iter().take(3).take_while(|c| ('0'..='7').contains(*c)).collect();
                                    i += octal.len() - 1;
                                    // Three octal digits keep their low byte, as in the shell.
                                    bytes.push((u32::from_str_radix(&octal, 8).unwrap_or(0) & 0xff) as u8);
                                }
                                'x' => {
                                    let hex: String = chars[i..].iter().take(2).take_while(|c| c.is_ascii_hexdigit()).collect();
                                    i += hex.len();
                                    match u8::from_str_radix(&hex, 16) {
                                        Ok(byte) => bytes.push(byte),
                                        Err(_) => bytes.extend_from_slice(b"\\x"),
                                    }
                                }
                                'u' | 'U' => {
                                    let max = if e == 'u' { 4 } else { 8 };
                                    let hex: String = chars[i..].iter().take(max).take_while(|c| c.is_ascii_hexdigit()).collect();
                                    i += hex.len();
                                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                        match char::from_u32(code) {
                                            Some(ch) => push_utf8(&mut bytes, ch),
                                            // A surrogate, say: no UTF-8 text holds it.
                                            None => bytes.push(0xff),
                                        }
                                    }
                                }
                                '\\' | '\'' | '"' | '?' => push_utf8(&mut bytes, e),
                                // Not an escape: the shell keeps the backslash.
                                other => {
                                    bytes.push(b'\\');
                                    push_utf8(&mut bytes, other);
                                }
                            }
                        }
                        other => push_utf8(&mut bytes, other),
                    }
                }
                match String::from_utf8(bytes) {
                    Ok(text) => cur.push_str(&text),
                    Err(e) => {
                        lossy = true;
                        cur.push_str(&String::from_utf8_lossy(e.as_bytes()));
                    }
                }
            }
            '"' => {
                in_word = true;
                i += 1;
                loop {
                    let Some(&ch) = chars.get(i) else { return Err("unterminated double quote".into()) };
                    i += 1;
                    match ch {
                        '"' => break,
                        '\\' => match chars.get(i) {
                            Some(&e @ ('$' | '`' | '"' | '\\')) => {
                                cur.push(e);
                                i += 1;
                            }
                            Some('\n') => i += 1,
                            _ => cur.push('\\'),
                        },
                        '$' => i = read_var(&chars, i, &mut cur, &mut vars),
                        other => cur.push(other),
                    }
                }
            }
            '$' => {
                in_word = true;
                i = read_var(&chars, i + 1, &mut cur, &mut vars);
            }
            '|' | ';' | '&' | '>' | '<' => {
                push(&mut cur, &mut vars, &mut lossy, &mut in_word, &mut words);
                let rest: String = chars[i..].iter().collect();
                return Ok((words, Some(rest)));
            }
            other => {
                cur.push(other);
                in_word = true;
                i += 1;
            }
        }
        if words.len() > MAX_ARGS {
            return Err(format!("more than {MAX_ARGS} arguments"));
        }
    }
    push(&mut cur, &mut vars, &mut lossy, &mut in_word, &mut words);
    Ok((words, None))
}

fn push_utf8(bytes: &mut Vec<u8>, ch: char) {
    bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
}

/// `$NAME` / `${NAME}` after the `$` at `i`: emit a `{{NAME}}` placeholder.
fn read_var(chars: &[char], mut i: usize, cur: &mut String, vars: &mut Vec<String>) -> usize {
    let braced = chars.get(i) == Some(&'{');
    if braced {
        i += 1;
    }
    let start = i;
    while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
        i += 1;
    }
    let name: String = chars[start..i].iter().collect();
    if braced {
        // Skip modifiers such as ${VAR:-default} up to the closing brace.
        while i < chars.len() && chars[i] != '}' {
            i += 1;
        }
        i += 1;
    }
    if name.is_empty() {
        cur.push('$');
    } else {
        cur.push_str(&format!("{{{{{name}}}}}"));
        vars.push(name);
    }
    i
}

/// One data option's contribution to the request data, as curl sends it.
struct Data {
    text: String,
    /// `--json`: appended without the `&` that separates other data.
    json: bool,
    /// `--data-urlencode`: curl percent-encodes the content.
    encoded: bool,
}

impl Data {
    fn literal(text: String) -> Self {
        Data { text, json: false, encoded: false }
    }

    /// Whether this is `--data-urlencode` content with a `{{reference}}`,
    /// whose value curl would encode too.
    fn encodes_a_reference(&self) -> bool {
        self.encoded && self.text.contains("{{")
    }
}

/// The data as curl puts it together: each option's text after a `&`, except
/// `--json` data, which follows directly, and data before which nothing was
/// given.
fn join_data(data: &[Data]) -> String {
    let mut out = String::new();
    for d in data {
        if !out.is_empty() && !d.json {
            out.push('&');
        }
        out.push_str(&d.text);
    }
    out
}

pub(crate) fn import(text: &str, b: &mut Builder) -> Result<(), ImportError> {
    let t = text.trim_start();
    let t = t.strip_prefix("$ ").unwrap_or(t);
    let (words, rest) = tokenize(t).map_err(|m| ImportError::Syntax { syntax: "shell".into(), message: m, line: None, column: None })?;
    if let Some(r) = rest {
        let r = r.trim();
        if !r.is_empty() {
            b.report.unsupported(
                "shell_pipeline",
                "/args",
                // The ignored text is not echoed: it may hold credentials.
                "only the first command is imported; the rest of the line is ignored",
            );
        }
    }
    if words.is_empty() || !(words[0].text == "curl" || words[0].text.ends_with("/curl") || words[0].text == "curl.exe") {
        return Err(ImportError::Invalid {
            dialect: Dialect::Curl,
            pointer: "/args/0".into(),
            message: "the command does not start with curl".into(),
        });
    }
    b.workspace.name = "cURL import".into();
    b.workspace.auth = AuthConfig::None;
    for (n, w) in words.iter().enumerate() {
        if w.lossy {
            b.report.warn(
                "curl_not_utf8",
                &format!("/args/{n}"),
                "a $'…' string holds bytes that are not UTF-8, which cannot be imported; they were replaced by U+FFFD: edit it before sending",
            );
        }
        // References written with shell quoting (`'{{a'"b}}"`) are reserved
        // by the word they make.
        crate::common::reserve_string_references(b, &w.text);
        for v in &w.vars {
            // `$NAME` becomes `{{NAME}}`: no placeholder may take that name.
            b.env_names.reserve(v);
            b.report.require_var(v, crate::util::is_credential_name(v), "shell variable in the cURL command", "/args");
        }
    }

    let mut method: Option<String> = None;
    let mut urls: Vec<(String, String)> = vec![];
    let mut headers: Vec<KeyValue> = vec![];
    let mut data: Vec<Data> = vec![];
    // Data read from a file is not imported, but curl still sends it, by
    // POST unless `-G` or `-I` is given.
    let mut file_data = false;
    let mut form: Vec<MultipartPart> = vec![];
    let mut get = false;
    let mut head = false;
    let mut json = false;
    let mut auth = AuthConfig::Inherit;
    let mut settings = SettingsOverrides::default();
    let mut follow = false;
    let mut max_redirs: Option<u8> = None;
    // Where `--http1.0` was given, unless a later version option replaced it.
    let mut http10: Option<String> = None;

    let args = expand_clusters(words.iter().map(|w| w.text.clone()).collect()).map_err(|m| ImportError::Syntax {
        syntax: "shell".into(),
        message: m,
        line: None,
        column: None,
    })?;
    let mut i = 1;
    let mut end_of_options = false;
    while i < args.len() {
        let at = format!("/args/{}", args[i].1);
        let a = args[i].0.clone();
        if end_of_options {
            urls.push((a, at));
            i += 1;
            continue;
        }
        if a == "--" {
            end_of_options = true;
            i += 1;
            continue;
        }
        let (opt, mut inline_value) = match a.split_once('=') {
            Some((flag, val)) if LONG_WITH_VALUE.contains(&flag) || IGNORED_LONG_WITH_VALUE.contains(&flag) => {
                (flag.to_string(), Some(val.to_string()))
            }
            _ => (a.clone(), None),
        };
        let mut value = |i: &mut usize| -> Option<String> {
            if let Some(v) = inline_value.take() {
                return Some(v);
            }
            *i += 1;
            args.get(*i).map(|x| x.0.clone())
        };
        match opt.as_str() {
            "-X" | "--request" => method = value(&mut i).map(|m| m.to_ascii_uppercase()),
            "-H" | "--header" => {
                if let Some(h) = value(&mut i) {
                    if let Some(file) = h.strip_prefix('@') {
                        b.report.external_ref(file, &at);
                        b.report.unsupported("curl_header_file", &at, "headers read from a file are not imported");
                    } else if let Some((k, v)) = h.split_once(':') {
                        let k = k.trim().to_string();
                        let v = v.trim().to_string();
                        if v.is_empty() {
                            b.report.warn("curl_header_removal", &at, "an empty `-H \"Name:\"` removes a default curl header; not represented");
                        } else {
                            let (value, sensitive) = maybe_redact(b, &k, &v, &at, "header");
                            headers.push(KeyValue { name: k, value, enabled: true, description: String::new(), sensitive });
                        }
                    } else if let Some(k) = h.strip_suffix(';') {
                        headers.push(KeyValue::new(k.trim(), ""));
                    }
                }
            }
            "-d" | "--data" | "--data-ascii" | "--data-binary" => {
                if let Some(d) = value(&mut i) {
                    if let Some(file) = d.strip_prefix('@') {
                        file_data = true;
                        b.report.external_ref(file, &at);
                        b.report.unsupported("curl_data_file", &at, "request data read from a file is not imported; paste the content into the body");
                    } else {
                        // cURL strips CR/LF only from data it reads from a
                        // file; a literal argument is sent byte for byte.
                        data.push(Data::literal(d));
                    }
                }
            }
            "--data-raw" => {
                if let Some(d) = value(&mut i) {
                    data.push(Data::literal(d));
                }
            }
            "--json" => {
                json = true;
                if let Some(d) = value(&mut i) {
                    if let Some(file) = d.strip_prefix('@') {
                        file_data = true;
                        b.report.external_ref(file, &at);
                        b.report.unsupported("curl_data_file", &at, "request data read from a file is not imported");
                    } else {
                        data.push(Data { text: d, json: true, encoded: false });
                    }
                }
            }
            "--data-urlencode" => {
                if let Some(d) = value(&mut i) {
                    // An `=` anywhere wins over an `@`: `a@b=c` is the name
                    // `a@b`, not a file.
                    if d.contains('@') && !d.contains('=') {
                        file_data = true;
                        b.report.external_ref(d.split_once('@').map(|x| x.1).unwrap_or(""), &at);
                        b.report.unsupported("curl_data_file", &at, "URL-encoded data read from a file is not imported");
                    } else {
                        data.push(Data { text: urlencode_arg(&d), json: false, encoded: true });
                    }
                }
            }
            "-F" | "--form" | "--form-string" => {
                if let Some(f) = value(&mut i) {
                    let Some((name, val)) = f.split_once('=') else {
                        b.report.warn("curl_form", &at, "a form field has no '='; skipped");
                        i += 1;
                        continue;
                    };
                    if opt == "--form-string" {
                        // Everything after the first '=' is the literal value:
                        // no `@`/`<` file reads and no `;type=` metadata.
                        let (value, _) = maybe_redact(b, name, val, &at, "form field");
                        form.push(MultipartPart {
                            name: name.into(),
                            enabled: true,
                            content: MultipartContent::Text { value },
                            content_type: None,
                        });
                        i += 1;
                        continue;
                    }
                    if val.starts_with('(') || (name.is_empty() && val == ")") {
                        b.report.unsupported("curl_form", &at, "a nested multipart form (`=(` … `=)`) is not imported");
                        i += 1;
                        continue;
                    }
                    // Only an unquoted `@` or `<` right after the `=` reads a file.
                    let file = val.starts_with(['@', '<']);
                    let (content, attributes) = if file {
                        let end = val.find(';').unwrap_or(val.len());
                        (val[..end].to_string(), &val[end..])
                    } else {
                        form_word(val)
                    };
                    let (ctype, ignored) = form_attributes(attributes);
                    if ignored {
                        b.report.warn(
                            "curl_form",
                            &at,
                            "a form field has attributes other than `type=` (a file name, headers, an encoder or an unknown one); they are not imported",
                        );
                    }
                    if file {
                        b.report.external_ref(&content[1..], &at);
                        b.report.warn("file_part_requires_attachment", &at, "a form part reads a file: attach it before sending (imported disabled)");
                        form.push(MultipartPart { name: name.into(), enabled: false, content: MultipartContent::Text { value: String::new() }, content_type: ctype });
                    } else {
                        let (value, _) = maybe_redact(b, name, &content, &at, "form field");
                        form.push(MultipartPart { name: name.into(), enabled: true, content: MultipartContent::Text { value }, content_type: ctype });
                    }
                }
            }
            "-G" | "--get" => get = true,
            "-I" | "--head" => head = true,
            "-u" | "--user" => {
                if let Some(u) = value(&mut i) {
                    let (user, pass) = match u.split_once(':') {
                        Some((a, p)) => (a.to_string(), p.to_string()),
                        None => (u.clone(), String::new()),
                    };
                    let pw = auth_credential(b, &pass, "password", &at, "Basic auth password");
                    auth = AuthConfig::Basic { username: user, password: pw };
                }
            }
            "--oauth2-bearer" => {
                if let Some(t) = value(&mut i) {
                    auth = AuthConfig::Bearer { token: auth_credential(b, &t, "token", &at, "bearer token"), prefix: "Bearer".into() };
                }
            }
            "--digest" | "--ntlm" | "--negotiate" | "--anyauth" | "--aws-sigv4" => {
                if opt == "--aws-sigv4" {
                    value(&mut i);
                }
                let word = option_word(&opt, &["--digest", "--ntlm", "--negotiate", "--anyauth", "--aws-sigv4"]);
                b.report.unsupported(
                    "curl_auth_scheme",
                    &at,
                    Message::new("`").text(word).text("` authentication is not supported; imported without it"),
                );
            }
            "--basic" => {}
            "-A" | "--user-agent" => {
                if let Some(v) = value(&mut i) {
                    headers.push(KeyValue::new("User-Agent", v));
                }
            }
            "-e" | "--referer" => {
                if let Some(v) = value(&mut i) {
                    headers.push(KeyValue::new("Referer", v));
                }
            }
            "-b" | "--cookie" => {
                if let Some(v) = value(&mut i) {
                    if v.contains('=') {
                        let (value, sensitive) = maybe_redact(b, "Cookie", &v, &at, "header");
                        headers.push(KeyValue { name: "Cookie".into(), value, enabled: true, description: String::new(), sensitive });
                    } else {
                        b.report.external_ref(&v, &at);
                        b.report.unsupported("curl_cookie_file", &at, "cookies read from a cookie jar file are not imported");
                    }
                }
            }
            "-k" | "--insecure" | "--proxy-insecure" => b.report.inactive(
                &at,
                "tls.verify",
                "false",
                "TLS certificate verification bypass is never imported as an active setting; use an explicit TLS profile if you really need it",
            ),
            "-L" | "--location" => follow = true,
            "--location-trusted" => {
                follow = true;
                b.report.inactive(
                    &at,
                    "redirects.forward_credentials_cross_origin",
                    "true",
                    "forwarding credentials to other hosts on redirect is never imported as an active setting",
                );
            }
            "--max-redirs" => {
                let limit = value(&mut i).and_then(|v| v.parse::<i64>().ok());
                // curl reads -1 as unlimited: the most a redirect policy follows.
                if limit.is_some_and(|v| v < 0) {
                    b.report.warn("curl_unlimited_redirects", &at, "curl follows any number of redirects; imported as the most Anvil follows, 255");
                }
                max_redirs = limit.map(|v| if v < 0 { u8::MAX } else { v.min(255) as u8 });
            }
            "--compressed" => settings.decompress = Some(true),
            // Anvil has no HTTP/1.0 client: the substitution is reported.
            "--http1.0" | "-0" => {
                settings.http_version = Some(HttpVersionPolicy::Http1Only);
                http10 = Some(at.clone());
            }
            "--http1.1" => settings.http_version = Some(HttpVersionPolicy::Http1Only),
            "--http2" => settings.http_version = Some(HttpVersionPolicy::Auto),
            "--http2-prior-knowledge" => settings.http_version = Some(HttpVersionPolicy::H2c),
            "--http3" => settings.http_version = Some(HttpVersionPolicy::Http3WithFallback),
            "--http3-only" => settings.http_version = Some(HttpVersionPolicy::Http3Only),
            "--connect-timeout" => {
                if let Some(ms) = value(&mut i).and_then(|v| v.parse::<f64>().ok()).map(|s| (s * 1000.0) as u64) {
                    settings.timeouts.get_or_insert_with(TimeoutOverrides::default).connect_ms = Some(Some(ms));
                }
            }
            "-m" | "--max-time" => {
                if let Some(ms) = value(&mut i).and_then(|v| v.parse::<f64>().ok()).map(|s| (s * 1000.0) as u64) {
                    settings.timeouts.get_or_insert_with(TimeoutOverrides::default).total_ms = Some(Some(ms));
                }
            }
            "--url" => {
                if let Some(u) = value(&mut i) {
                    urls.push((u, at.clone()));
                }
            }
            "-T" | "--upload-file" => {
                if let Some(f) = value(&mut i) {
                    b.report.external_ref(&f, &at);
                    b.report.unsupported("curl_upload_file", &at, "file uploads (-T) are not imported; attach the file as a binary body");
                    method.get_or_insert_with(|| "PUT".into());
                }
            }
            "-x" | "--proxy" | "--cacert" | "--capath" | "-E" | "--cert" | "--key" | "--cert-type" | "--key-type" | "--pass" | "--resolve"
            | "--connect-to" | "--interface" | "--dns-servers" | "--proxy-user" | "-U" => {
                let v = value(&mut i).unwrap_or_default();
                if matches!(opt.as_str(), "--cacert" | "--capath" | "-E" | "--cert" | "--key") {
                    b.report.external_ref(v.split(':').next().unwrap_or(&v), &at);
                }
                // The value is not echoed: a proxy URL or password may hold
                // credentials; the pointer locates it.
                let word = option_word(&opt, CONNECTION_OPTIONS);
                b.report.unsupported(
                    "curl_connection_option",
                    &at,
                    Message::new("`")
                        .text(word)
                        .text("` and its value are not imported; a proxy or TLS profile can set a proxy, a CA or a client certificate instead"),
                );
            }
            // Output/progress/verbosity flags do not change the request.
            "-s" | "--silent" | "-S" | "--show-error" | "-v" | "--verbose" | "-i" | "--include" | "-f" | "--fail" | "--fail-with-body" | "-#"
            | "--progress-bar" | "-N" | "--no-buffer" | "--globoff" | "-g" | "-O" | "--remote-name" | "-J" | "--remote-header-name" | "-n"
            | "--netrc" | "--path-as-is" | "-q" => {}
            "-o" | "--output" | "-w" | "--write-out" | "-D" | "--dump-header" | "--retry" | "--retry-delay" | "--trace" | "--trace-ascii"
            | "-c" | "--cookie-jar" | "-r" | "--range" | "-z" | "--time-cond" | "-C" | "--continue-at" | "--limit-rate" => {
                value(&mut i);
                if matches!(opt.as_str(), "--retry" | "-r" | "--range" | "-z" | "--time-cond" | "-C" | "--continue-at" | "--limit-rate") {
                    let word = option_word(&opt, &["--retry", "-r", "--range", "-z", "--time-cond", "-C", "--continue-at", "--limit-rate"]);
                    b.report.unsupported("curl_option", &at, Message::new("`").text(word).text("` is not imported"));
                }
            }
            "-K" | "--config" => {
                if let Some(f) = value(&mut i) {
                    b.report.external_ref(&f, &at);
                    b.report.unsupported("curl_option", &at, "options read from a config file (`-K`, `--config`) are not imported");
                }
            }
            s if IGNORED_LONG_WITH_VALUE.contains(&s) || IGNORED_SHORT_WITH_VALUE.contains(&s) => {
                value(&mut i);
                let word = option_word(s, IGNORED_LONG_WITH_VALUE);
                let word = if word == UNNAMED_OPTION { option_word(s, IGNORED_SHORT_WITH_VALUE) } else { word };
                b.report.unsupported("curl_option", &at, Message::new("`").text(word).text("` is not imported"));
            }
            s if s.starts_with('-') && s.len() > 1 => {
                // An unknown option that takes a value would leave that value
                // to be read as the URL. A bare word right after it is taken
                // as its value when a URL with a scheme follows it.
                let later_url = args
                    .iter()
                    .enumerate()
                    .skip(i + 2)
                    .any(|(k, (w, _))| w.contains("://") && !option_takes_value(&args[k - 1].0));
                let bare_value =
                    !s.contains('=') && args.get(i + 1).is_some_and(|(w, _)| !w.starts_with('-') && !w.contains("://")) && later_url;
                if bare_value {
                    i += 1;
                    b.report.unsupported("curl_option", &at, "an unknown or unsupported curl option and its value are ignored");
                } else {
                    b.report.unsupported("curl_option", &at, "an unknown or unsupported curl option is ignored");
                }
            }
            _ => urls.push((a.clone(), at.clone())),
        }
        // The last version option wins, as in curl.
        if matches!(opt.as_str(), "--http1.1" | "--http2" | "--http2-prior-knowledge" | "--http3" | "--http3-only") {
            http10 = None;
        }
        i += 1;
    }
    if let Some(at) = http10 {
        b.report.warn(
            "curl_http10_sent_as_http11",
            &at,
            "HTTP/1.0 is not supported: the request is sent with HTTP/1.1, so it does not test an HTTP/1.0 exchange",
        );
    }
    finish(b, Parsed { method, urls, headers, data, file_data, form, get, head, json, auth, settings, follow, max_redirs })
}

/// Long options that consume the next argument.
const LONG_WITH_VALUE: &[&str] = &[
    "--request",
    "--header",
    "--data",
    "--data-ascii",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--json",
    "--form",
    "--form-string",
    "--user",
    "--user-agent",
    "--referer",
    "--cookie",
    "--max-redirs",
    "--connect-timeout",
    "--max-time",
    "--url",
    "--upload-file",
    "--proxy",
    "--cacert",
    "--capath",
    "--cert",
    "--key",
    "--cert-type",
    "--key-type",
    "--pass",
    "--resolve",
    "--connect-to",
    "--interface",
    "--dns-servers",
    "--proxy-user",
    "--output",
    "--write-out",
    "--dump-header",
    "--retry",
    "--retry-delay",
    "--trace",
    "--trace-ascii",
    "--cookie-jar",
    "--range",
    "--time-cond",
    "--continue-at",
    "--limit-rate",
    "--oauth2-bearer",
    "--aws-sigv4",
    "--config",
];

/// Long options that take a value and are not imported: their value is
/// skipped, never read as the URL, and the option is reported.
const IGNORED_LONG_WITH_VALUE: &[&str] = &[
    "--abstract-unix-socket",
    "--alt-svc",
    "--ciphers",
    "--crlfile",
    "--curves",
    "--delegation",
    "--dns-interface",
    "--dns-ipv4-addr",
    "--dns-ipv6-addr",
    "--doh-url",
    "--egd-file",
    "--engine",
    "--etag-compare",
    "--etag-save",
    "--expect100-timeout",
    "--ftp-account",
    "--ftp-alternative-to-user",
    "--ftp-method",
    "--ftp-port",
    "--ftp-ssl-ccc-mode",
    "--happy-eyeballs-timeout-ms",
    "--haproxy-clientip",
    "--hostpubmd5",
    "--hostpubsha256",
    "--hsts",
    "--keepalive-time",
    "--krb",
    "--local-port",
    "--login-options",
    "--mail-auth",
    "--mail-from",
    "--mail-rcpt",
    "--max-filesize",
    "--netrc-file",
    "--noproxy",
    "--output-dir",
    "--pinnedpubkey",
    "--preproxy",
    "--proto",
    "--proto-default",
    "--proto-redir",
    "--proxy-cacert",
    "--proxy-capath",
    "--proxy-cert",
    "--proxy-cert-type",
    "--proxy-ciphers",
    "--proxy-crlfile",
    "--proxy-header",
    "--proxy-key",
    "--proxy-key-type",
    "--proxy-pass",
    "--proxy-pinnedpubkey",
    "--proxy-service-name",
    "--proxy-tls13-ciphers",
    "--proxy-tlsauthtype",
    "--proxy-tlspassword",
    "--proxy-tlsuser",
    "--pubkey",
    "--quote",
    "--random-file",
    "--rate",
    "--request-target",
    "--retry-max-time",
    "--sasl-authzid",
    "--service-name",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-gssapi-service",
    "--socks5-hostname",
    "--speed-limit",
    "--speed-time",
    "--stderr",
    "--telnet-option",
    "--tftp-blksize",
    "--tls-max",
    "--tls13-ciphers",
    "--tlsauthtype",
    "--tlspassword",
    "--tlsuser",
    "--unix-socket",
];

/// Short options of the same kind (`-K`/`--config` is reported on its own).
const IGNORED_SHORT_WITH_VALUE: &[&str] = &["-P", "-Q", "-t", "-Y", "-y"];

/// Connection options (a proxy, TLS files, DNS overrides) that are reported
/// and not imported.
const CONNECTION_OPTIONS: &[&str] = &[
    "-x",
    "--proxy",
    "--cacert",
    "--capath",
    "-E",
    "--cert",
    "--key",
    "--cert-type",
    "--key-type",
    "--pass",
    "--resolve",
    "--connect-to",
    "--interface",
    "--dns-servers",
    "--proxy-user",
    "-U",
];

/// What a message says for an option [`option_word`] does not know.
const UNNAMED_OPTION: &str = "this option";

/// `opt` in the importer's own words: the entry of `known` it equals, so a
/// message names a recognized curl option without quoting the command line.
fn option_word(opt: &str, known: &[&'static str]) -> &'static str {
    known.iter().copied().find(|k| *k == opt).unwrap_or(UNNAMED_OPTION)
}

/// Whether `flag` is an option this importer knows to consume the next
/// argument.
fn option_takes_value(flag: &str) -> bool {
    LONG_WITH_VALUE.contains(&flag)
        || IGNORED_LONG_WITH_VALUE.contains(&flag)
        || IGNORED_SHORT_WITH_VALUE.contains(&flag)
        || takes_value(flag)
}

/// Expand short-option clusters (`-sSL`, `-XPOST`, `-H'x: y'`) into
/// separate arguments, keeping each argument's original index for report
/// locations. Values of value-taking options are never re-interpreted.
///
/// The expanded list is held to the same [`MAX_ARGS`] limit as the shell
/// words: one long cluster would otherwise become one argument per flag.
fn expand_clusters(args: Vec<String>) -> Result<Vec<(String, usize)>, String> {
    let mut out: Vec<(String, usize)> = vec![];
    let mut i = 0;
    let too_many = || format!("more than {MAX_ARGS} arguments after expanding short-option clusters");
    while i < args.len() {
        if out.len() > MAX_ARGS {
            return Err(too_many());
        }
        let a = &args[i];
        if i == 0 || !a.starts_with('-') || a == "-" {
            out.push((a.clone(), i));
        } else if a == "--" {
            // POSIX end-of-options delimiter: every subsequent token is
            // positional and must not be cluster-expanded.
            out.push((a.clone(), i));
            for (j, rest) in args.iter().enumerate().skip(i + 1) {
                if out.len() > MAX_ARGS {
                    return Err(too_many());
                }
                out.push((rest.clone(), j));
            }
            break;
        } else if a.starts_with("--") {
            out.push((a.clone(), i));
            if option_takes_value(a) && i + 1 < args.len() {
                out.push((args[i + 1].clone(), i + 1));
                i += 1;
            }
        } else {
            let chars: Vec<char> = a[1..].chars().collect();
            for (j, c) in chars.iter().enumerate() {
                if out.len() > MAX_ARGS {
                    return Err(too_many());
                }
                let f = format!("-{c}");
                if takes_value(&f) {
                    out.push((f, i));
                    let rest: String = chars[j + 1..].iter().collect();
                    if !rest.is_empty() {
                        out.push((rest, i));
                    } else if i + 1 < args.len() {
                        out.push((args[i + 1].clone(), i + 1));
                        i += 1;
                    }
                    break;
                }
                out.push((f, i));
            }
        }
        i += 1;
    }
    if out.len() > MAX_ARGS {
        return Err(too_many());
    }
    Ok(out)
}

fn takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-X" | "-H"
            | "-d"
            | "-F"
            | "-u"
            | "-A"
            | "-e"
            | "-b"
            | "-m"
            | "-o"
            | "-w"
            | "-T"
            | "-x"
            | "-E"
            | "-D"
            | "-r"
            | "-z"
            | "-C"
            | "-U"
            | "-c"
            | "-K"
            | "-P"
            | "-Q"
            | "-t"
            | "-Y"
            | "-y"
    )
}

struct Parsed {
    method: Option<String>,
    urls: Vec<(String, String)>,
    headers: Vec<KeyValue>,
    data: Vec<Data>,
    /// Some `-d`/`--data*`/`--json`/`--data-urlencode` read its data from a
    /// file, which is not imported.
    file_data: bool,
    form: Vec<MultipartPart>,
    get: bool,
    head: bool,
    json: bool,
    auth: AuthConfig,
    settings: SettingsOverrides,
    follow: bool,
    max_redirs: Option<u8>,
}

fn finish(b: &mut Builder, p: Parsed) -> Result<(), ImportError> {
    let Parsed { method, urls, mut headers, data, file_data, form, get, head, json, auth, mut settings, follow, max_redirs } = p;
    let Some((raw_url, url_at)) = urls.first().cloned() else {
        return Err(ImportError::Invalid { dialect: Dialect::Curl, pointer: "/args".into(), message: "no URL in the cURL command".into() });
    };
    for (_, at) in urls.iter().skip(1) {
        // The ignored URL is not echoed: it may hold credentials.
        b.report.unsupported("curl_multiple_urls", at, "only the first URL is imported; this one is ignored");
    }
    if !b.admit(&url_at) {
        return Ok(());
    }
    // curl follows redirects only with -L/--location(-trusted); without it the
    // 3xx is the answer. Always write the policy: left unset, the request would
    // inherit Anvil's follow-by-default and answer with the redirect's target
    // (#693). With -L, curl's own default limit is 50.
    settings.redirects = Some(RedirectPolicy { follow, max: max_redirs.unwrap_or(50), forward_credentials_cross_origin: false });
    let mut url = if raw_url.contains("://") || raw_url.starts_with("{{") { raw_url.clone() } else { format!("http://{raw_url}") };
    if raw_url != url {
        b.report.warn("curl_default_scheme", &url_at, "no scheme in the URL; curl defaults to http://");
    }
    // Credentials embedded in the URL become Basic auth, unless `-u` (or
    // another auth option) gave the request its own, which curl prefers.
    // Userinfo and a quarantine are settled once the request's key, which
    // names their placeholders, is known (below).
    let (taken, userinfo, quarantined) = match crate::common::take_userinfo(&url, b.template_syntax) {
        crate::common::TakenUrl::Plain(u) => (u, None, false),
        crate::common::TakenUrl::Userinfo(u, userinfo) => (u, Some(userinfo), false),
        crate::common::TakenUrl::Ambiguous => (url.clone(), None, true),
    };
    let source_url = std::mem::replace(&mut url, taken);
    let joined = join_data(&data);
    let encoded_reference = data.iter().any(Data::encodes_a_reference);
    // A quarantined URL is stored as returned.
    let (base, mut pairs) = if quarantined { (url.clone(), vec![]) } else { split_query(&url) };
    let pairs_found = !pairs.is_empty();
    // A query that is not a plain list of pairs stays in the URL verbatim,
    // less its credential-named pairs, which become sensitive parameters.
    let (mut base, verbatim_credentials) =
        if !quarantined && !pairs_found && base.contains('?') { redact_raw_query(b, &base, &url_at, "query") } else { (base, vec![]) };
    // `-G` puts the data in the query. A credential in the URL's own query
    // becomes a parameter, which is sent after the URL's text: the data must
    // follow it as parameters, or repeated names would change order. Nor is
    // the URL's own text used again once a parameter was taken out of it.
    let query_data = if get && form.is_empty() {
        let never_verbatim = encoded_reference || quarantined || !verbatim_credentials.is_empty() || query_holds_credential(b, &url);
        StoredData::of(b, &joined, engine_query_encode, never_verbatim)
    } else {
        StoredData::Pairs(vec![])
    };
    let verbatim = matches!(query_data, StoredData::Verbatim);
    if !quarantined && !verbatim {
        crate::common::warn_query_conversions(b, pairs_found, &url, &url_at);
    }
    // The request is named after its URL without the data, however the data
    // is stored: a reimport finds it by this name.
    let shown = base.clone();
    if verbatim {
        // The URL's own query (no credential in it) stays as written too, so
        // the order holds. Data after a `#` is a fragment, which curl does
        // not send either.
        pairs.clear();
        base = strip_fragment(&append_query(&url, &joined)).to_string();
        if changed_in_a_query(&joined) {
            b.report.warn(
                "curl_query_reencoded",
                "/args",
                "the query data has characters (quotes, braces, `|`, non-ASCII text) that curl sends as written and Anvil sends percent-encoded",
            );
        }
    }
    let mut params: Vec<KeyValue> = pairs
        .into_iter()
        .enumerate()
        .map(|(n, (k, v))| {
            let (value, sensitive) = maybe_redact(b, &k, &v, &format!("{url_at}#query{n}"), "query");
            KeyValue { name: k, value, enabled: true, description: String::new(), sensitive }
        })
        .collect();
    params.extend(verbatim_credentials);
    let data_pairs = match query_data {
        StoredData::Verbatim => vec![],
        StoredData::Pairs(pairs) => pairs,
        StoredData::Reencoded(pairs) => {
            warn_reencoded(b);
            pairs
        }
    };
    for pair in data_pairs {
        params.push(pair.redacted(b, "/args", "query"));
    }

    let has_ct = headers.iter().any(|h| h.name.eq_ignore_ascii_case("content-type"));
    if json {
        if !has_ct {
            headers.push(KeyValue::new("Content-Type", "application/json"));
        }
        if !headers.iter().any(|h| h.name.eq_ignore_ascii_case("accept")) {
            headers.push(KeyValue::new("Accept", "application/json"));
        }
    }
    let ct = crate::common::header_content_type(&headers);
    let mut body = Body::None;
    // Whether a verbatim body's field names were checked for credentials.
    let mut scanned = false;
    if !form.is_empty() {
        body = Body::Multipart { parts: form };
        if !data.is_empty() {
            b.report.warn("curl_data_and_form", "/args", "both -d and -F were given (curl refuses this); the form is imported");
        }
    } else if !data.is_empty() {
        let all_encoded = data.iter().all(|d| d.encoded);
        if !get {
            let mime = ct.clone().unwrap_or_else(|| "application/x-www-form-urlencoded".into());
            let is_form = crate::util::media_essence(&mime) == "application/x-www-form-urlencoded";
            if is_form && ct.is_none() && !all_encoded && joined.trim_start().starts_with(['{', '[']) {
                b.report.warn(
                    "curl_json_as_form",
                    "/args",
                    "the data looks like JSON but curl sends it as application/x-www-form-urlencoded (no Content-Type header); imported as-is",
                );
                body = Body::Raw { text: joined, content_type: Some(mime) };
            } else if crate::util::media_essence(&mime) == "application/soap+xml" {
                // SOAP 1.2 carries the action as a media-type parameter.
                let params = crate::util::media_params(&mime);
                let action = params.iter().find(|(n, _)| n == "action").map(|(_, v)| v.clone()).filter(|a| !a.is_empty());
                // The engine derives `application/soap+xml; charset=utf-8[; action="…"]`
                // from the body. Drop the header only when that is exactly what
                // was given; otherwise it stays and takes precedence when sending.
                let derivable = params.iter().any(|(n, v)| n == "charset" && v.eq_ignore_ascii_case("utf-8"))
                    && params.iter().filter(|(n, _)| n == "action").count() <= 1
                    && params.iter().all(|(n, v)| match n.as_str() {
                        "charset" => v.eq_ignore_ascii_case("utf-8"),
                        "action" => !v.is_empty() && !v.contains(['"', '\\']),
                        _ => false,
                    });
                if derivable {
                    headers.retain(|h| !h.name.eq_ignore_ascii_case("content-type"));
                }
                body = Body::Soap { version: SoapVersion::Soap12, envelope: joined, action };
            } else if let Some(action) =
                headers.iter().find(|h| h.name.eq_ignore_ascii_case("SOAPAction")).map(|h| h.value.trim_matches('"').to_string())
                && crate::util::is_xml_media(&mime)
            {
                // The engine derives `text/xml; charset=utf-8` for SOAP 1.1.
                // Preserve any explicit type with different parameters so its
                // charset and other media-type details reach the request.
                let is_derivable = |content_type: &str| {
                    let params = crate::util::media_params(content_type);
                    crate::util::media_essence(content_type) == "text/xml"
                        && params.len() == 1
                        && params[0].0 == "charset"
                        && params[0].1.eq_ignore_ascii_case("utf-8")
                };
                let derivable =
                    headers.iter().filter(|h| h.enabled && h.name.eq_ignore_ascii_case("content-type")).all(|h| is_derivable(&h.value));
                headers
                    .retain(|h| !h.name.eq_ignore_ascii_case("SOAPAction") && !(derivable && h.name.eq_ignore_ascii_case("content-type")));
                body = Body::Soap { version: SoapVersion::Soap11, envelope: joined, action: Some(action) };
            } else {
                let mut bd = if is_form {
                    form_body(b, joined, mime, encoded_reference, &mut scanned)
                } else {
                    body_from_text(Some(&mime), joined).0
                };
                if let Body::Json { text } = &mut bd {
                    // Parsed under the import's embedded-document budget.
                    crate::common::scrub_json_text(b, text, "/args#json");
                }
                body = bd;
            }
            // Only a form field's value is encoded once its reference resolves.
            if encoded_reference && !matches!(body, Body::FormUrlEncoded { .. }) {
                warn_reencoded(b);
            }
        }
    }
    // XML, SOAP and other text data cannot be scanned for credentials.
    if !scanned {
        crate::common::warn_unscanned(b, &body, "/args#data");
    }
    dedupe_content_type(&mut headers, &body);
    if json && is_json_media(ct.as_deref().unwrap_or("")) {
        headers.retain(|h| !(h.name.eq_ignore_ascii_case("content-type") && h.value == "application/json"));
    }
    // curl sends any request with data (literal or read from a file) by
    // POST, unless `-I` or `-G` says otherwise.
    let method = method.unwrap_or_else(|| {
        if head {
            "HEAD".into()
        } else if get || (matches!(body, Body::None) && !file_data) {
            "GET".into()
        } else {
            "POST".into()
        }
    });
    let mut spec = RequestSpec::http(&method, &base);
    spec.params = params;
    spec.headers = headers;
    spec.body = body;
    spec.auth = auth;
    spec.settings = settings;
    // The title, name and operation key never come from a quarantined URL's
    // text (with include_credentials it is kept as written).
    let shown = if quarantined { crate::common::QUARANTINED_URL_NAME.to_string() } else { shown };
    let host = shown.split("://").nth(1).and_then(|r| r.split(['/', '?']).next()).unwrap_or(&shown).to_string();
    let path = shown.split("://").nth(1).and_then(|r| r.find('/').map(|p| &r[p..])).unwrap_or("/");
    b.title = Some(format!("{method} {host}"));
    let name = format!("{method} {path}");
    let key = format!("curl:{method} {shown}");
    if quarantined {
        // Not imported (or kept as written with included credentials).
        spec.url = crate::common::quarantine_url(b, &source_url, &url_at);
    }
    crate::common::apply_userinfo(b, &mut spec.auth, userinfo, &url_at);
    b.add_request(None, &name, &key, spec, &url_at);
    Ok(())
}

/// How URL-encoded form data, or `-G` query data, is stored.
enum StoredData {
    /// As fields or parameters, which the engine encodes back to the data's
    /// own bytes.
    Pairs(Vec<DataPair>),
    /// As written: as fields or parameters it would be sent differently.
    Verbatim,
    /// As fields or parameters although they are sent differently (reported):
    /// a credential is never left in text, where neither the credential
    /// policy nor an export finds it, and the value of a reference that curl
    /// encodes must be encoded.
    Reencoded(Vec<DataPair>),
}

/// One `name=value` of URL-encoded data, decoded once.
struct DataPair {
    name: String,
    value: String,
    /// The decoded name, where `name` keeps the escapes because decoding them
    /// would make or change a `{{reference}}`. The credential policy judges
    /// this one.
    decoded_name: Option<String>,
}

impl DataPair {
    /// A segment without `=` (a bare flag) becomes a pair of that name, so
    /// the credential policy still sees every `name=value` beside it.
    fn of(segment: &str) -> Self {
        let (k, v) = segment.split_once('=').unwrap_or((segment, ""));
        let (name, decoded_name) = decode_once(k);
        DataPair { name, value: decode_once(v).0, decoded_name }
    }

    fn redacted(self, b: &mut Builder, pointer: &str, what: &str) -> KeyValue {
        let (value, sensitive) = maybe_redact(b, self.decoded_name.as_deref().unwrap_or(&self.name), &self.value, pointer, what);
        KeyValue { name: self.name, value, enabled: true, description: String::new(), sensitive }
    }
}

/// `s` form-decoded; or, when that would make or change a `{{reference}}`,
/// `s` as written and what it decodes to.
fn decode_once(s: &str) -> (String, Option<String>) {
    let decoded = form_decode(s);
    if same_references(s, &decoded) { (decoded, None) } else { (s.to_string(), Some(decoded)) }
}

impl StoredData {
    fn of(b: &Builder, joined: &str, encode: fn(&str) -> String, never_verbatim: bool) -> Self {
        let segments = || joined.split('&').filter(|segment| !segment.is_empty());
        let encodes = |s: &str| encodes_back(s, &decode_once(s).0, encode);
        let exact = joined.is_empty()
            || joined.split('&').all(|segment| segment.split_once('=').is_some_and(|(name, value)| encodes(name) && encodes(value)));
        // The list of pairs is built only for data that does not stay text.
        if exact {
            StoredData::Pairs(segments().map(DataPair::of).collect())
        } else if never_verbatim
            || segments().filter_map(|s| s.split_once('=')).any(|(k, v)| holds_credential(b, k, &form_decode(k), &form_decode(v)))
        {
            StoredData::Reencoded(segments().map(DataPair::of).collect())
        } else {
            StoredData::Verbatim
        }
    }
}

/// Whether an export would extract the value of a field or parameter whose
/// name is written `source` and decodes to `name`: by the export's own rule,
/// which covers the importer's credential names too, or because a templated
/// name may resolve to one.
fn holds_credential(b: &Builder, source: &str, name: &str, value: &str) -> bool {
    !value.trim().is_empty() && (source.contains("{{") || anvil_domain::credential_names::is_export_secret_name(name, &b.redaction_names))
}

/// [`holds_credential`] for a URL's own query, decoded as
/// [`redact_raw_query`] decodes it: a `+` is a plus.
fn query_holds_credential(b: &Builder, url: &str) -> bool {
    strip_fragment(url).split_once('?').is_some_and(|(_, query)| {
        query.split('&').filter_map(|p| p.split_once('=')).any(|(k, v)| holds_credential(b, k, &query_decode(k), &query_decode(v)))
    })
}

/// `url` with `data` added to its query as curl's `-G` adds it: before a
/// fragment, which is dropped, and without doubling a `?` or `&` that ends
/// the URL.
fn append_query(url: &str, data: &str) -> String {
    let url = strip_fragment(url);
    let separator = match url.split_once('?') {
        None => "?",
        Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{url}{separator}{data}")
}

/// Whether the engine percent-encodes some literal character of a query
/// that curl sends as written.
fn changed_in_a_query(data: &str) -> bool {
    let mut changed = false;
    map_literal_text(data, |text| {
        changed |= text.chars().any(|c| !c.is_ascii() || c.is_ascii_control() || " \"<>\\^`{|}".contains(c));
        String::new()
    });
    changed
}

/// The body for URL-encoded form data ([`StoredData`]): fields, or the text
/// as written. `scanned` is set when every name in the text was checked.
fn form_body(b: &mut Builder, joined: String, mime: String, encoded_reference: bool, scanned: &mut bool) -> Body {
    let pairs = match StoredData::of(b, &joined, engine_form_encode, encoded_reference) {
        StoredData::Verbatim => {
            // Text without `=` may itself be a secret.
            *scanned = joined.split('&').all(|segment| segment.is_empty() || segment.contains('='));
            return Body::Raw { text: joined, content_type: Some(mime) };
        }
        StoredData::Pairs(pairs) => pairs,
        StoredData::Reencoded(pairs) => {
            warn_reencoded(b);
            pairs
        }
    };
    let fields = pairs.into_iter().enumerate().map(|(n, pair)| pair.redacted(b, &format!("/args#data{n}"), "form field")).collect();
    Body::FormUrlEncoded { fields }
}

fn warn_reencoded(b: &mut Builder) {
    b.report.warn(
        "curl_data_reencoded",
        "/args",
        "the data is not sent byte for byte: it cannot be kept as written beside a credential, a variable or a URL that is not \
         imported, and Anvil encodes some of it differently from curl (an escape that is not UTF-8 is replaced by U+FFFD): check it before sending",
    );
}

/// curl trims these around an unquoted `-F` value.
fn is_form_space(c: char) -> bool {
    matches!(c, ' ' | '\t'..='\r')
}

/// The first word of a `-F` value and what follows it (empty, or from the
/// next `;`), as curl reads them: spaces around it are dropped, and a word in
/// double quotes keeps its spaces and `;`, with `\"` and `\\` unescaped.
fn form_word(text: &str) -> (String, &str) {
    let text = text.trim_start_matches(is_form_space);
    if let Some(quoted) = text.strip_prefix('"') {
        let mut word = String::new();
        let mut chars = quoted.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    let rest = &quoted[at + 1..];
                    return (word, &rest[rest.find(';').unwrap_or(rest.len())..]);
                }
                '\\' => word.push(chars.next_if(|(_, next)| matches!(*next, '"' | '\\')).map_or(c, |(_, next)| next)),
                _ => word.push(c),
            }
        }
        // No closing quote: curl reads it as an unquoted word.
    }
    let end = text.find(';').unwrap_or(text.len());
    (text[..end].trim_end_matches(is_form_space).to_string(), &text[end..])
}

/// The `type=` of a `-F` value's attributes (`;type=text/plain;charset=x`,
/// parameters included), and whether there are attributes that are not
/// imported.
fn form_attributes(mut rest: &str) -> (Option<String>, bool) {
    let mut ctype: Option<String> = None;
    // A segment after `type=` that is no attribute is a parameter of it.
    let mut in_type = false;
    let mut ignored = false;
    while let Some(raw) = rest.strip_prefix(';') {
        let attribute = raw.trim_start_matches(is_form_space);
        let named = |name: &str| attribute.get(..name.len()).is_some_and(|start| start.eq_ignore_ascii_case(name));
        let known = ["filename=", "headers=", "encoder="].into_iter().find(|name| named(name));
        let end = raw.find(';').unwrap_or(raw.len());
        if ctype.is_none() && named("type=") {
            let value = &attribute["type=".len()..];
            let value = &value[..value.find(';').unwrap_or(value.len())];
            ctype = Some(value.trim_matches(is_form_space).to_string());
            in_type = true;
            rest = &raw[end..];
        } else if in_type && known.is_none() {
            let parameter = raw[..end].trim_end_matches(is_form_space);
            if let Some(ctype) = ctype.as_mut().filter(|_| !parameter.is_empty()) {
                ctype.push(';');
                ctype.push_str(parameter);
            }
            rest = &raw[end..];
        } else {
            in_type = false;
            ignored |= !raw[..end].trim_matches(is_form_space).is_empty();
            // A quoted value may hold a `;`.
            rest = form_word(&attribute[known.map_or(0, str::len)..]).1;
        }
    }
    (ctype, ignored)
}

/// `--data-urlencode` forms: `content`, `=content`, `name=content`. As curl
/// does, the content is encoded (all but letters, digits and `-._~`, a space
/// as `+`) and the name is not. A `{{reference}}` stays one.
fn urlencode_arg(e: &str) -> String {
    let enc = |s: &str| map_literal_text(s, |text| engine_query_encode(text).replace("%20", "+"));
    match e.split_once('=') {
        Some(("", content)) => enc(content),
        Some((name, content)) => format!("{name}={}", enc(content)),
        None => enc(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        tokenize(s).unwrap().0.into_iter().map(|w| w.text).collect()
    }

    #[test]
    fn quoting() {
        assert_eq!(words(r#"curl 'a b' "c \"d\" $HOME" e\ f"#), vec!["curl", "a b", "c \"d\" {{HOME}}", "e f"]);
        assert_eq!(words("curl $'x\\ty\\u00e9' \\\n  -v"), vec!["curl", "x\ty\u{e9}", "-v"]);
        assert_eq!(words("curl x # comment\n"), vec!["curl", "x"]);
        let (w, rest) = tokenize("curl x | jq .").unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!(rest.as_deref(), Some("| jq ."));
        assert!(tokenize("curl 'unterminated").is_err());
    }
}
