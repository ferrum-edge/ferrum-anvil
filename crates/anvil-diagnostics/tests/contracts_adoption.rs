use anvil_diagnostics::gateway_detail;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display())))
        .unwrap_or_else(|error| panic!("parsing {}: {error}", path.display()))
}

/// Every regular file under `root`, as a `/`-separated path relative to
/// `base`. A symbolic link, or any entry that is neither a regular file nor a
/// directory, panics (ferrum-contracts `docs/consumer-pins.md`, check 4).
fn files_under(root: &Path, base: &Path) -> BTreeSet<String> {
    try_files_under(root, base).unwrap_or_else(|error| panic!("{error}"))
}

/// [`files_under`], returning the refusal instead of panicking. `base`, and
/// every directory from it down to `root`, must be a real directory, not a
/// link to one. Entries are classified with `symlink_metadata`, so a link is
/// never followed.
fn try_files_under(root: &Path, base: &Path) -> Result<BTreeSet<String>, String> {
    let below = root.strip_prefix(base).map_err(|_| format!("{} is outside {}", root.display(), base.display()))?;
    // Rebuilt from its components, so a trailing `/` or `/.` cannot make
    // `symlink_metadata` resolve a linked last component.
    let base: PathBuf = base.components().collect();
    let mut dir = base.clone();
    real_dir(&dir)?;
    for component in below.components() {
        dir.push(component);
        real_dir(&dir)?;
    }
    let mut files = BTreeSet::new();
    walk_files(&dir, &base, &mut files)?;
    Ok(files)
}

/// `contracts/ferrum-contracts` under the checkout `root`, once its
/// `contracts` parent is known to be a real directory: a link there would
/// move the whole vendored tree out of the checkout without any link inside
/// it. [`try_files_under`] checks the vendored directory itself and below.
fn try_vendored_dir(root: &Path) -> Result<PathBuf, String> {
    real_dir(&root.join("contracts"))?;
    Ok(root.join("contracts/ferrum-contracts"))
}

fn real_dir(path: &Path) -> Result<(), String> {
    let kind = std::fs::symlink_metadata(path).map_err(|error| format!("reading {}: {error}", path.display()))?.file_type();
    if kind.is_symlink() {
        Err(format!("{} is a symbolic link", path.display()))
    } else if kind.is_dir() {
        Ok(())
    } else {
        Err(format!("{} is not a directory", path.display()))
    }
}

fn walk_files(dir: &Path, base: &Path, files: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("reading {}: {error}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|error| format!("reading {}: {error}", dir.display()))?.path();
        let kind = std::fs::symlink_metadata(&path).map_err(|error| format!("reading {}: {error}", path.display()))?.file_type();
        if kind.is_symlink() {
            return Err(format!("{} is a symbolic link", path.display()));
        } else if kind.is_dir() {
            walk_files(&path, base, files)?;
        } else if kind.is_file() {
            // Join the real components with `/`: a `\` inside a Unix file
            // name stays as it is (and matches no row), never a separator.
            let relative = path.strip_prefix(base).map_err(|_| format!("{} is outside {}", path.display(), base.display()))?;
            let segments: Option<Vec<&str>> = relative.components().map(|c| c.as_os_str().to_str()).collect();
            files.insert(segments.ok_or_else(|| format!("{} is not UTF-8", path.display()))?.join("/"));
        } else {
            return Err(format!("{} is neither a regular file nor a directory", path.display()));
        }
    }
    Ok(())
}

/// A parsed `contracts/ferrum-contracts/PIN`, in the canonical consumer format
/// of ferrum-contracts `docs/consumer-pins.md`.
#[derive(Debug, PartialEq)]
struct Pin {
    tag: String,
    commit: String,
    edge_version: Option<String>,
    /// `(path, sha256)` in file order, which is strictly ascending by path.
    rows: Vec<(String, String)>,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `<major>.<minor>.<patch>`, each one or more ASCII digits.
fn is_dotted_version(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// `^contracts-edge-[0-9]+\.[0-9]+\.[0-9]+(-r([2-9]|[1-9][0-9]+))?$`.
fn is_contracts_tag(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("contracts-edge-") else { return false };
    let (version, revision) = match rest.split_once("-r") {
        Some((version, revision)) => (version, Some(revision)),
        None => (rest, None),
    };
    let revision_ok = match revision {
        None => true,
        Some(r) => {
            !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()) && !r.starts_with('0') && (r.len() > 1 || r.as_bytes()[0] >= b'2')
        }
    };
    is_dotted_version(version) && revision_ok
}

/// A row path: `/`-separated segments matching `^[A-Za-z0-9._-]+$`, none `.`
/// or `..`, and not `PIN` itself.
fn check_row_path(path: &str) -> Result<(), String> {
    if path == "PIN" {
        return Err("a row names PIN itself".into());
    }
    for segment in path.split('/') {
        let charset = segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if segment.is_empty() || segment == "." || segment == ".." || !charset {
            return Err(format!("row path {path:?} breaks the path rules"));
        }
    }
    Ok(())
}

/// Parse `PIN` strictly and positionally: `tag`, `commit`, an optional
/// `edge_version`, then at least one `<sha256>  <path>` row, with paths
/// strictly ascending in byte order (which also refuses duplicates). Any other
/// line, a CR, a BOM, a blank line or a missing final newline is refused.
fn parse_pin(text: &str) -> Result<Pin, String> {
    if !text.is_ascii() {
        return Err("PIN is not ASCII (or starts with a byte order mark)".into());
    }
    if text.contains('\r') {
        return Err("PIN contains a carriage return".into());
    }
    let Some(body) = text.strip_suffix('\n') else { return Err("PIN does not end with a newline".into()) };
    let mut lines = body.split('\n').enumerate().map(|(i, line)| (i + 1, line)).peekable();
    let mut header = |key: &str| -> Result<String, String> {
        let (n, line) = lines.next().ok_or_else(|| format!("PIN ends before its `{key}` line"))?;
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(' '))
            .map(str::to_owned)
            .ok_or_else(|| format!("PIN line {n} is not `{key} <value>`: {line:?}"))
    };
    let tag = header("tag")?;
    if !is_contracts_tag(&tag) {
        return Err(format!("PIN tag {tag:?} is not a contracts-edge release tag"));
    }
    let commit = header("commit")?;
    if !is_lower_hex(&commit, 40) {
        return Err(format!("PIN commit {commit:?} is not 40 lowercase hex digits"));
    }
    let mut edge_version = None;
    if let Some((n, line)) = lines.next_if(|(_, line)| line.starts_with("edge_version")) {
        let version =
            line.strip_prefix("edge_version ").ok_or_else(|| format!("PIN line {n} is not `edge_version <version>`: {line:?}"))?;
        if !version.strip_prefix('v').is_some_and(is_dotted_version) {
            return Err(format!("PIN edge_version {version:?} is not v<major>.<minor>.<patch>"));
        }
        edge_version = Some(version.to_owned());
    }
    let mut rows: Vec<(String, String)> = Vec::new();
    for (n, line) in lines {
        let (hash, path) = line.split_at_checked(64).ok_or_else(|| format!("PIN line {n} is not `<sha256>  <path>`: {line:?}"))?;
        let path = path.strip_prefix("  ").ok_or_else(|| format!("PIN line {n} is not `<sha256>  <path>`: {line:?}"))?;
        if !is_lower_hex(hash, 64) {
            return Err(format!("PIN line {n} is not `<sha256>  <path>`: {line:?}"));
        }
        check_row_path(path).map_err(|error| format!("PIN line {n}: {error}"))?;
        if let Some((previous, _)) = rows.last()
            && path.as_bytes() <= previous.as_bytes()
        {
            let problem = if path == previous { "repeats" } else { "is out of order after" };
            return Err(format!("PIN line {n}: {path:?} {problem} {previous:?}"));
        }
        rows.push((path.to_owned(), hash.to_owned()));
    }
    if rows.is_empty() {
        return Err("PIN lists no files".into());
    }
    Ok(Pin { tag, commit, edge_version, rows })
}

fn strings(value: &Value) -> BTreeSet<String> {
    value.as_array().expect("contract list").iter().map(|entry| entry.as_str().expect("string entry").to_owned()).collect()
}

fn differences(expected: &BTreeSet<String>, actual: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    let missing = expected.difference(actual).cloned().collect();
    let extra = actual.difference(expected).cloned().collect();
    (missing, extra)
}

/// The published pin targets Edge v1.7.0 (`contracts-edge-1.7.0`). It covers
/// the earlier supported releases too, apart from what v1.2.0 changed in the
/// error vocabulary ([`CLASSES_ADDED_IN_1_2_0`],
/// [`CLASS_TOKENS_BEFORE_1_2_0`]).
const PINNED_RELEASES: [&str; 7] = [
    "ferrum-edge-1.0.1",
    "ferrum-edge-1.1.0",
    "ferrum-edge-1.2.0",
    "ferrum-edge-1.4.0",
    "ferrum-edge-1.5.0",
    "ferrum-edge-1.6.0",
    "ferrum-edge-1.7.0",
];

/// Error classes v1.2.0 added; an earlier release's catalog has none of them.
const CLASSES_ADDED_IN_1_2_0: [&str; 2] = ["request_header_too_large", "backend_protocol_mismatch"];

/// Classes whose usual `X-Gateway-Error` token v1.2.0 changed, with the token
/// before it.
const CLASS_TOKENS_BEFORE_1_2_0: [(&str, &str); 1] = [("dispatch_policy_rejected", "backend_error")];

/// A catalog of a release the pin covers agrees with the pinned vocabularies:
/// the same public tokens and error classes, each class with the contract's
/// token, and header meanings that name every token. A release before v1.2.0
/// is compared with the vocabulary as it was before v1.2.0.
fn assert_catalog_matches_pin(root: &Path, compatibility_id: &str, errors: &Value) {
    let before_1_2_0 = compatibility_id == "ferrum-edge-1.0.1" || compatibility_id == "ferrum-edge-1.1.0";
    let local = read_json(&root.join(format!("catalog/ferrum/{compatibility_id}/outcomes.json")));
    let contract_tokens: BTreeSet<String> =
        errors["x_gateway_error_tokens"].as_array().unwrap().iter().map(|entry| entry["token"].as_str().unwrap().to_owned()).collect();
    let local_tokens = strings(&local["public_tokens"]);
    let (missing, extra) = differences(&contract_tokens, &local_tokens);
    assert!(missing.is_empty() && extra.is_empty(), "{compatibility_id} public_tokens drift; missing: {missing:?}; extra: {extra:?}");

    let contract_classes: BTreeSet<String> =
        errors["error_classes"].as_array().unwrap().iter().map(|entry| entry["value"].as_str().unwrap().to_owned()).collect();
    for class in CLASSES_ADDED_IN_1_2_0 {
        assert!(contract_classes.contains(class), "the pinned vocabulary has no {class}");
    }
    let contract_classes: BTreeSet<String> =
        contract_classes.into_iter().filter(|class| !before_1_2_0 || !CLASSES_ADDED_IN_1_2_0.contains(&class.as_str())).collect();
    let local_classes: BTreeSet<String> =
        local["error_class_semantics"].as_array().unwrap().iter().map(|entry| entry["class"].as_str().unwrap().to_owned()).collect();
    let (missing, extra) = differences(&contract_classes, &local_classes);
    assert!(missing.is_empty() && extra.is_empty(), "{compatibility_id} error_classes drift; missing: {missing:?}; extra: {extra:?}");
    let local_class_meanings: BTreeMap<&str, &str> = local["error_class_semantics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["class"].as_str().unwrap(), entry["x_gateway_error_typical"].as_str().unwrap()))
        .collect();
    let mut class_meaning_drift = Vec::new();
    for class in errors["error_classes"].as_array().unwrap() {
        let name = class["value"].as_str().unwrap();
        let mut token = class["x_gateway_error"].as_str().unwrap();
        if before_1_2_0 {
            if CLASSES_ADDED_IN_1_2_0.contains(&name) {
                continue;
            }
            if let Some((_, earlier)) = CLASS_TOKENS_BEFORE_1_2_0.into_iter().find(|(changed, _)| *changed == name) {
                assert_ne!(token, earlier, "{name} did not change in the pinned vocabulary");
                token = earlier;
            }
        }
        let local_meaning = local_class_meanings[name];
        let documented_condition = match (name, token) {
            ("client_disconnect", "backend_error") => local_meaning == "(only if public status >=500)",
            ("request_body_too_large" | "request_header_too_large", "backend_error") => local_meaning == "(4xx: none)",
            _ => false,
        };
        let mapped_token = local_meaning.split_once(" (").map_or(local_meaning, |(token, _)| token);
        if mapped_token != token && !documented_condition {
            class_meaning_drift.push(format!("{name}: contract token {token:?}, local meaning {local_meaning:?}"));
        }
    }
    assert!(class_meaning_drift.is_empty(), "{compatibility_id} error_class token meaning drift: {class_meaning_drift:?}");

    let local_header_meanings: BTreeMap<String, &str> = local["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| (entry["name"].as_str().unwrap().to_ascii_lowercase(), entry["semantics"].as_str().unwrap()))
        .collect();
    let gateway_error_meaning = local_header_meanings.get("x-gateway-error").expect("X-Gateway-Error meaning");
    let missing_header_tokens: Vec<String> =
        contract_tokens.iter().filter(|token| !gateway_error_meaning.contains(token.as_str())).cloned().collect();
    assert!(missing_header_tokens.is_empty(), "{compatibility_id}: X-Gateway-Error meaning omits {missing_header_tokens:?}");
    let upstream_status_meaning = local_header_meanings.get("x-gateway-upstream-status").expect("X-Gateway-Upstream-Status meaning");
    assert!(
        upstream_status_meaning.contains("degraded"),
        "{compatibility_id}: X-Gateway-Upstream-Status meaning drifted: {upstream_status_meaning}"
    );
    let diagnostic_ref_meaning = local_header_meanings.get("x-ferrum-diagnostic-ref").expect("X-Ferrum-Diagnostic-Ref meaning");
    assert!(
        diagnostic_ref_meaning.contains("v0.9.9"),
        "{compatibility_id}: X-Ferrum-Diagnostic-Ref meaning drifted: {diagnostic_ref_meaning}"
    );
}

#[test]
fn pinned_contract_hashes_and_anvil_copies_match() {
    let root = repo_root();
    let vendor = try_vendored_dir(&root).unwrap_or_else(|error| panic!("{error}"));
    // Walk the tree first: PIN is read only once it is known to be a regular
    // file in a tree with no links.
    let vendored_files = files_under(&vendor, &vendor);
    assert!(vendored_files.contains("PIN"), "contracts/ferrum-contracts/PIN is missing");
    let vendored_files: BTreeSet<String> = vendored_files.into_iter().filter(|path| path != "PIN").collect();
    let pin = std::fs::read(vendor.join("PIN")).expect("contracts/ferrum-contracts/PIN");
    let pin = String::from_utf8(pin).expect("PIN is not UTF-8");
    let pin = parse_pin(&pin).unwrap_or_else(|error| panic!("contracts/ferrum-contracts/PIN: {error}"));
    let tag = pin.tag.as_str();
    assert_eq!(tag, "contracts-edge-1.7.0");
    assert_eq!(pin.commit, "bdc4689f733ce70b4fcd4c60344712774216f67e");
    assert!(pin.edge_version.as_deref().is_none_or(|version| version == "v1.7.0"), "edge_version {:?}", pin.edge_version);
    let hashes: BTreeMap<String, String> = pin.rows.into_iter().collect();
    let expected_files: BTreeSet<String> = [
        "vocabularies/gateway-errors.json",
        "vocabularies/gateway-headers.json",
        "schemas/diagnostic-finding/v1.schema.json",
        "fixtures/diagnostic-finding/valid/ferrum-token-backend-error.json",
        "fixtures/diagnostic-finding/valid/ferrum-token-connection-failure.json",
        "fixtures/diagnostic-finding/invalid/alloy-only-evidence-source.json",
        "fixtures/diagnostic-finding/invalid/missing-does-not-prove.json",
        "fixtures/diagnostic-finding/invalid/probability-confidence.json",
        "schemas/diagnostic-ref/v1.schema.json",
        "fixtures/diagnostic-ref/valid/client-disconnect-upload.json",
        "fixtures/diagnostic-ref/valid/connection-failure.json",
        "fixtures/diagnostic-ref/valid/gateway-closed-h3-upload.json",
        "fixtures/diagnostic-ref/valid/grpc-post-required.json",
        "fixtures/diagnostic-ref/valid/no-upstream-target.json",
        "fixtures/diagnostic-ref/valid/plugin-rejection.json",
        "fixtures/diagnostic-ref/valid/proxy-hop-limit.json",
        "fixtures/diagnostic-ref/valid/proxy-hops-invalid.json",
        "fixtures/diagnostic-ref/valid/query-trigger-admission.json",
        "fixtures/diagnostic-ref/valid/replica-tagged-reference.json",
        "fixtures/diagnostic-ref/valid/route-protocol-admission.json",
        "fixtures/diagnostic-ref/valid/tls-retry.json",
        "fixtures/diagnostic-ref/invalid/client-disconnect-upload-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/created-at-not-rfc3339.json",
        "fixtures/diagnostic-ref/invalid/detail-missing-backend-dispatch.json",
        "fixtures/diagnostic-ref/invalid/gateway-closed-h3-upload-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/granular-class-as-token.json",
        "fixtures/diagnostic-ref/invalid/grpc-post-required-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/malformed-ref.json",
        "fixtures/diagnostic-ref/invalid/no-upstream-target-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/proxy-hop-limit-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/proxy-hops-invalid-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/query-trigger-admission-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/route-protocol-admission-as-detail-phase.json",
        "fixtures/diagnostic-ref/invalid/unknown-schema-version.json",
        "fixtures/diagnostic-ref/invalid/uppercase-replica-id.json",
        "schemas/diagnostic-report/v1.schema.json",
        "fixtures/diagnostic-report/valid/db-operation-after-headers.json",
        "fixtures/diagnostic-report/valid/db-operation-dominates.json",
        "fixtures/diagnostic-report/valid/edge-rejected-before-upstream.json",
        "fixtures/diagnostic-report/valid/forged-verified-claim.json",
        "fixtures/diagnostic-report/valid/gateway-error-token.json",
        "fixtures/diagnostic-report/valid/service-exceeds-gateway.json",
        "fixtures/diagnostic-report/valid/service-span-missing.json",
        "fixtures/diagnostic-report/valid/unattributed-interval.json",
        "fixtures/diagnostic-report/invalid/finding-missing-owner.json",
        "fixtures/diagnostic-report/invalid/missing-collection.json",
        "fixtures/diagnostic-report/invalid/unsupported-major.json",
        "fixtures/diagnostic-report/invalid/uppercase-span-id.json",
        "fixtures/invalid-expectations.json",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let actual_files: BTreeSet<String> = hashes.keys().cloned().collect();
    let (missing, extra) = differences(&expected_files, &actual_files);
    assert!(missing.is_empty() && extra.is_empty(), "PIN file list differs; missing: {missing:?}; extra: {extra:?}");
    let (unpinned, stale_pins) = differences(&vendored_files, &actual_files);
    assert!(
        unpinned.is_empty() && stale_pins.is_empty(),
        "vendored files differ from PIN; unpinned: {unpinned:?}; missing: {stale_pins:?}"
    );
    for (path, expected_hash) in hashes {
        let bytes = std::fs::read(vendor.join(&path)).unwrap_or_else(|error| panic!("reading vendored {path}: {error}"));
        let actual_hash = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(actual_hash, expected_hash, "vendored contract changed: {path}");
    }

    let errors = read_json(&vendor.join("vocabularies/gateway-errors.json"));
    let headers = read_json(&vendor.join("vocabularies/gateway-headers.json"));
    assert_eq!(errors["edge_release"], "v1.7.0");
    assert_eq!(headers["edge_release"], "v1.7.0");
    for vocabulary in [&errors, &headers] {
        for source in vocabulary["provenance"].as_array().unwrap() {
            assert_eq!(source["ref"], "v1.7.0");
            assert_eq!(source["commit"], "4b510626b22ca87b3625f7d3db5a550a617899a8");
        }
    }
    // The lab's default pin is a release the contract pin covers.
    let lock = std::fs::read_to_string(root.join("lab/gateway/RELEASE.lock")).expect("lab/gateway/RELEASE.lock");
    let lab_release = lock.lines().find_map(|line| line.strip_prefix("release ")).expect("RELEASE.lock names a release");
    let lab_id = format!("ferrum-edge-{}", lab_release.trim().trim_start_matches('v'));
    assert!(PINNED_RELEASES.contains(&lab_id.as_str()), "the lab runs {lab_id}, which {tag:?} does not cover");
    assert_vocabularies_match_anvil(&root, &vendor);

    let report = read_json(&vendor.join("schemas/diagnostic-report/v1.schema.json"));
    assert_eq!(report["x-contract"]["status"], "implemented");
    let shared_status = report["x-contract"]["shared_status"].as_str().unwrap();
    assert!(shared_status.starts_with("EXISTING shared v1"));
    let owner = &report["x-contract"]["coordinated_release"]["qualified_owner_commit"];
    let owner = owner.as_str().unwrap();
    assert_eq!(owner, "81cbb410d34ff5fba1f3d54cfd2e7ebccaed397e");
    // Descriptions, wire constraints and historical producer parity stay exact;
    // diagnostic_import.rs compares everything except $id / x-contract.
}

/// What Anvil reads from the error and header vocabularies and the
/// `DiagnosticFinding` schema in `contracts` (the vendored copy, or the same
/// files from ferrum-contracts `main`) agrees with Anvil: the catalog of every
/// release the pin covers, the `ferrum.token.*` wording, the gateway
/// diagnostic headers Anvil's rules read, and the finding schema and fixtures.
fn assert_vocabularies_match_anvil(root: &Path, contracts: &Path) {
    let errors = read_json(&contracts.join("vocabularies/gateway-errors.json"));
    let headers = read_json(&contracts.join("vocabularies/gateway-headers.json"));
    for compatibility_id in PINNED_RELEASES {
        assert_catalog_matches_pin(root, compatibility_id, &errors);
    }
    let contract_tokens: BTreeSet<String> =
        errors["x_gateway_error_tokens"].as_array().unwrap().iter().map(|entry| entry["token"].as_str().unwrap().to_owned()).collect();

    let diagnostic_tokens: BTreeSet<String> = read_json(&root.join("catalog/diagnostics/findings.en.json"))["findings"]
        .as_object()
        .unwrap()
        .keys()
        .filter_map(|code| code.strip_prefix("ferrum.token.").map(str::to_owned))
        .collect();
    let (missing, extra) = differences(&contract_tokens, &diagnostic_tokens);
    assert!(missing.is_empty() && extra.is_empty(), "ferrum.token.* wording drift; missing: {missing:?}; extra: {extra:?}");

    // Compare the headers Anvil's Ferrum rules actually read. A gateway
    // diagnostic header still unreleased on the pin needs an explicit decision
    // when the pin changes.
    let unreleased: Vec<&str> = headers["headers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["role"] == "gateway_diagnostic" && entry["availability"] == "unreleased")
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert!(unreleased.is_empty(), "unreleased gateway diagnostic headers need an explicit decision: {unreleased:?}");
    // X-Ferrum-Diagnostic-Ref is released in Ferrum Edge v0.9.9 (#5845), and
    // Anvil reads it: a trusted profile's lookup resolves it (G01).
    let entries = headers["headers"].as_array().unwrap();
    let diagnostic_ref = entries.iter().find(|entry| entry["name"] == "X-Ferrum-Diagnostic-Ref").expect("X-Ferrum-Diagnostic-Ref");
    assert_eq!(diagnostic_ref["availability"], "v0.9.9", "X-Ferrum-Diagnostic-Ref is released in Ferrum Edge v0.9.9");
    assert_eq!(diagnostic_ref["role"], "gateway_diagnostic");
    assert_eq!(diagnostic_ref["name"].as_str().map(str::to_ascii_lowercase).as_deref(), Some(gateway_detail::REF_HEADER));
    let contract_headers: BTreeSet<String> = headers["headers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["role"] == "gateway_diagnostic")
        .map(|entry| entry["name"].as_str().unwrap().to_ascii_lowercase())
        .collect();
    let local_header_names: BTreeSet<String> =
        ["x-gateway-error", "x-gateway-upstream-status", gateway_detail::REF_HEADER].into_iter().map(String::from).collect();
    let (missing, extra) = differences(&contract_headers, &local_header_names);
    assert!(missing.is_empty() && extra.is_empty(), "gateway diagnostic header drift; missing: {missing:?}; extra: {extra:?}");

    let shared_schema = read_json(&contracts.join("schemas/diagnostic-finding/v1.schema.json"));
    let local_schema = read_json(&root.join("contracts/schemas/DiagnosticFinding.schema.json"));
    let without_contract_metadata = |value: Value| {
        let mut object: Map<String, Value> = value.as_object().unwrap().clone();
        object.remove("$id");
        object.remove("x-contract");
        Value::Object(object)
    };
    assert_eq!(
        without_contract_metadata(local_schema.clone()),
        without_contract_metadata(shared_schema.clone()),
        "local DiagnosticFinding schema differs from the contract schema after removing $id and x-contract"
    );

    // Every DiagnosticFinding fixture under the directory, so fixtures a newer
    // contracts revision adds are exercised too (the vendored set is fixed by
    // PIN).
    let validator = jsonschema::validator_for(&shared_schema).expect("DiagnosticFinding schema compiles");
    let fixtures = files_under(&contracts.join("fixtures/diagnostic-finding"), contracts);
    assert!(fixtures.iter().any(|fixture| fixture.contains("/valid/")), "no valid DiagnosticFinding fixture under {}", contracts.display());
    assert!(
        fixtures.iter().any(|fixture| fixture.contains("/invalid/")),
        "no invalid DiagnosticFinding fixture under {}",
        contracts.display()
    );
    for fixture in fixtures {
        let instance = read_json(&contracts.join(&fixture));
        if fixture.contains("/valid/") {
            assert!(validator.is_valid(&instance), "valid DiagnosticFinding fixture failed: {fixture}");
        } else {
            assert!(!validator.is_valid(&instance), "invalid DiagnosticFinding fixture unexpectedly passed: {fixture}");
        }
    }
}

fn enum_strings(value: &Value) -> BTreeSet<String> {
    value["enum"].as_array().expect("enum").iter().filter_map(|entry| entry.as_str().map(str::to_owned)).collect()
}

fn local(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// The pinned `ferrum.diagnostic_ref.v1` schema (Ferrum Edge v0.9.9) and
/// Anvil's lookup reader agree: the same closed vocabularies, and the pinned
/// fixtures are accepted or refused by both.
#[test]
fn pinned_diagnostic_ref_contract_matches_anvils_reader() {
    let vendor = try_vendored_dir(&repo_root()).unwrap_or_else(|error| panic!("{error}"));
    // Refuse a link or special file anywhere in the tree before reading any.
    files_under(&vendor, &vendor);
    assert_diagnostic_ref_contract_matches_anvils_reader(&vendor, Some(26));
}

/// The `ferrum.diagnostic_ref.v1` schema, error classes and fixtures in
/// `contracts` agree with Anvil's lookup reader. `fixture_count` pins the
/// number of fixtures for the vendored copy; ferrum-contracts `main` may add
/// some.
fn assert_diagnostic_ref_contract_matches_anvils_reader(vendor: &Path, fixture_count: Option<usize>) {
    let schema = read_json(&vendor.join("schemas/diagnostic-ref/v1.schema.json"));
    assert_eq!(schema["title"], gateway_detail::SCHEMA_VERSION);
    assert_eq!(enum_strings(&schema["properties"]["schema_version"]), local(&[gateway_detail::SCHEMA_VERSION]));
    assert_eq!(schema["properties"]["ref"]["pattern"], "^(fd1_[0-9a-f]{32}|fd2_[0-9a-f]{8}_[0-9a-f]{32})$");
    for reference in ["fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f", "fd2_1a2b3c4d_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f"] {
        assert!(gateway_detail::parse_ref(reference).is_some(), "Anvil must accept a schema reference: {reference}");
    }
    for reference in ["fd1_3F9C2A7E5B1D4C8A9E0F6B2D7C4A1E5F", "fd1_short"] {
        assert!(gateway_detail::parse_ref(reference).is_none(), "Anvil must reject a malformed reference: {reference}");
    }
    let defs = &schema["$defs"];
    let vocabularies = [
        ("protocol", &schema["properties"]["protocol"], &gateway_detail::PROTOCOLS[..]),
        ("gateway_error", &schema["properties"]["gateway_error"], &gateway_detail::TOKENS[..]),
        ("detail.backend_dispatch", &defs["Detail"]["properties"]["backend_dispatch"], &gateway_detail::DISPATCH[..]),
        ("detail.duration_bucket", &defs["Detail"]["properties"]["duration_bucket"], &gateway_detail::DURATION_BUCKETS[..]),
        ("detail.rejection_phase", &defs["Detail"]["properties"]["rejection_phase"], &gateway_detail::REJECTION_PHASES[..]),
        ("detail.route_timeout_phase", &defs["Detail"]["properties"]["route_timeout_phase"], &gateway_detail::ROUTE_TIMEOUT_PHASES[..]),
        ("rejection.source", &defs["Rejection"]["properties"]["source"], &gateway_detail::REJECTION_SOURCES[..]),
        ("attempts.backend_dispatch", &defs["Attempt"]["properties"]["backend_dispatch"], &gateway_detail::ATTEMPT_DISPATCH[..]),
        ("attempts.tls.failure", &defs["TlsDetail"]["properties"]["failure"], &gateway_detail::TLS_FAILURES[..]),
    ];
    for (field, contract, anvil) in vocabularies {
        let (missing, extra) = differences(&enum_strings(contract), &local(anvil));
        assert!(missing.is_empty() && extra.is_empty(), "{field} drift; missing: {missing:?}; extra: {extra:?}");
    }
    assert_eq!(defs["Detail"]["properties"]["attempts"]["maxItems"], gateway_detail::MAX_ATTEMPTS);
    // Anvil requires the keys the schema requires.
    let (missing, extra) = differences(&strings(&schema["required"]), &local(&gateway_detail::REQUIRED_KEYS));
    assert!(missing.is_empty() && extra.is_empty(), "required keys drift; missing: {missing:?}; extra: {extra:?}");
    let (missing, extra) = differences(&strings(&defs["Detail"]["required"]), &local(&gateway_detail::DETAIL_REQUIRED_KEYS));
    assert!(missing.is_empty() && extra.is_empty(), "detail required keys drift; missing: {missing:?}; extra: {extra:?}");
    // A record's error classes are confirmed within the pinned vocabulary plus
    // any unreleased Edge `main` classes Anvil already accepts ahead of the
    // next Edge release (`UPCOMING_ERROR_CLASSES`).
    let errors = read_json(&vendor.join("vocabularies/gateway-errors.json"));
    let classes: BTreeSet<String> =
        errors["error_classes"].as_array().unwrap().iter().map(|entry| entry["value"].as_str().unwrap().to_owned()).collect();
    let pinned = local(&gateway_detail::ERROR_CLASSES);
    let upcoming = local(&gateway_detail::UPCOMING_ERROR_CLASSES);
    let overlap: Vec<String> = pinned.intersection(&upcoming).cloned().collect();
    assert!(overlap.is_empty(), "UPCOMING_ERROR_CLASSES duplicates pinned ERROR_CLASSES: {overlap:?}");
    if fixture_count.is_some() {
        let (missing, extra) = differences(&classes, &pinned);
        assert!(missing.is_empty() && extra.is_empty(), "error class drift; missing: {missing:?}; extra: {extra:?}");
    } else {
        // ferrum-contracts `main` stays on the pinned release until a new Edge
        // release is cut, then promotes upcoming classes into `error_classes`.
        let accepted: BTreeSet<String> = pinned.union(&upcoming).cloned().collect();
        let missing_from_anvil: Vec<String> = classes.difference(&accepted).cloned().collect();
        let removed_from_contracts: Vec<String> = pinned.difference(&classes).cloned().collect();
        assert!(
            missing_from_anvil.is_empty() && removed_from_contracts.is_empty(),
            "contracts main error class drift; missing from Anvil: {missing_from_anvil:?}; removed from contracts: {removed_from_contracts:?}"
        );
    }

    // `created_at` must be an RFC 3339 time: assert formats, as the contract's own checks do.
    let validator = jsonschema::options().should_validate_formats(true).build(&schema).expect("diagnostic-ref schema compiles");
    let fixtures = files_under(&vendor.join("fixtures/diagnostic-ref"), vendor);
    if let Some(count) = fixture_count {
        assert_eq!(fixtures.len(), count, "{fixtures:?}");
    }
    assert!(!fixtures.is_empty(), "no diagnostic-ref fixtures under {}", vendor.display());
    for fixture in fixtures {
        let bytes = std::fs::read(vendor.join(&fixture)).unwrap();
        let instance: Value = serde_json::from_slice(&bytes).unwrap();
        let anvil = gateway_detail::parse_view(&bytes);
        if fixture.contains("/valid/") {
            assert!(validator.is_valid(&instance), "valid fixture failed: {fixture}");
            assert!(anvil.is_ok(), "Anvil refuses the valid fixture {fixture}: {anvil:?}");
        } else {
            assert!(!validator.is_valid(&instance), "invalid fixture unexpectedly passed: {fixture}");
            assert!(anvil.is_err(), "Anvil accepts the invalid fixture {fixture}");
        }
    }
}

/// The directory `.github/workflows/edge-main-drift.yml` fills with the files
/// Anvil vendors, read from ferrum-contracts `main` instead of the pinned tag.
fn contracts_main_dir() -> PathBuf {
    let dir = std::env::var_os("ANVIL_CONTRACTS_MAIN_DIR")
        .map(PathBuf::from)
        .expect("ANVIL_CONTRACTS_MAIN_DIR names a directory holding the ferrum-contracts main files");
    assert!(dir.join("vocabularies/gateway-errors.json").is_file(), "{} holds no ferrum-contracts files", dir.display());
    dir
}

/// Edge main early warning (ferrum-edge/ferrum-contracts#76): the pinned
/// vocabulary parity checks, against ferrum-contracts `main`, whose
/// vocabularies record what Edge `main` changes (`main_branch_delta`). Run
/// weekly by `.github/workflows/edge-main-drift.yml`; never a required check.
#[test]
#[ignore = "needs ANVIL_CONTRACTS_MAIN_DIR; run by .github/workflows/edge-main-drift.yml"]
fn contracts_main_vocabularies_match_anvil() {
    assert_vocabularies_match_anvil(&repo_root(), &contracts_main_dir());
}

/// The diagnostic-ref half of the Edge main early warning.
#[test]
#[ignore = "needs ANVIL_CONTRACTS_MAIN_DIR; run by .github/workflows/edge-main-drift.yml"]
fn contracts_main_diagnostic_ref_matches_anvils_reader() {
    assert_diagnostic_ref_contract_matches_anvils_reader(&contracts_main_dir(), None);
}

/// Every `const NAME: &str = "value";` in a Rust source, by name.
fn rust_str_consts(source: &str) -> BTreeMap<String, String> {
    let mut consts = BTreeMap::new();
    for line in source.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("pub const ").or_else(|| line.strip_prefix("const ")) else { continue };
        let Some((name, rest)) = rest.split_once(':') else { continue };
        let Some(value) = rest.trim().strip_prefix("&str = \"").and_then(|value| value.strip_suffix("\";")) else { continue };
        consts.insert(name.trim().to_owned(), value.to_owned());
    }
    consts
}

/// Edge's closed `X-Gateway-Error` vocabulary, read from `src/retry.rs`:
/// the entries of `HTTP_OBSERVABILITY_ERROR_CLASSES`, each a string literal
/// or an `OBS_*` constant resolved to its value.
fn edge_gateway_error_tokens(retry_rs: &str) -> BTreeSet<String> {
    const DECLARATION: &str = "pub const HTTP_OBSERVABILITY_ERROR_CLASSES: &[&str] = &[";
    let start = retry_rs.find(DECLARATION).expect("HTTP_OBSERVABILITY_ERROR_CLASSES in src/retry.rs") + DECLARATION.len();
    let end = start + retry_rs[start..].find("];").expect("end of HTTP_OBSERVABILITY_ERROR_CLASSES");
    let consts = rust_str_consts(retry_rs);
    let entries: String = retry_rs[start..end].lines().filter(|line| !line.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    entries
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| match entry.strip_prefix('"').and_then(|literal| literal.strip_suffix('"')) {
            Some(literal) => literal.to_owned(),
            None => consts.get(entry).unwrap_or_else(|| panic!("src/retry.rs: unresolved token constant {entry}")).clone(),
        })
        .collect()
}

/// Edge's `ErrorClass` labels, read from `ErrorClass::as_str` in `src/retry.rs`.
fn edge_error_classes(retry_rs: &str) -> BTreeSet<String> {
    let start = retry_rs.find("impl ErrorClass {").expect("impl ErrorClass in src/retry.rs");
    let body = &retry_rs[start..];
    let body = &body[body.find("fn as_str(").expect("ErrorClass::as_str in src/retry.rs")..];
    let body = &body[..body.find("\n    }\n").expect("end of ErrorClass::as_str")];
    let classes: BTreeSet<String> = body
        .lines()
        .filter_map(|line| line.split_once("=> \"").map(|(_, label)| label.trim_end_matches(',').trim_end_matches('"').to_owned()))
        .collect();
    assert!(!classes.is_empty(), "ErrorClass::as_str in src/retry.rs names no label");
    classes
}

/// Shaped like Edge's `src/retry.rs`, comments included.
const RETRY_RS_EXCERPT: &str = r#"
impl ErrorClass {
    /// Stable snake_case label.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConnectionTimeout => "connection_timeout",
            Self::RequestHeaderTooLarge => "request_header_too_large",
            Self::RequestError => "request_error",
        }
    }
}

pub const OBS_CONNECTION_FAILURE: &str = "connection_failure";
/// A comment between constants.
pub const OBS_LOOP_DETECTED: &str = "loop_detected";

pub const HTTP_OBSERVABILITY_ERROR_CLASSES: &[&str] = &[
    OBS_CONNECTION_FAILURE,
    // a comment inside the array
    OBS_LOOP_DETECTED,
    "literal_token",
];
"#;

#[test]
fn edge_retry_rs_vocabularies_parse() {
    assert_eq!(edge_gateway_error_tokens(RETRY_RS_EXCERPT), local(&["connection_failure", "loop_detected", "literal_token"]));
    assert_eq!(edge_error_classes(RETRY_RS_EXCERPT), local(&["connection_timeout", "request_header_too_large", "request_error"]));
}

#[test]
#[should_panic(expected = "unresolved token constant OBS_NEW")]
fn edge_retry_rs_refuses_an_unresolvable_token() {
    edge_gateway_error_tokens(&RETRY_RS_EXCERPT.replace("\"literal_token\",", "OBS_NEW,"));
}

/// Edge main early warning (ferrum-edge/ferrum-contracts#76): the
/// `X-Gateway-Error` tokens and `ErrorClass` labels Edge `main` actually
/// emits, from its `src/retry.rs` at the checked commit, against Anvil's
/// lookup reader and diagnostic wording. ferrum-contracts' vocabularies
/// describe the release and record main's changes only in prose
/// (`main_branch_delta.summary`), so they cannot show a value main adds.
#[test]
#[ignore = "needs ANVIL_EDGE_MAIN_RETRY_RS; run by .github/workflows/edge-main-drift.yml"]
fn edge_main_vocabulary_matches_anvils_reader() {
    let path =
        std::env::var_os("ANVIL_EDGE_MAIN_RETRY_RS").map(PathBuf::from).expect("ANVIL_EDGE_MAIN_RETRY_RS names Edge main's src/retry.rs");
    let retry_rs = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    let tokens = edge_gateway_error_tokens(&retry_rs);
    let (missing, extra) = differences(&tokens, &local(&gateway_detail::TOKENS));
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Edge main X-Gateway-Error tokens vs Anvil's reader; missing: {missing:?}; extra: {extra:?}"
    );
    let diagnostic_tokens: BTreeSet<String> = read_json(&repo_root().join("catalog/diagnostics/findings.en.json"))["findings"]
        .as_object()
        .unwrap()
        .keys()
        .filter_map(|code| code.strip_prefix("ferrum.token.").map(str::to_owned))
        .collect();
    let (missing, extra) = differences(&tokens, &diagnostic_tokens);
    assert!(missing.is_empty() && extra.is_empty(), "Edge main tokens vs ferrum.token.* wording; missing: {missing:?}; extra: {extra:?}");
    let classes = edge_error_classes(&retry_rs);
    let accepted: BTreeSet<String> =
        local(&gateway_detail::ERROR_CLASSES).into_iter().chain(local(&gateway_detail::UPCOMING_ERROR_CLASSES)).collect();
    let (missing, extra) = differences(&classes, &accepted);
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Edge main ErrorClass labels vs Anvil's reader; missing: {missing:?}; extra: {extra:?}"
    );
}

const HASH_A: &str = "ae768167c796e60919bf4a135018089db94c73885df3465384506b9ab775d2fe";
const HASH_B: &str = "1e6bfba4742fcc33387c0d5108692c30b984e343d0278684cc4e52447b0ea8eb";

fn pin_text(rows: &[&str]) -> String {
    let mut text = String::from("tag contracts-edge-0.9.20\ncommit 39da322083044c2e92617209e62983c92387f0ad\n");
    for row in rows {
        text.push_str(row);
        text.push('\n');
    }
    text
}

fn refusal(text: &str) -> String {
    parse_pin(text).expect_err("PIN accepted")
}

#[test]
fn a_canonical_pin_parses() {
    let pin = parse_pin(&pin_text(&[&format!("{HASH_A}  a-b/x.json"), &format!("{HASH_B}  a/x.json")])).unwrap();
    assert_eq!(pin.tag, "contracts-edge-0.9.20");
    assert_eq!(pin.commit, "39da322083044c2e92617209e62983c92387f0ad");
    assert_eq!(pin.edge_version, None);
    assert_eq!(pin.rows, [("a-b/x.json".to_owned(), HASH_A.to_owned()), ("a/x.json".to_owned(), HASH_B.to_owned())]);
    let with_edge = format!(
        "tag contracts-edge-0.9.9-r2\ncommit 39da322083044c2e92617209e62983c92387f0ad\nedge_version v0.9.10\n{HASH_A}  vocabularies/gateway-errors.json\n"
    );
    let pin = parse_pin(&with_edge).unwrap();
    assert_eq!((pin.tag.as_str(), pin.edge_version.as_deref()), ("contracts-edge-0.9.9-r2", Some("v0.9.10")));
}

#[test]
fn a_duplicate_or_unsorted_row_is_refused() {
    let duplicate = refusal(&pin_text(&[&format!("{HASH_A}  a/x.json"), &format!("{HASH_B}  a/x.json")]));
    assert!(duplicate.contains("repeats"), "{duplicate}");
    let unsorted = refusal(&pin_text(&[&format!("{HASH_A}  b.json"), &format!("{HASH_B}  a.json")]));
    assert!(unsorted.contains("out of order"), "{unsorted}");
    // Whole strings compare byte by byte: `a-b/x` sorts before `a/x`.
    let by_component = refusal(&pin_text(&[&format!("{HASH_A}  a/x.json"), &format!("{HASH_B}  a-b/x.json")]));
    assert!(by_component.contains("out of order"), "{by_component}");
}

#[test]
fn a_legacy_or_malformed_row_is_refused() {
    for row in [
        format!("sha256 {HASH_A} a.json"),
        format!("{HASH_A} a.json"),
        format!("{HASH_A}   a.json"),
        format!("{}  a.json", HASH_A.to_ascii_uppercase()),
        format!("{}  a.json", &HASH_A[1..]),
        format!("{HASH_A}  /a.json"),
        format!("{HASH_A}  a//b.json"),
        format!("{HASH_A}  a/../b.json"),
        format!("{HASH_A}  a/./b.json"),
        format!("{HASH_A}  a/"),
        format!("{HASH_A}  a b.json"),
        format!("{HASH_A}  a.json "),
        format!("{HASH_A}  PIN"),
        String::new(),
        "# comment".to_owned(),
    ] {
        let error = refusal(&pin_text(&[&row]));
        assert!(error.contains("PIN line 3"), "{row:?}: {error}");
    }
    assert!(refusal(&pin_text(&[&format!("{HASH_A}  PIN")])).contains("names PIN itself"));
}

#[test]
fn a_malformed_header_or_layout_is_refused() {
    let row = format!("{HASH_A}  a.json\n");
    let commit = "commit 39da322083044c2e92617209e62983c92387f0ad\n";
    for text in [
        format!("{commit}tag contracts-edge-0.9.20\n{row}"),
        format!("tag contracts-edge-0.9.20\ntag contracts-edge-0.9.20\n{commit}{row}"),
        format!("tag  contracts-edge-0.9.20\n{commit}{row}"),
        format!("tag contracts-edge-0.9.20-r1\n{commit}{row}"),
        format!("tag contracts-edge-0.9.20-r01\n{commit}{row}"),
        format!("tag v0.9.20\n{commit}{row}"),
        format!("tag contracts-edge-0.9.20\ncommit 39DA322083044C2E92617209E62983C92387F0AD\n{row}"),
        format!("tag contracts-edge-0.9.20\n{commit}edge_version 0.9.20\n{row}"),
        format!("tag contracts-edge-0.9.20\n{commit}edge_version v0.9.20\nedge_version v0.9.20\n{row}"),
        format!("tag contracts-edge-0.9.20\n{commit}{row}edge_version v0.9.20\n"),
        format!("tag contracts-edge-0.9.20\n{commit}"),
        format!("tag contracts-edge-0.9.20\n{commit}{}", row.trim_end()),
        format!("tag contracts-edge-0.9.20\r\n{commit}{row}"),
        format!("\u{feff}tag contracts-edge-0.9.20\n{commit}{row}"),
        format!("tag contracts-edge-0.9.20\n{commit}\n{row}"),
        format!("unknown value\ntag contracts-edge-0.9.20\n{commit}{row}"),
    ] {
        assert!(parse_pin(&text).is_err(), "accepted {text:?}");
    }
}

/// A fresh directory under the system temporary directory, holding one
/// regular file, `schemas/a.json`.
fn scratch_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("anvil-contracts-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(dir.join("schemas")).unwrap();
    std::fs::write(dir.join("schemas/a.json"), b"{}").unwrap();
    dir
}

#[test]
fn a_regular_tree_is_listed() {
    let dir = scratch_dir("regular");
    let listed = try_files_under(&dir, &dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(listed.unwrap(), BTreeSet::from(["schemas/a.json".to_owned()]));
}

#[cfg(unix)]
#[test]
fn a_linked_scan_root_is_refused() {
    let dir = scratch_dir("root");
    let link = dir.with_extension("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let as_base = try_files_under(&link, &link);
    let as_parent = try_files_under(&link.join("schemas"), &link);
    let mut slashed = link.clone().into_os_string();
    slashed.push("/");
    let slashed = PathBuf::from(slashed);
    let with_slash = try_files_under(&slashed, &slashed);
    let with_dot = try_files_under(&link.join("."), &link.join("."));
    std::fs::remove_file(&link).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    for listed in [as_base, as_parent, with_slash, with_dot] {
        let error = listed.expect_err("a linked root was followed");
        assert!(error.contains("symbolic link"), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn a_linked_contracts_parent_is_refused() {
    let dir = scratch_dir("parent");
    std::fs::create_dir_all(dir.join("moved/ferrum-contracts")).unwrap();
    std::os::unix::fs::symlink(dir.join("moved"), dir.join("contracts")).unwrap();
    let linked = try_vendored_dir(&dir);
    std::fs::remove_file(dir.join("contracts")).unwrap();
    std::fs::rename(dir.join("moved"), dir.join("contracts")).unwrap();
    let real = try_vendored_dir(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    let error = linked.expect_err("a linked contracts directory was followed");
    assert!(error.contains("symbolic link"), "{error}");
    assert_eq!(real.unwrap(), dir.join("contracts/ferrum-contracts"));
}

/// A `\` in a Unix file name is part of the name, not a separator, so such
/// a file never stands in for the pinned one it resembles.
#[cfg(unix)]
#[test]
fn a_backslash_in_a_file_name_is_not_a_separator() {
    let dir = scratch_dir("backslash");
    std::fs::write(dir.join("schemas\\a.json"), b"{}").unwrap();
    let listed = try_files_under(&dir, &dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(listed.unwrap(), BTreeSet::from(["schemas/a.json".to_owned(), "schemas\\a.json".to_owned()]));
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_under_the_vendored_tree_is_refused() {
    for (name, target) in [("file", "schemas/a.json"), ("dir", "schemas")] {
        let dir = scratch_dir(&format!("link-{name}"));
        std::os::unix::fs::symlink(dir.join(target), dir.join("linked")).unwrap();
        let listed = try_files_under(&dir, &dir);
        std::fs::remove_dir_all(&dir).unwrap();
        let error = listed.expect_err("a symbolic link was followed");
        assert!(error.contains("symbolic link"), "{error}");
    }
}
