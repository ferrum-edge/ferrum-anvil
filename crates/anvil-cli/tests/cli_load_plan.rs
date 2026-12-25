//! `anvil load create --rate` and `--vus` end to end: the real binary and a
//! real profile on disk. The saved plan holds the target for `--duration`
//! from the start instead of ramping up from 0. Nothing is sent.

use anvil_app::App;
use anvil_app::profiles::{ProfileManager, Unlock};
use anvil_domain::Id;
use anvil_domain::load::{Stage, Workload};
use anvil_domain::request::RequestSpec;
use anvil_load::schedule;
use anvil_storage::KdfParams;
use std::path::Path;
use std::process::{Command, Output};

const PASS: &str = "cli-load-plan-passphrase-1";

/// A profile whose workspace `Audit` holds the request `Ping`. Returns the
/// id of `Audit`.
fn setup(root: &Path) -> Id {
    let pm = ProfileManager::new(root);
    let (s, dek, _) = pm.create_passphrase("ci", PASS, KdfParams::testing()).unwrap();
    let h = anvil_storage::vault::read_header(&s.dir).unwrap();
    let app = App::open(s.dir, h, dek).unwrap();
    let ws = app.create_workspace("Audit").unwrap();
    app.create_request(&ws.meta.id, None, "Ping", RequestSpec::http("GET", "https://ping.example.invalid/")).unwrap();
    ws.meta.id
}

fn anvil(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("ANVIL_PASSPHRASE", PASS)
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// The workload of the plan `name` saved in `ws`, read back through App.
fn workload(root: &Path, ws: &Id, name: &str) -> Workload {
    let s = ProfileManager::new(root).list().into_iter().next().unwrap();
    let (h, key) = ProfileManager::unlock(&s.dir, Unlock::Passphrase(PASS)).unwrap();
    let app = App::open(s.dir, h, key).unwrap();
    app.load_plans(ws).unwrap().into_iter().find(|p| p.name == name).unwrap().workload
}

fn assert_held(stages: &[Stage], target: u64, duration: u64) {
    let n = target as f64;
    let d = duration as f64;
    assert_eq!(schedule::total_secs(stages), Some(duration), "{stages:?}");
    assert_eq!(schedule::target_at(stages, 0.0), n, "held from the start: {stages:?}");
    assert_eq!(schedule::target_at(stages, d / 2.0), n, "held at the midpoint: {stages:?}");
    assert_eq!(schedule::vus_at(stages, 0.0), target, "{stages:?}");
}

#[test]
fn rate_and_vus_hold_the_target_for_the_duration() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let ws = setup(data);

    let o = anvil(data, &["load", "create", "Audit", "Rate", "--request", "Ping", "--rate", "100", "--duration", "20"]);
    assert!(o.status.success(), "{}", text(&o));
    match workload(data, &ws, "Rate") {
        Workload::OpenArrivalRate { stages, .. } => {
            assert_held(&stages, 100, 20);
            assert_eq!(schedule::planned_arrivals(&stages), 2_000.0, "{stages:?}");
            assert_eq!(schedule::Arrivals::new(&stages).count(), 2_000, "{stages:?}");
        }
        w => panic!("--rate makes an open workload: {w:?}"),
    }

    let o = anvil(data, &["load", "create", "Audit", "Users", "--request", "Ping", "--vus", "100", "--duration", "20"]);
    assert!(o.status.success(), "{}", text(&o));
    match workload(data, &ws, "Users") {
        Workload::ClosedVirtualUsers { stages, .. } => {
            assert_held(&stages, 100, 20);
            // The same stages as an open workload would plan N·D arrivals.
            assert_eq!(schedule::planned_arrivals(&stages), 2_000.0, "{stages:?}");
        }
        w => panic!("--vus makes a closed workload: {w:?}"),
    }
}

fn load_plans(root: &Path, ws: &Id) -> Vec<anvil_domain::load::LoadPlan> {
    let s = ProfileManager::new(root).list().into_iter().next().unwrap();
    let (h, key) = ProfileManager::unlock(&s.dir, Unlock::Passphrase(PASS)).unwrap();
    let app = App::open(s.dir, h, key).unwrap();
    app.load_plans(ws).unwrap()
}

#[test]
fn find_plan_prefers_exact_uuid_matches_unicode_case_and_refuses_ambiguous_names() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let ws = setup(data);

    // Two plans with the same name: lookup by name must refuse ambiguity and list both IDs.
    let o = anvil(data, &["load", "create", "Audit", "DupPlan", "--request", "Ping", "--iterations", "1"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = anvil(data, &["load", "create", "Audit", "DupPlan", "--request", "Ping", "--iterations", "2"]);
    assert!(o.status.success(), "{}", text(&o));
    let dups: Vec<_> = load_plans(data, &ws).into_iter().filter(|p| p.name == "DupPlan").collect();
    assert_eq!(dups.len(), 2);

    let o = anvil(data, &["load", "preflight", "Audit", "DupPlan"]);
    assert!(!o.status.success(), "ambiguous duplicate name must be refused: {}", text(&o));
    let err = text(&o);
    assert!(err.contains(&dups[0].id.to_string()) && err.contains(&dups[1].id.to_string()), "must list both matching IDs: {err}");

    // Selecting either duplicate by its exact UUID succeeds.
    let target = &dups[1];
    let o = anvil(data, &["load", "preflight", "Audit", &target.id.to_string()]);
    assert!(o.status.success(), "exact UUID selection must succeed: {}", text(&o));

    // A plan whose name equals another plan's UUID must never shadow that UUID.
    let target_id = target.id.to_string();
    let o = anvil(data, &["load", "create", "Audit", &target_id, "--request", "Ping", "--iterations", "99"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = anvil(data, &["load", "preflight", "Audit", &target_id]);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(out.contains("2 iterations"), "UUID must select the 2-iteration owner, not the 99-iteration impostor: {out}");

    // Unicode case-insensitive matching via `names_match`.
    let o = anvil(data, &["load", "create", "Audit", "Café", "--request", "Ping", "--iterations", "3"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = anvil(data, &["load", "preflight", "Audit", "CAFÉ"]);
    assert!(o.status.success(), "Unicode case-insensitive plan lookup must succeed: {}", text(&o));
}

#[test]
fn abort_failure_pct_rejects_out_of_range_and_overflow_values() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let ws = setup(data);

    for (name, pct, expected_permille) in [("Zero", "0", 0u32), ("Half", "50", 500u32), ("Full", "100", 1000u32)] {
        let o = anvil(data, &["load", "create", "Audit", name, "--request", "Ping", "--iterations", "5", "--abort-failure-pct", pct]);
        assert!(o.status.success(), "{pct}: {}", text(&o));
        let saved = load_plans(data, &ws).into_iter().find(|p| p.name == name).unwrap();
        assert_eq!(saved.abort.as_ref().unwrap().max_failure_permille, expected_permille);
    }

    for invalid in ["101", "429496730", "-1", "NaN", "inf", "50.5"] {
        let plan_name = format!("Bad_{invalid}");
        let o =
            anvil(data, &["load", "create", "Audit", &plan_name, "--request", "Ping", "--iterations", "5", "--abort-failure-pct", invalid]);
        assert!(!o.status.success(), "invalid --abort-failure-pct {invalid} must be rejected: {}", text(&o));
        assert!(!load_plans(data, &ws).iter().any(|p| p.name == plan_name), "rejected --abort-failure-pct {invalid} must not save a plan");
    }
}

/// `load create --help` names every load unit a plan can measure, the same
/// labels `load create` prints ("load unit: MCP sessions"), so a supported
/// protocol never reads as refused (#705).
#[test]
fn load_create_help_names_every_load_unit() {
    let dir = tempfile::tempdir().unwrap();
    let o = anvil(dir.path(), &["load", "create", "--help"]);
    assert!(o.status.success(), "{}", text(&o));
    // clap wraps the help at the terminal width; compare word sequences.
    let help = text(&o).split_whitespace().collect::<Vec<_>>().join(" ");
    for unit in
        ["HTTP requests", "unary gRPC calls", "gRPC or SSE streams", "WebSocket sessions", "TCP or UDP/DTLS exchanges", "MCP sessions"]
    {
        assert!(help.contains(unit), "`load create --help` must name {unit:?}: {help}");
    }
}

/// Every `--request` is resolved before the plan is saved: ids, names and
/// repeated keys keep their order, and one that names no request saves none.
#[test]
fn a_chain_keeps_its_order_and_a_missing_request_saves_no_plan() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let ws = setup(data);
    let (ping, pong) = {
        let s = ProfileManager::new(data).list().into_iter().next().unwrap();
        let (h, key) = ProfileManager::unlock(&s.dir, Unlock::Passphrase(PASS)).unwrap();
        let app = App::open(s.dir, h, key).unwrap();
        let folder = app.create_folder(&ws, None, "Table").unwrap().meta.id;
        let spec = RequestSpec::http("GET", "https://pong.example.invalid/");
        let pong = app.create_request(&ws, Some(folder), "Pong", spec).unwrap().meta.id;
        (app.find_request(&ws, "Ping").unwrap().meta.id, pong)
    };
    let id = pong.to_string();
    let create = |name: &str, last: &str| {
        let steps = ["--request", "table/pong", "--request", "PING", "--request", &id, "--request", last];
        anvil(data, &[&["load", "create", "Audit", name, "--iterations", "1"][..], &steps[..]].concat())
    };
    let o = create("Broken", "Table/Gone");
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("Table/Gone"), "{}", text(&o));
    assert!(load_plans(data, &ws).is_empty());
    let o = create("Chain", "Ping");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(load_plans(data, &ws)[0].chain, [pong, ping, pong, ping]);
}
