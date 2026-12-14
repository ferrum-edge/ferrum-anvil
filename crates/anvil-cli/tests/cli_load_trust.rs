//! `anvil load trust` end to end: an imported load plan (untrusted) is
//! refused by `anvil load run` until it is reviewed and marked as yours; the
//! real binary, a real profile on disk and a real fixture (#714).

use anvil_app::App;
use anvil_app::profiles::{ProfileManager, Unlock};
use anvil_domain::Id;
use anvil_domain::request::RequestSpec;
use anvil_storage::KdfParams;
use std::path::Path;
use std::process::Output;

const PASS: &str = "cli-load-trust-passphrase-1";

fn app(root: &Path) -> App {
    let s = ProfileManager::new(root).list().into_iter().next().unwrap();
    let (h, key) = ProfileManager::unlock(&s.dir, Unlock::Passphrase(PASS)).unwrap();
    App::open(s.dir, h, key).unwrap()
}

/// A profile whose workspace `Audit` holds the request `Ping` to `url`.
fn setup(root: &Path, url: &str) -> Id {
    let pm = ProfileManager::new(root);
    let (s, dek, _) = pm.create_passphrase("ci", PASS, KdfParams::testing()).unwrap();
    let h = anvil_storage::vault::read_header(&s.dir).unwrap();
    let app = App::open(s.dir, h, dek).unwrap();
    let ws = app.create_workspace("Audit").unwrap();
    app.create_request(&ws.meta.id, None, "Ping", RequestSpec::http("GET", url)).unwrap();
    ws.meta.id
}

async fn anvil(data: &Path, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("ANVIL_PASSPHRASE", PASS)
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .output()
        .await
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_imported_load_plan_runs_once_reviewed_and_trusted() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = root.path();
    let ws = setup(data, &f.url("/echo"));
    let o = anvil(data, &["load", "create", "Audit", "smoke", "--request", "Ping", "--iterations", "4", "--concurrency", "1"]).await;
    assert!(o.status.success(), "{}", text(&o));
    // What a bundle import leaves behind: the same plan, untrusted.
    {
        let app = app(data);
        let mut p = app.load_plans(&ws).unwrap().into_iter().find(|p| p.name == "smoke").unwrap();
        p.trusted = false;
        app.save_load_plan(p).unwrap();
    }
    let o = anvil(data, &["load", "list", "Audit"]).await;
    assert!(text(&o).contains("(imported — review before running)"), "{}", text(&o));

    // Refused, naming the way out; nothing is sent.
    let o = anvil(data, &["load", "run", "Audit", "smoke", "--i-am-authorized"]).await;
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("anvil load trust"), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 0);

    // Trusting shows what is trusted (as the preflight does), sends nothing.
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let shown = text(&o);
    assert!(shown.contains("destinations: ") && shown.contains(&f.addr.to_string()), "{shown}");
    assert!(shown.contains("workload: ") && shown.contains("is now trusted"), "{shown}");
    assert_eq!(f.log.count_requests(), 0);
    assert!(app(data).load_plans(&ws).unwrap().iter().all(|p| p.trusted));
    let o = anvil(data, &["load", "list", "Audit"]).await;
    assert!(!text(&o).contains("review before running"), "{}", text(&o));

    // It runs now, and trusting it again changes nothing.
    let o = anvil(data, &["load", "run", "Audit", "smoke", "--i-am-authorized"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 4);
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("already trusted"), "{}", text(&o));

    // A held workload's review shows how long it is held, not only its rate.
    let o =
        anvil(data, &["load", "create", "Audit", "held", "--request", "Ping", "--rate", "5", "--duration", "600", "--warmup", "30"]).await;
    assert!(o.status.success(), "{}", text(&o));
    let o = anvil(data, &["load", "trust", "Audit", "held"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("duration: up to 630 s"), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 4);
}
