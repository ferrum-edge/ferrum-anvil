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

    // Without a review code, trust only shows what would be trusted, with
    // the code; nothing is sent and nothing is marked.
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let shown = text(&o);
    assert!(shown.contains("destinations: ") && shown.contains(&f.addr.to_string()), "{shown}");
    assert!(shown.contains("workload: 4 iterations") && shown.contains("is not trusted yet"), "{shown}");
    assert!(shown.contains("each iteration sends: 1 request in sequence"), "{shown}");
    let code = review_code(&o);
    assert!(!app(data).load_plans(&ws).unwrap()[0].trusted);

    // A wrong code, or a code for a version that was since replaced, trusts
    // nothing.
    let o = anvil(data, &["load", "trust", "Audit", "smoke", "--reviewed", "0000000000000000"]).await;
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("changed since it was reviewed"), "{}", text(&o));
    {
        let app = app(data);
        let mut p = app.load_plans(&ws).unwrap().remove(0);
        p.seed += 1;
        app.save_load_plan(p).unwrap();
    }
    let o = anvil(data, &["load", "trust", "Audit", "smoke", "--reviewed", &code]).await;
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(!app(data).load_plans(&ws).unwrap()[0].trusted);
    // So is a code shown before a request the plan sends was changed, even
    // when its destination (and so the summary) stays the same.
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    let code = review_code(&o);
    {
        let app = app(data);
        let mut r = app.requests(&ws).unwrap().remove(0);
        r.spec.url = f.url("/echo?changed=1");
        app.save_request(r).unwrap();
    }
    let o = anvil(data, &["load", "trust", "Audit", "smoke", "--reviewed", &code]).await;
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(!app(data).load_plans(&ws).unwrap()[0].trusted);
    // The store-level step is atomic: a stale copy is refused, not saved.
    {
        let app = app(data);
        let stale = app.load_plans(&ws).unwrap().remove(0);
        let mut p = stale.clone();
        p.seed += 1;
        app.save_load_plan(p).unwrap();
        assert!(app.trust_load_plan(&stale).is_err());
        assert!(!app.load_plans(&ws).unwrap()[0].trusted);
    }
    assert_eq!(f.log.count_requests(), 0);

    // The code of the version as it now stands trusts it.
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    let code = review_code(&o);
    let o = anvil(data, &["load", "trust", "Audit", "smoke", "--reviewed", &code]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("is now trusted"), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 0);
    assert!(app(data).load_plans(&ws).unwrap()[0].trusted);
    let o = anvil(data, &["load", "list", "Audit"]).await;
    assert!(!text(&o).contains("review before running"), "{}", text(&o));

    // It runs now, and trusting it again changes nothing.
    let o = anvil(data, &["load", "run", "Audit", "smoke", "--i-am-authorized"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 4);
    let o = anvil(data, &["load", "trust", "Audit", "smoke"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("already trusted"), "{}", text(&o));

    // A held workload's review shows how long it runs (the warm-up is its
    // start, not added to it), not only its rate.
    let o =
        anvil(data, &["load", "create", "Audit", "held", "--request", "Ping", "--rate", "5", "--duration", "600", "--warmup", "30"]).await;
    assert!(o.status.success(), "{}", text(&o));
    let o = anvil(data, &["load", "trust", "Audit", "held"]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("duration: 600 s (warm-up included)"), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 4);
}

/// The review code a `load trust` without `--reviewed` printed.
fn review_code(o: &Output) -> String {
    let out = String::from_utf8_lossy(&o.stdout);
    let code = out.split("--reviewed ").nth(1).unwrap_or_else(|| panic!("no review code: {}", text(o)));
    code.trim().to_string()
}
