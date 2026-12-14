//! `anvil load run --json/--html/--csv` with a path that cannot be written:
//! refused before anything is sent (#715). The real binary, a real profile
//! on disk and a real fixture.

use anvil_app::App;
use anvil_app::profiles::ProfileManager;
use anvil_domain::request::RequestSpec;
use anvil_storage::KdfParams;
use std::path::Path;
use std::process::Output;

const PASS: &str = "cli-load-outputs-passphrase-1";

fn setup(root: &Path, url: &str) {
    let pm = ProfileManager::new(root);
    let (s, dek, _) = pm.create_passphrase("ci", PASS, KdfParams::testing()).unwrap();
    let h = anvil_storage::vault::read_header(&s.dir).unwrap();
    let app = App::open(s.dir, h, dek).unwrap();
    let ws = app.create_workspace("Audit").unwrap();
    app.create_request(&ws.meta.id, None, "Ping", RequestSpec::http("GET", url)).unwrap();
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
async fn an_unwritable_report_path_is_refused_before_any_traffic() {
    anvil_transport::init();
    anvil_fixtures::init();
    let f = anvil_fixtures::http::serve("127.0.0.1:0", None).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("profile");
    std::fs::create_dir(&data).unwrap();
    setup(&data, &f.url("/echo"));
    let o = anvil(&data, &["load", "create", "Audit", "smoke", "--request", "Ping", "--iterations", "3", "--concurrency", "1"]).await;
    assert!(o.status.success(), "{}", text(&o));

    let out = root.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let missing = root.path().join("no-such-dir").join("report.json");
    let fine = out.join("report.html");
    for (option, path) in [("--json", missing.as_path()), ("--csv", out.as_path())] {
        let o = anvil(
            &data,
            &["load", "run", "Audit", "smoke", "--i-am-authorized", option, path.to_str().unwrap(), "--html", fine.to_str().unwrap()],
        )
        .await;
        assert_eq!(o.status.code(), Some(3), "{option}: {}", text(&o));
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert!(stderr.contains(&format!("refusing to start: {option}")), "{option}: {stderr}");
        assert_eq!(f.log.count_requests(), 0, "{option}: nothing was sent");
        assert!(!fine.exists(), "{option}: the probe leaves no file behind");
    }
    assert!(!missing.parent().unwrap().exists());

    // Writable paths: the run goes ahead and writes every report.
    let json = out.join("report.json");
    let csv = out.join("summary.csv");
    let o = anvil(
        &data,
        &[
            "load",
            "run",
            "Audit",
            "smoke",
            "--i-am-authorized",
            "--json",
            json.to_str().unwrap(),
            "--html",
            fine.to_str().unwrap(),
            "--csv",
            csv.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(f.log.count_requests(), 3);
    assert!(String::from_utf8_lossy(&o.stdout).contains("Completed"), "{}", text(&o));
    for p in [&json, &fine, &csv] {
        assert!(std::fs::metadata(p).unwrap().len() > 0, "{}", p.display());
    }
}
