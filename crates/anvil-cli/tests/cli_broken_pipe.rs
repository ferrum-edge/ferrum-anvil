//! A reader that closes `anvil`'s stdout early (`anvil … | head -1`,
//! `| grep -q`, `| true`) ends the output quietly: no panic text and the
//! command's own exit code, not 101 (#687).
#![cfg(unix)]

use anvil_app::profiles::ProfileManager;
use anvil_storage::KdfParams;
use std::process::{Command, Stdio};

const PASS: &str = "cli-broken-pipe-passphrase-1";

#[test]
fn a_closed_stdout_is_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let pm = ProfileManager::new(dir.path());
    pm.create_passphrase("ci", PASS, KdfParams::testing()).unwrap();

    // The read end is closed before the process starts, so its first write
    // to stdout fails with EPIPE every time (no race with a reader).
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let o = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(dir.path())
        .args(["profile", "list"])
        .env("ANVIL_PASSPHRASE", PASS)
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!stderr.contains("panicked"), "a closed pipe must not panic: {stderr}");
    assert_eq!(o.status.code(), Some(0), "the command's own exit code, not 101: {stderr}");
}
