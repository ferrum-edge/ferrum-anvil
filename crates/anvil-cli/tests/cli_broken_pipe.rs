//! A reader that closes `anvil`'s stdout early (`anvil … | head -1`,
//! `| grep -q`, `| true`) ends the output quietly: no panic text and the
//! command's own exit code, not 101 (#687).
#![cfg(unix)]

use anvil_app::profiles::ProfileManager;
use anvil_storage::KdfParams;
use std::process::{Command, Output, Stdio};

const PASS: &str = "cli-broken-pipe-passphrase-1";

/// Runs `anvil <args>` with a stdout whose read end is closed before the
/// process starts, so its first write to stdout fails with EPIPE every time
/// (no race with a reader).
fn with_closed_stdout(data: &std::path::Path, args: &[&str]) -> Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("ANVIL_PASSPHRASE", PASS)
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[test]
fn a_closed_stdout_is_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    ProfileManager::new(dir.path()).create_passphrase("ci", PASS, KdfParams::testing()).unwrap();
    let o = with_closed_stdout(dir.path(), &["profile", "list"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!stderr.contains("panicked"), "a closed pipe must not panic: {stderr}");
    assert_eq!(o.status.code(), Some(0), "the command's own exit code, not 101: {stderr}");
}

/// The one-time recovery key is the exception: if it cannot be printed the
/// command fails and says how to replace it, rather than exiting 0 with the
/// key lost.
#[test]
fn an_undelivered_recovery_key_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let o = with_closed_stdout(dir.path(), &["profile", "create", "ci"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(o.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("recovery key could not be printed") && stderr.contains("rotate-key"), "{stderr}");
}
