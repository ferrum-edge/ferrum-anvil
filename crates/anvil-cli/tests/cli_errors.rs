//! How the real binary prints an error: one line, each sentence once, and
//! the local-error exit code.

use anvil_app::profiles::ProfileManager;
use anvil_storage::KdfParams;
use std::path::Path;
use std::process::{Command, Output};

const PASS: &str = "cli-errors-passphrase-1";

fn anvil(data: &Path, passphrase: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("ANVIL_PASSPHRASE", passphrase)
        .env_remove("ANVIL_EXPORT_PASSPHRASE")
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .output()
        .unwrap()
}

#[test]
fn a_wrong_passphrase_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();

    let out = anvil(&data, "not-the-passphrase-1", &["workspace", "list"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr, "error: the passphrase or recovery key is not correct\n");

    // The right passphrase still opens the profile.
    let out = anvil(&data, PASS, &["workspace", "list"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_modified_bundle_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();
    let out = anvil(&data, PASS, &["workspace", "create", "W"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bundle = dir.path().join("w.anvil");
    let out = anvil(&data, PASS, &["export", "--workspace", "W", "--mode", "share", "--out", bundle.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // Rewrite workspace/objects.json without updating checksums.json.
    let tampered = dir.path().join("tampered.anvil");
    {
        let mut src = zip::ZipArchive::new(std::fs::File::open(&bundle).unwrap()).unwrap();
        let mut dst = zip::ZipWriter::new(std::fs::File::create(&tampered).unwrap());
        for i in 0..src.len() {
            let mut f = src.by_index(i).unwrap();
            let name = f.name().unwrap().to_string();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut bytes).unwrap();
            if name == "workspace/objects.json" {
                bytes.push(b' ');
            }
            dst.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut dst, &bytes).unwrap();
        }
        dst.finish().unwrap();
    }
    let out = anvil(&data, PASS, &["import", tampered.to_str().unwrap(), "--dry-run"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr.trim_end();
    assert!(line.starts_with("error: integrity check failed for 'workspace/objects.json'"), "{stderr}");
    assert_eq!(line.matches("integrity check failed").count(), 1, "{stderr}");
}
