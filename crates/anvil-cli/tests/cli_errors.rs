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

/// A profile with workspace `W` holding one request, exported as a share
/// bundle (`w.anvil`) and as an encrypted bundle (`enc.anvil`).
fn exported(dir: &Path) -> std::path::PathBuf {
    let data = dir.join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();
    for args in [
        &["workspace", "create", "W"][..],
        &["add", "W", "R", "--url", "https://api.example.invalid/x"],
        &["export", "--workspace", "W", "--mode", "share", "--out", dir.join("w.anvil").to_str().unwrap()],
    ] {
        let out = anvil(&data, PASS, args);
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(&data)
        .args(["export", "--workspace", "W", "--mode", "encrypted", "--out", dir.join("enc.anvil").to_str().unwrap()])
        .env("ANVIL_PASSPHRASE", PASS)
        .env("ANVIL_EXPORT_PASSPHRASE", "right-export-passphrase-1")
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    data
}

/// Copy the bundle `src` to `dst`, passing `workspace/objects.json` through
/// `edit`, and with `fix_checksums` record its new digest in checksums.json.
fn rewrite(src: &Path, dst: &Path, edit: impl Fn(&mut Vec<u8>), fix_checksums: bool) {
    let mut src = zip::ZipArchive::new(std::fs::File::open(src).unwrap()).unwrap();
    let mut files = Vec::new();
    for i in 0..src.len() {
        let mut f = src.by_index(i).unwrap();
        let name = f.name().unwrap().to_string();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut bytes).unwrap();
        if name == "workspace/objects.json" {
            edit(&mut bytes);
        }
        files.push((name, bytes));
    }
    if fix_checksums {
        let digest = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&files.iter().find(|(n, _)| n == "workspace/objects.json").unwrap().1))
        };
        let (_, sums) = files.iter_mut().find(|(n, _)| n == "checksums.json").unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(sums).unwrap();
        v["workspace/objects.json"] = digest.into();
        *sums = serde_json::to_vec_pretty(&v).unwrap();
    }
    let mut dst = zip::ZipWriter::new(std::fs::File::create(dst).unwrap());
    for (name, bytes) in files {
        dst.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut dst, &bytes).unwrap();
    }
    dst.finish().unwrap();
}

/// The one `error:` line of a failed dry-run import, after checking that it
/// is the only line and the exit code is 3.
fn import_error(data: &Path, bundle: &Path, export_passphrase: Option<&str>) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_anvil"));
    cmd.arg("--data-dir").arg(data).args(["import", bundle.to_str().unwrap(), "--dry-run"]);
    cmd.env("ANVIL_PASSPHRASE", PASS).env_remove("ANVIL_PROFILE").env_remove("ANVIL_DATA_DIR");
    match export_passphrase {
        Some(p) => cmd.env("ANVIL_EXPORT_PASSPHRASE", p),
        None => cmd.env_remove("ANVIL_EXPORT_PASSPHRASE"),
    };
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    stderr.trim_end().to_string()
}

#[test]
fn bundle_import_errors_are_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let data = exported(dir.path());
    let share = dir.path().join("w.anvil");

    // objects.json changed, checksums.json not.
    let tampered = dir.path().join("tampered.anvil");
    rewrite(&share, &tampered, |b| b.push(b' '), false);
    assert_eq!(
        import_error(&data, &tampered, None),
        "error: integrity check failed for 'workspace/objects.json' (the bundle is corrupt or was modified)"
    );

    // Checksums consistent, but objects.json is not schema 1.
    let schema = dir.path().join("schema.anvil");
    rewrite(
        &share,
        &schema,
        |b| *b = String::from_utf8(b.clone()).unwrap().replace(r#""protocol": "http""#, r#""protocol": "http2""#).into_bytes(),
        true,
    );
    let line = import_error(&data, &schema, None);
    assert!(line.starts_with("error: objects.json does not match schema 1: "), "{line}");
    assert_eq!(line.matches("does not match schema").count(), 1, "{line}");

    // An encrypted bundle with the wrong export passphrase.
    assert_eq!(
        import_error(&data, &dir.path().join("enc.anvil"), Some("wrong-export-passphrase-1")),
        "error: the passphrase is not correct, or the bundle was modified after it was exported; nothing was imported"
    );

    // The unmodified bundles still import.
    let out = anvil(&data, PASS, &["import", share.to_str().unwrap(), "--dry-run"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
