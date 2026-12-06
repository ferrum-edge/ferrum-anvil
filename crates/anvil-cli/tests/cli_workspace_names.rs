//! Every command that takes a workspace resolves a name the same way: a name
//! two workspaces share (case ignored) is refused with their ids and nothing
//! is written, sent or exported; an id always works.

use anvil_app::App;
use anvil_app::profiles::{ProfileManager, Unlock};
use anvil_storage::KdfParams;
use std::path::Path;
use std::process::{Command, Output};

const PASS: &str = "cli-workspace-names-passphrase-1";

fn anvil(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("ANVIL_PASSPHRASE", PASS)
        .env_remove("ANVIL_EXPORT_PASSPHRASE")
        .env_remove("ANVIL_PROFILE")
        .env_remove("ANVIL_DATA_DIR")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn open(root: &Path) -> App {
    let s = ProfileManager::new(root).list().into_iter().next().unwrap();
    let (h, key) = ProfileManager::unlock(&s.dir, Unlock::Passphrase(PASS)).unwrap();
    App::open(s.dir, h, key).unwrap()
}

#[test]
fn a_shared_workspace_name_is_refused_by_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();

    let first = anvil(&data, &["workspace", "create", "Team"]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(stderr(&first).is_empty(), "no note for a new name: {}", stderr(&first));
    let first = stdout(&first).trim().to_string();
    let second = anvil(&data, &["workspace", "create", "team"]);
    assert!(second.status.success(), "{}", stderr(&second));
    let second_id = stdout(&second).trim().to_string();
    assert!(stderr(&second).contains("1 other workspace(s) are also named 'team'"), "{}", stderr(&second));
    assert!(stderr(&second).contains(&second_id), "{}", stderr(&second));

    let bundle = dir.path().join("team.anvil");
    let spec = dir.path().join("spec.json");
    std::fs::write(
        &spec,
        r#"{"openapi":"3.0.3","info":{"title":"S","version":"1"},"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#,
    )
    .unwrap();
    let refused: Vec<Vec<&str>> = vec![
        vec!["add", "Team", "Ping", "--url", "http://127.0.0.1:9/which-workspace"],
        vec!["send", "--workspace", "TEAM", "--url", "http://127.0.0.1:9/x", "--no-history"],
        vec!["export", "--workspace", "Team", "--mode", "share", "--out", bundle.to_str().unwrap()],
        vec!["workspace", "tree", "Team"],
        vec!["history", "--workspace", "Team"],
        vec!["import-spec", "Team", "--file", spec.to_str().unwrap()],
        vec!["load", "list", "Team"],
        vec!["scenario", "list", "Team"],
        vec!["import-spec", "Team", "--file", spec.to_str().unwrap(), "--dry-run"],
        vec!["run", "Team", "--scenario", "smoke"],
        vec!["reimport-spec", "Team", "--file", spec.to_str().unwrap(), "--dry-run"],
        vec!["mcp-discover", "Tools", "--workspace", "Team", "--no-history"],
        vec!["env", "create", "Team", "local"],
        vec!["gateway", "list", "Team"],
        vec!["workspace", "allow-device-identity", "Team"],
        vec!["workspace", "delete", "Team", "--confirm-delete"],
        vec!["workspace", "delete", "team", "--confirm-delete"],
    ];
    for args in &refused {
        let out = anvil(&data, args);
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}{}", stdout(&out), stderr(&out));
        let err = stderr(&out);
        assert!(err.contains("2 workspaces are named"), "{args:?}: {err}");
        assert!(err.contains(&first) && err.contains(&second_id), "{args:?}: {err}");
    }
    assert!(!bundle.exists(), "nothing was exported");
    assert_eq!(open(&data).workspaces().unwrap().len(), 2, "nothing was deleted");
    let app = open(&data);
    for ws in app.workspaces().unwrap() {
        assert!(app.tree(&ws.meta.id).unwrap().is_empty(), "nothing was written into {}", ws.name);
    }
    drop(app);

    // Each workspace is reachable by its id.
    let out = anvil(&data, &["add", &second_id, "Ping", "--url", "http://127.0.0.1:9/which-workspace-2"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = anvil(&data, &["workspace", "tree", &second_id]);
    assert!(stdout(&out).contains("which-workspace-2"), "{}", stdout(&out));
    let out = anvil(&data, &["workspace", "tree", &first]);
    assert!(out.status.success() && stdout(&out).is_empty(), "{}", stdout(&out));
}

#[test]
fn a_shared_profile_name_is_refused_with_their_ids() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let out = anvil(&data, &["profile", "create", "e3"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("note:"), "{}", stderr(&out));
    let out = anvil(&data, &["profile", "create", "E3"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("1 other profile(s) are also named 'E3'; name this one by its id, printed above"), "{}", stderr(&out));
    assert!(stdout(&out).contains("created passphrase-protected profile E3 ("), "{}", stdout(&out));

    let out = anvil(&data, &["--profile", "e3", "workspace", "list"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(stderr(&out).contains("2 profiles are named 'e3'; name the one you mean by its id"), "{}", stderr(&out));
    // Key rotation says which profiles the name matches too.
    let out = anvil(&data, &["--profile", "e3", "profile", "rotate-key", "--confirm-rotation"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(stderr(&out).contains("2 profiles are named 'e3'"), "{}", stderr(&out));
    let ids: Vec<String> = ProfileManager::new(&data).list().into_iter().map(|p| p.profile_id).collect();
    for id in &ids {
        assert!(stderr(&out).contains(id.as_str()), "{}", stderr(&out));
        let out = anvil(&data, &["--profile", id, "workspace", "list"]);
        assert!(out.status.success(), "{}", stderr(&out));
    }
}

#[test]
fn delete_and_device_identity_take_the_exact_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();
    let out = anvil(&data, &["workspace", "create", "Solo"]);
    let id = stdout(&out).trim().to_string();
    for args in [&["workspace", "delete", "solo", "--confirm-delete"][..], &["workspace", "allow-device-identity", "SOLO"]] {
        let out = anvil(&data, args);
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        assert!(stderr(&out).contains("no workspace has the id or the exact name"), "{}", stderr(&out));
        assert!(stderr(&out).contains(&id), "{}", stderr(&out));
    }
    let out = anvil(&data, &["workspace", "delete", "Solo", "--confirm-delete"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(open(&data).workspaces().unwrap().is_empty());
}

/// A name that is another workspace's or profile's exact id selects that one
/// (an id is matched first), so creating one says so and names the new one
/// by its id, which selects it.
#[test]
fn a_name_that_is_another_ones_id_is_noted_on_create() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    ProfileManager::new(&data).create_passphrase("me", PASS, KdfParams::testing()).unwrap();
    let original = anvil(&data, &["workspace", "create", "Original"]);
    let original = stdout(&original).trim().to_string();
    let out = anvil(&data, &["workspace", "create", &original]);
    assert!(out.status.success(), "{}", stderr(&out));
    let shadowed = stdout(&out).trim().to_string();
    let note = stderr(&out);
    assert!(note.contains(&format!("note: '{original}' is another workspace's id")), "{note}");
    assert!(note.contains(&format!("name this one by its id ({shadowed})")), "{note}");
    // The name selects the original; the new id selects the new one.
    let out = anvil(&data, &["add", &shadowed, "Ping", "--url", "http://127.0.0.1:9/new-one"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = anvil(&data, &["workspace", "tree", &shadowed]);
    assert!(stdout(&out).contains("new-one"), "{}", stdout(&out));
    let out = anvil(&data, &["workspace", "tree", &original]);
    assert!(out.status.success() && !stdout(&out).contains("new-one"), "{}", stdout(&out));
    // A plain new name gets no such note.
    let out = anvil(&data, &["workspace", "create", "Other"]);
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));

    let first = ProfileManager::new(&data).list().into_iter().next().unwrap().profile_id;
    let out = anvil(&data, &["profile", "create", &first]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains(&format!("note: '{first}' is another profile's id")), "{}", stderr(&out));
    let profiles = ProfileManager::new(&data).list();
    let new = profiles.iter().find(|p| p.profile_id != first).unwrap();
    assert_eq!(new.display_name, first);
    assert!(stdout(&out).contains(&new.profile_id), "{}", stdout(&out));
    // `--profile` with the name opens the first profile (it has the
    // workspaces); with the new id, the new one (it has none).
    let out = anvil(&data, &["--profile", &first, "workspace", "list"]);
    assert!(stdout(&out).contains("Original"), "{}", stdout(&out));
    let out = anvil(&data, &["--profile", &new.profile_id, "workspace", "list"]);
    assert!(out.status.success() && stdout(&out).trim().is_empty(), "{}{}", stdout(&out), stderr(&out));
    // A profile name is kept as typed: padded with spaces it is not the id,
    // selects the profile it names, and gets no such note.
    let padded = format!(" {first} ");
    let out = anvil(&data, &["profile", "create", &padded]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("is another profile's id"), "{}", stderr(&out));
    let padded_id = ProfileManager::new(&data).list().into_iter().find(|p| p.display_name == padded).unwrap().profile_id;
    let out = anvil(&data, &["--profile", &padded_id, "workspace", "create", "InPadded"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = anvil(&data, &["--profile", &padded, "workspace", "list"]);
    assert!(stdout(&out).contains("InPadded") && !stdout(&out).contains("Original"), "{}", stdout(&out));
}
