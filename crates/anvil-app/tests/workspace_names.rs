//! A workspace or profile is found by its id, or by a name (case ignored)
//! no other one has. A shared name is refused with the ids, never resolved
//! to whichever comes first, and an import does not create a second
//! workspace with a name another already has.

use anvil_app::port::ImportApproval;
use anvil_app::profiles::ProfileManager;
use anvil_app::{App, AppError};
use anvil_domain::request::RequestSpec;
use anvil_portability::ExportMode;
use anvil_portability::plan::ConflictPolicy;
use anvil_storage::KdfParams;

const PASS: &str = "workspace-names-passphrase-1";

fn new_app(root: &std::path::Path) -> App {
    let pm = ProfileManager::new(root);
    let (s, dek, _) = pm.create_passphrase("me", PASS, KdfParams::testing()).unwrap();
    let h = anvil_storage::vault::read_header(&s.dir).unwrap();
    App::open(s.dir, h, dek).unwrap()
}

#[test]
fn a_name_two_workspaces_share_is_refused_with_their_ids() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let first = app.create_workspace("Team").unwrap();
    let second = app.create_workspace("team").unwrap();
    let solo = app.create_workspace("Solo").unwrap();

    for name in ["Team", "team", "TEAM"] {
        match app.find_workspace(name) {
            Err(AppError::Invalid(msg)) => {
                assert!(msg.starts_with(&format!("2 workspaces are named '{name}'")), "{msg}");
                assert!(msg.contains(&first.meta.id.to_string()) && msg.contains(&second.meta.id.to_string()), "{msg}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    // Ids always work, and a name no other workspace has still resolves.
    assert_eq!(app.find_workspace(&first.meta.id.to_string()).unwrap().meta.id, first.meta.id);
    assert_eq!(app.find_workspace(&second.meta.id.to_string()).unwrap().meta.id, second.meta.id);
    assert_eq!(app.find_workspace("solo").unwrap().meta.id, solo.meta.id);
    assert!(matches!(app.find_workspace("Nobody"), Err(AppError::NotFound(_))));
}

#[test]
fn a_name_two_profiles_share_is_refused_with_their_ids() {
    let dir = tempfile::tempdir().unwrap();
    let pm = ProfileManager::new(dir.path());
    let (a, ..) = pm.create_passphrase("e3", PASS, KdfParams::testing()).unwrap();
    let (b, ..) = pm.create_passphrase("E3", PASS, KdfParams::testing()).unwrap();
    let (c, ..) = pm.create_passphrase("Café", PASS, KdfParams::testing()).unwrap();
    match pm.find("e3") {
        Err(AppError::Invalid(msg)) => {
            assert!(msg.starts_with("2 profiles are named 'e3'"), "{msg}");
            assert!(msg.contains(&a.profile_id) && msg.contains(&b.profile_id), "{msg}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(pm.find(&b.profile_id).unwrap().profile_id, b.profile_id);
    // Case ignored by Unicode's lowercase rules, as for workspaces.
    assert_eq!(pm.find("CAFÉ").unwrap().profile_id, c.profile_id);
    assert!(matches!(pm.find("nobody"), Err(AppError::NotFound(_))));
}

#[test]
fn importing_a_bundle_again_gives_each_copy_a_name_of_its_own() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let ws = src.create_workspace("Auth").unwrap();
    src.create_request(&ws.meta.id, None, "Ping", RequestSpec::http("GET", "https://api.example.invalid/")).unwrap();
    let (bundle, _) = src.export_with_standards(Some(&ws.meta.id), ExportMode::ShareSafely, None, false, false).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.create_workspace("auth").unwrap();
    for _ in 0..3 {
        app.import_approved(&bundle, None, ConflictPolicy::Duplicate, &ImportApproval::default()).unwrap();
    }
    let mut names: Vec<String> = app.workspaces().unwrap().into_iter().map(|w| w.name).collect();
    names.sort();
    assert_eq!(names, ["Auth (imported 2)", "Auth (imported 3)", "Auth (imported)", "auth"]);
    for name in &names {
        assert_eq!(&app.find_workspace(name).unwrap().name, name);
    }
}

/// The preview names the workspaces as the import will; a workspace Merge
/// keeps keeps its stored name, and nothing is renamed twice.
#[test]
fn preview_and_import_agree_on_names_and_merge_keeps_stored_names() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let team = src.create_workspace("Team").unwrap();
    let (team_bundle, _) = src.export_with_standards(Some(&team.meta.id), ExportMode::ShareSafely, None, false, false).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.create_workspace("team").unwrap();
    // Duplicate: the copy is renamed, and the preview says so first.
    let preview = app.import_preview(&team_bundle, None, ConflictPolicy::Duplicate).unwrap();
    assert_eq!(preview.workspaces, ["Team (imported)"]);
    let done = app.import_approved(&team_bundle, None, ConflictPolicy::Duplicate, &ImportApproval::default()).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);

    // Merge the original (same id) into this profile: a new workspace, so it
    // is renamed past both taken forms.
    let preview = app.import_preview(&team_bundle, None, ConflictPolicy::Merge).unwrap();
    assert_eq!(preview.workspaces, ["Team (imported 2)"]);
    let done = app.import_approved(&team_bundle, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    // Merged again, it already exists: Merge keeps it and its stored name.
    let approval = ImportApproval::for_file(&team_bundle, vec![team.meta.id]);
    let preview = app.import_preview(&team_bundle, None, ConflictPolicy::Merge).unwrap();
    assert_eq!(preview.workspaces, ["Team (imported 2)"]);
    let done = app.import_approved(&team_bundle, None, ConflictPolicy::Merge, &approval).unwrap();
    assert_eq!(done.workspaces, ["Team (imported 2)"]);
    let mut names: Vec<String> = app.workspaces().unwrap().into_iter().map(|w| w.name).collect();
    names.sort();
    assert_eq!(names, ["Team (imported 2)", "Team (imported)", "team"]);
}

/// Replace keeps every workspace's name with its id: a row that can keep its
/// incoming name reserves it before another row is given a suffix.
#[test]
fn replace_never_moves_a_name_to_another_workspace() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let a = src.create_workspace("Team").unwrap().meta.id;
    let b = src.create_workspace("Team (imported)").unwrap().meta.id;
    let (bundle, _) = src.export_with_standards(None, ExportMode::ShareSafely, None, false, false).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.create_workspace("team").unwrap();
    let name_of = |app: &App, id| app.workspaces().unwrap().into_iter().find(|w| w.meta.id == id).unwrap().name;
    // First import: B keeps its name, so A is renamed past it.
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Merge).unwrap();
    app.import_approved(&bundle, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap();
    assert_eq!((name_of(&app, a), name_of(&app, b)), ("Team (imported 2)".into(), "Team (imported)".into()));
    assert_eq!(preview.workspaces, ["Team (imported 2)", "Team (imported)"]);

    // Replacing both: each keeps the name it has, and the preview agrees.
    let approval = ImportApproval::for_file(&bundle, vec![a, b]);
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Replace).unwrap();
    let done = app.import_approved(&bundle, None, ConflictPolicy::Replace, &approval).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    assert_eq!((name_of(&app, a), name_of(&app, b)), ("Team (imported 2)".into(), "Team (imported)".into()));
    assert_eq!(app.workspaces().unwrap().len(), 3);
}

/// A workspace Replace overwrites keeps the name it has here even when a
/// new workspace earlier in the bundle has the same name: the new one is
/// renamed, and the name still finds the workspace it found before.
#[test]
fn replace_keeps_a_stored_name_with_its_workspace_against_a_newcomer() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    // The newcomer B comes first in the bundle (created first).
    let b = src.create_workspace("TEAM").unwrap().meta.id;
    let a = src.create_workspace("Team").unwrap().meta.id;
    let (only_a, _) = src.export_with_standards(Some(&a), ExportMode::ShareSafely, None, false, false).unwrap();
    let (both, _) = src.export_with_standards(None, ExportMode::ShareSafely, None, false, false).unwrap();

    let approval = ImportApproval::for_file(&both, vec![a, b]);
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.import_approved(&only_a, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap();
    assert_eq!(app.find_workspace("Team").unwrap().meta.id, a);
    let preview = app.import_preview(&both, None, ConflictPolicy::Replace).unwrap();
    assert_eq!(preview.workspaces, ["TEAM (imported)", "Team"], "B first in the bundle");
    let done = app.import_approved(&both, None, ConflictPolicy::Replace, &approval).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    let names: std::collections::HashMap<_, _> = app.workspaces().unwrap().into_iter().map(|w| (w.meta.id, w.name)).collect();
    assert_eq!(names[&a], "Team");
    assert_eq!(names[&b], "TEAM (imported)");
    assert_eq!(app.find_workspace("Team").unwrap().meta.id, a, "the name still finds the same workspace");
}

/// The preview's device-identity note names the workspaces as the import
/// will name them.
#[test]
fn the_preview_names_renamed_workspaces_in_its_notes() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let ws = src.create_workspace("Catalog").unwrap();
    let (bundle, _) = src.export_with_standards(Some(&ws.meta.id), ExportMode::ShareSafely, None, false, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.create_workspace("Catalog").unwrap();
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Duplicate).unwrap();
    assert_eq!(preview.workspaces, ["Catalog (imported)"]);
    let note = preview.warnings.iter().find(|w| w.contains("workload identity")).expect("device-identity note");
    assert!(note.contains("'Catalog (imported)'"), "{note}");
    let done = app.import_approved(&bundle, None, ConflictPolicy::Duplicate, &ImportApproval::default()).unwrap();
    let applied = done.warnings.iter().find(|w| w.contains("workload identity")).unwrap();
    assert_eq!(applied, note);
}

/// An imported name equal to another workspace's id would select that
/// workspace (ids are tried first): it is renamed like a taken name, and
/// the name it gets finds the imported workspace.
#[test]
fn an_imported_name_never_equals_another_workspaces_id() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let local = app.create_workspace("Local").unwrap().meta.id;

    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let ws = src.create_workspace(&local.to_string()).unwrap();
    let (bundle, _) = src.export_with_standards(Some(&ws.meta.id), ExportMode::ShareSafely, None, false, false).unwrap();
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Duplicate).unwrap();
    let expected = format!("{local} (imported)");
    assert_eq!(preview.workspaces, std::slice::from_ref(&expected));
    let done = app.import_approved(&bundle, None, ConflictPolicy::Duplicate, &ImportApproval::default()).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    let found = app.find_workspace(&expected).unwrap();
    assert_ne!(found.meta.id, local, "the assigned name finds the imported workspace");
    assert_eq!(app.find_workspace(&local.to_string()).unwrap().name, "Local", "the id still finds its own workspace");
}
