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

/// The words of the note that an import seals workspaces from this device's
/// workload identity.
const SEALED_NOTE: &str = "do not use this device's workload identity";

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

/// Duplicate gives the bundle's workspaces new ids, so their source ids are
/// not taken: the preview names them as the import does, in its list and its
/// notes. Merge keeps the ids, so a name equal to one is renamed.
#[test]
fn a_name_equal_to_a_source_id_is_named_alike_in_preview_and_import() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let alpha = src.create_workspace("Alpha").unwrap().meta.id;
    src.create_workspace(&alpha.to_string()).unwrap();
    let (bundle, _) = src.export_with_standards(None, ExportMode::ShareSafely, None, false, false).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Duplicate).unwrap();
    let mut listed = preview.workspaces.clone();
    listed.sort();
    assert_eq!(listed, [alpha.to_string(), "Alpha".to_string()]);
    let note = preview.warnings.iter().find(|w| w.contains("workload identity")).expect("device-identity note").clone();
    let done = app.import_approved(&bundle, None, ConflictPolicy::Duplicate, &ImportApproval::default()).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    assert_eq!(done.warnings.iter().find(|w| w.contains("workload identity")), Some(&note));
    let copy = app.find_workspace(&alpha.to_string()).unwrap();
    assert_ne!(copy.meta.id, alpha, "the copy has a new id");
    assert_eq!(copy.name, alpha.to_string());

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Merge).unwrap();
    let renamed = format!("{alpha} (imported)");
    assert!(preview.workspaces.contains(&renamed), "{:?}", preview.workspaces);
    let done = app.import_approved(&bundle, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    assert_eq!(app.find_workspace(&alpha.to_string()).unwrap().name, "Alpha", "the id finds its own workspace");
    assert_ne!(app.find_workspace(&renamed).unwrap().meta.id, alpha);
}

/// A stored workspace named like the id of a workspace Merge or Replace adds
/// would be selected by that string no more: the preview and the import say
/// so. Duplicate adds new ids and says nothing.
#[test]
fn a_stored_name_an_imported_id_shadows_is_noted() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let incoming = src.create_workspace("Incoming").unwrap().meta.id;
    let (bundle, _) = src.export_with_standards(Some(&incoming), ExportMode::ShareSafely, None, false, false).unwrap();

    for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace] {
        let dir = tempfile::tempdir().unwrap();
        let app = new_app(dir.path());
        let upper = incoming.to_string().to_uppercase();
        let local = app.create_workspace(&upper).unwrap().meta.id;
        assert_eq!(app.find_workspace(&incoming.to_string()).unwrap().meta.id, local, "before: the name, case ignored");
        let preview = app.import_preview(&bundle, None, policy).unwrap();
        let note = preview
            .warnings
            .iter()
            .find(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE))
            .unwrap_or_else(|| panic!("{policy:?}: {:?}", preview.warnings));
        // The note quotes the id whose meaning changes, exactly.
        assert!(note.contains(&format!("'{incoming}' now selects the imported workspace 'Incoming'")), "{note}");
        assert!(note.contains(&format!("named '{upper}' ({local})")) && note.contains("Duplicate"), "{note}");
        let done = app.import_approved(&bundle, None, policy, &ImportApproval::default()).unwrap();
        assert!(done.warnings.contains(note), "{policy:?}: {:?}", done.warnings);
        assert_eq!(app.find_workspace(&incoming.to_string()).unwrap().meta.id, incoming, "after: the id selects the import");
        assert_eq!(app.find_workspace(&upper).unwrap().meta.id, local, "the other spelling still finds the stored one");
        assert_eq!(app.find_workspace(&local.to_string()).unwrap().meta.id, local, "its id still finds it");
    }
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.create_workspace(&incoming.to_string()).unwrap();
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Duplicate).unwrap();
    assert!(!preview.warnings.iter().any(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE)), "{:?}", preview.warnings);
}

/// A Replace that also overwrites the stored workspace, and renames it,
/// describes it by the name it had and the one it gets.
#[test]
fn a_shadowed_workspace_that_replace_renames_is_described_by_both_names() {
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let incoming = src.create_workspace("Incoming").unwrap().meta.id;
    let upper = incoming.to_string().to_uppercase();
    let named_like_id = src.create_workspace(&upper).unwrap().meta.id;
    let (only, _) = src.export_with_standards(Some(&named_like_id), ExportMode::ShareSafely, None, false, false).unwrap();
    let (both, _) = src.export_with_standards(None, ExportMode::ShareSafely, None, false, false).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    app.import_approved(&only, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap();
    assert_eq!(app.find_workspace(&upper).unwrap().meta.id, named_like_id);
    let preview = app.import_preview(&both, None, ConflictPolicy::Replace).unwrap();
    let after = preview.workspaces.iter().find(|n| n.as_str() != "Incoming").cloned().unwrap();
    assert_ne!(after, upper, "the id of the incoming workspace is not free as a name");
    let note = preview
        .warnings
        .iter()
        .find(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE))
        .unwrap_or_else(|| panic!("{:?}", preview.warnings));
    assert!(
        note.contains(&format!(
            "'{incoming}' now selects the imported workspace 'Incoming', not the workspace {named_like_id}, named '{upper}' before this import, which names it '{after}'."
        )),
        "{note}"
    );
    let approval = ImportApproval::for_file(&both, vec![named_like_id]);
    let done = app.import_approved(&both, None, ConflictPolicy::Replace, &approval).unwrap();
    assert!(done.warnings.contains(note), "{:?}", done.warnings);
    assert_eq!(app.find_workspace(&after).unwrap().meta.id, named_like_id, "the new name selects it");
    assert_eq!(app.find_workspace(&named_like_id.to_string()).unwrap().meta.id, named_like_id);
    assert_eq!(app.find_workspace(&incoming.to_string()).unwrap().meta.id, incoming);
}

/// Merge keeps every stored object, so a bundle workspace whose id a stored
/// folder has is skipped: the preview says the import will be refused and
/// notes no name it would shadow, and the import is refused before writing
/// anything, leaving every selector as it was.
#[test]
fn merge_refuses_a_workspace_whose_id_another_stored_object_has() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let host = app.create_workspace("Host").unwrap().meta.id;
    let folder = app.create_folder(&host, None, "Docs").unwrap().meta.id;
    let upper = folder.to_string().to_uppercase();
    let named_like_id = app.create_workspace(&upper).unwrap().meta.id;

    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let incoming = src.create_workspace("Incoming").unwrap().meta.id;
    src.create_request(&incoming, None, "List", RequestSpec::http("GET", "https://api.example.test/")).unwrap();
    let mut g = src.graph(Some(&incoming), false, false).unwrap();
    g.workspaces[0].meta.id = folder;
    for r in &mut g.requests {
        r.workspace_id = folder;
    }
    let opts = anvil_portability::ExportOptions {
        kind: anvil_portability::BundleKind::Workspace,
        mode: ExportMode::ShareSafely,
        passphrase: None,
        include_history: false,
        kdf: KdfParams::testing(),
        app_version: "test",
    };
    let (bundle, _) = anvil_portability::bundle::write_redacting(&g, &opts, &[]).unwrap();

    let preview = app.import_preview(&bundle, None, ConflictPolicy::Merge).unwrap();
    let refusal = format!("Merge cannot add the bundle's workspace 'Incoming' ({folder})");
    assert!(
        preview.warnings.iter().any(|w| w.starts_with(&refusal) && w.ends_with("the import will be refused")),
        "{:?}",
        preview.warnings
    );
    assert!(!preview.warnings.iter().any(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE)), "{:?}", preview.warnings);
    assert!(!preview.warnings.iter().any(|w| w.contains(SEALED_NOTE)), "no seal is announced: {:?}", preview.warnings);
    let error = app.import_approved(&bundle, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap_err();
    assert!(matches!(&error, AppError::Invalid(m) if m.starts_with(&refusal) && m.contains("nothing was imported")), "{error}");
    assert_eq!(app.find_workspace(&folder.to_string()).unwrap().meta.id, named_like_id, "the name still selects the stored one");
    assert!(app.requests(&host).unwrap().is_empty());
}

/// A Merge refused because of one workspace announces no selector change
/// for another: with two incoming workspaces, one whose id a stored folder
/// has and one whose free id a stored workspace has as its name, the preview
/// gives only the refusal, the import changes nothing, and the name still
/// selects the stored workspace.
#[test]
fn a_refused_merge_announces_no_selector_change_for_another_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let host = app.create_workspace("Host").unwrap().meta.id;
    let folder = app.create_folder(&host, None, "Docs").unwrap().meta.id;

    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let incoming = src.create_workspace("Incoming").unwrap().meta.id;
    let second = src.create_workspace("Second").unwrap().meta.id;
    src.create_request(&incoming, None, "List", RequestSpec::http("GET", "https://api.example.test/")).unwrap();
    let local = app.create_workspace(&second.to_string().to_uppercase()).unwrap().meta.id;
    let mut g = src.graph(None, false, false).unwrap();
    for w in &mut g.workspaces {
        if w.meta.id == incoming {
            w.meta.id = folder;
        }
    }
    for r in &mut g.requests {
        if r.workspace_id == incoming {
            r.workspace_id = folder;
        }
    }
    let opts = anvil_portability::ExportOptions {
        kind: anvil_portability::BundleKind::Workspace,
        mode: ExportMode::ShareSafely,
        passphrase: None,
        include_history: false,
        kdf: KdfParams::testing(),
        app_version: "test",
    };
    let (bundle, _) = anvil_portability::bundle::write_redacting(&g, &opts, &[]).unwrap();

    let preview = app.import_preview(&bundle, None, ConflictPolicy::Merge).unwrap();
    let refusal = format!("Merge cannot add the bundle's workspace 'Incoming' ({folder})");
    assert!(
        preview.warnings.iter().any(|w| w.starts_with(&refusal) && w.ends_with("the import will be refused")),
        "{:?}",
        preview.warnings
    );
    assert!(!preview.warnings.iter().any(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE)), "{:?}", preview.warnings);
    assert!(!preview.warnings.iter().any(|w| w.contains(SEALED_NOTE)), "no seal is announced: {:?}", preview.warnings);
    let error = app.import_approved(&bundle, None, ConflictPolicy::Merge, &ImportApproval::default()).unwrap_err();
    assert!(matches!(&error, AppError::Invalid(m) if m.starts_with(&refusal)), "{error}");
    assert_eq!(app.find_workspace(&second.to_string()).unwrap().meta.id, local, "the name still selects the stored one");
    assert_eq!(app.workspaces().unwrap().len(), 2);
}

/// A workspace named with its own id (in another spelling) keeps that name
/// through a Replace from its own export: the name selects that workspace
/// either way, and no other workspace has it.
#[test]
fn replace_keeps_a_name_that_spells_the_workspaces_own_id() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let id = app.create_workspace("Temp").unwrap().meta.id;
    let upper = id.to_string().to_uppercase();
    let mut w = app.workspace(&id).unwrap();
    w.name = upper.clone();
    app.save_workspace(w).unwrap();
    let (bundle, _) = app.export_with_standards(Some(&id), ExportMode::ShareSafely, None, false, false).unwrap();
    let approval = ImportApproval::for_file(&bundle, vec![id]);
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Replace).unwrap();
    assert_eq!(preview.workspaces, std::slice::from_ref(&upper));
    let done = app.import_approved(&bundle, None, ConflictPolicy::Replace, &approval).unwrap();
    assert_eq!(done.workspaces, std::slice::from_ref(&upper));
    assert_eq!(app.find_workspace(&upper).unwrap().meta.id, id);
    // Another workspace's id is still taken: a newcomer named so is renamed.
    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    src.create_workspace(&upper).unwrap();
    let (other, _) = src.export_with_standards(None, ExportMode::ShareSafely, None, false, false).unwrap();
    let preview = app.import_preview(&other, None, ConflictPolicy::Merge).unwrap();
    assert_eq!(preview.workspaces, [format!("{upper} (imported)")]);
}

/// The desktop recognizes the note by its opening words.
#[test]
fn the_desktop_knows_the_shadowed_name_note() {
    let dialogs = include_str!("../../../apps/desktop/src/Dialogs.tsx");
    let line = format!("const SHADOWED_NAME_NOTE = \"{}\";", anvil_app::port::SHADOWED_NAME_NOTE);
    assert!(dialogs.contains(&line), "{line}");
}

/// A Replace the preview can already tell will be refused (it would
/// overwrite an object of another workspace) announces no selector change
/// and seals nothing: the import changes nothing, and the name still selects
/// the stored workspace.
#[test]
fn a_refused_replace_announces_no_selector_change() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let host = app.create_workspace("Host").unwrap().meta.id;
    let stored = app.create_request(&host, None, "Stored", RequestSpec::http("GET", "https://api.example.test/")).unwrap().meta.id;

    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let incoming = src.create_workspace("Incoming").unwrap().meta.id;
    src.create_request(&incoming, None, "List", RequestSpec::http("GET", "https://api.example.test/")).unwrap();
    let local = app.create_workspace(&incoming.to_string().to_uppercase()).unwrap().meta.id;
    let mut g = src.graph(None, false, false).unwrap();
    // The bundle's request claims the id of a request of `Host`.
    g.requests[0].meta.id = stored;
    let opts = anvil_portability::ExportOptions {
        kind: anvil_portability::BundleKind::Workspace,
        mode: ExportMode::ShareSafely,
        passphrase: None,
        include_history: false,
        kdf: KdfParams::testing(),
        app_version: "test",
    };
    let (bundle, _) = anvil_portability::bundle::write_redacting(&g, &opts, &[]).unwrap();
    // Merge leaves the stored request where it is and adds the workspace:
    // the selector change is announced.
    let merge = app.import_preview(&bundle, None, ConflictPolicy::Merge).unwrap();
    assert!(merge.warnings.iter().any(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE)), "{:?}", merge.warnings);
    assert!(merge.warnings.iter().any(|w| w.contains(SEALED_NOTE)), "and so is the seal: {:?}", merge.warnings);

    let preview = app.import_preview(&bundle, None, ConflictPolicy::Replace).unwrap();
    assert_eq!(preview.plan.foreign_objects.len(), 1, "{:?}", preview.plan);
    assert!(!preview.warnings.iter().any(|w| w.starts_with(anvil_app::port::SHADOWED_NAME_NOTE)), "{:?}", preview.warnings);
    assert!(!preview.warnings.iter().any(|w| w.contains(SEALED_NOTE)), "no seal is announced: {:?}", preview.warnings);
    let error = app.import_approved(&bundle, None, ConflictPolicy::Replace, &ImportApproval::for_file(&bundle, vec![])).unwrap_err();
    assert!(
        matches!(&error, AppError::Invalid(m) if m.starts_with("Replace cannot overwrite objects that belong to another workspace")),
        "{error}"
    );
    assert_eq!(app.find_workspace(&incoming.to_string()).unwrap().meta.id, local, "the name still selects the stored one");
    assert_eq!(app.workspaces().unwrap().len(), 2);
}

/// Replace never gives the name of a stored workspace it overwrites under
/// that same name to a new workspace whose own id the name spells (in
/// another case): the stored workspace's name does not move to it, and the
/// name never comes to select the new one.
#[test]
fn replace_never_gives_an_unchanged_stored_name_to_a_new_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let app = new_app(dir.path());
    let stored = app.create_workspace("Temp").unwrap().meta.id;

    let src_dir = tempfile::tempdir().unwrap();
    let src = new_app(src_dir.path());
    let new = src.create_workspace("New").unwrap().meta.id;
    let upper = new.to_string().to_uppercase();
    let mut w = app.workspace(&stored).unwrap();
    w.name = upper.clone();
    app.save_workspace(w).unwrap();
    assert_eq!(app.find_workspace(&upper).unwrap().meta.id, stored);
    // A bundle with the stored workspace, unchanged, and the new one, both
    // named so.
    let mut g = src.graph(None, false, false).unwrap();
    g.workspaces.push(app.workspace(&stored).unwrap());
    for w in &mut g.workspaces {
        w.name = upper.clone();
    }
    let opts = anvil_portability::ExportOptions {
        kind: anvil_portability::BundleKind::Workspace,
        mode: ExportMode::ShareSafely,
        passphrase: None,
        include_history: false,
        kdf: KdfParams::testing(),
        app_version: "test",
    };
    let (bundle, _) = anvil_portability::bundle::write_redacting(&g, &opts, &[]).unwrap();
    let preview = app.import_preview(&bundle, None, ConflictPolicy::Replace).unwrap();
    let new_at = g.workspaces.iter().position(|w| w.meta.id == new).unwrap();
    assert_ne!(preview.workspaces[new_at], upper, "{:?}", preview.workspaces);
    let done = app.import_approved(&bundle, None, ConflictPolicy::Replace, &ImportApproval::for_file(&bundle, vec![stored])).unwrap();
    assert_eq!(done.workspaces, preview.workspaces);
    assert_ne!(app.workspace(&new).unwrap().name.to_lowercase(), upper.to_lowercase());
    // The uppercase spelling never selects the new workspace.
    match app.find_workspace(&upper) {
        Ok(w) => assert_eq!(w.meta.id, stored),
        Err(e) => assert!(matches!(e, AppError::NotFound(_)), "{e}"),
    }
}
