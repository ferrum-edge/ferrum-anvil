//! What reads ask SQLite for: the ordering columns a manifest check compares
//! come with the row, and a history listing seeks to its workspace.
use super::*;
use crate::{KdfParams, vault};
use serde_json::{Value, json};
use std::cell::Cell;

thread_local! {
    /// How often this thread read an ordering pair on its own
    /// ([`Records::ordering`]).
    pub(super) static ORDERING_READS: Cell<usize> = const { Cell::new(0) };
}

/// What `f` returns, with how many ordering pairs it read on their own.
fn ordering_reads<T>(f: impl FnOnce() -> T) -> (T, usize) {
    ORDERING_READS.set(0);
    let out = f();
    (out, ORDERING_READS.get())
}

/// A store with a manifest, holding one workspace with `n` folders whose sort
/// keys tie in pairs.
fn store_with_folders(n: usize) -> (tempfile::TempDir, Store, Id, Vec<Id>) {
    let dir = tempfile::tempdir().unwrap();
    let c = vault::create_enrolled_passphrase_profile(dir.path(), "reads", "a passphrase 123", KdfParams::testing()).unwrap();
    let store = Store::open(dir.path(), c.dek).unwrap();
    let (ws, now) = (Id::new(), anvil_domain::Timestamp::now());
    let object =
        |id: Id| json!({"id": id, "schema_version": anvil_domain::SCHEMA_VERSION, "created_at": now, "updated_at": now, "name": "n"});
    store.put(kind::WORKSPACE, &ws, None, None, 0.0, &object(ws)).unwrap();
    let ids: Vec<Id> = (0..n).map(|_| Id::new()).collect();
    for (i, id) in ids.iter().enumerate() {
        let sort = (i / 2) as f64;
        let mut folder = object(*id);
        folder["workspace_id"] = json!(ws);
        folder["sort_key"] = json!(sort);
        store.put(kind::FOLDER, id, Some(&ws), None, sort, &folder).unwrap();
    }
    (dir, store, ws, ids)
}

#[test]
fn manifest_checks_use_the_ordering_selected_with_the_row() {
    let (_dir, store, ws, ids) = store_with_folders(6);
    let (listed, reads) = ordering_reads(|| store.list::<Value>(kind::FOLDER, Some(&ws)).unwrap());
    assert_eq!((listed.len(), reads), (6, 0));
    let (listed, reads) = ordering_reads(|| store.list::<Value>(kind::FOLDER, None).unwrap());
    assert_eq!((listed.len(), reads), (6, 0));
    let (meta, reads) = ordering_reads(|| store.object_meta(kind::FOLDER).unwrap());
    assert_eq!((meta.len(), reads), (6, 0));
    let (got, reads) = ordering_reads(|| store.get::<Value>(kind::FOLDER, &ids[3]).unwrap());
    assert_eq!((got.unwrap()["id"].clone(), reads), (json!(ids[3]), 0));
    // A write still reads back what it stored, once.
    let mut folder = store.get::<Value>(kind::FOLDER, &ids[0]).unwrap().unwrap();
    folder["name"] = json!("renamed");
    let ((), reads) = ordering_reads(|| store.put(kind::FOLDER, &ids[0], Some(&ws), None, 0.0, &folder).unwrap());
    assert_eq!(reads, 1);
}

#[test]
fn altered_missing_and_unreadable_rows_fail_every_read_in_the_transaction() {
    let (_dir, store, ws, ids) = store_with_folders(4);
    let id = ids[2].to_string();
    let integrity = |e: &StoreError| matches!(e, StoreError::Integrity);
    // A column of another type is a database error, as reading it always was.
    let database = |e: &StoreError| matches!(e, StoreError::Db(_));
    type Expected<'a> = &'a dyn Fn(&StoreError) -> bool;
    let edits: [(&str, Expected); 5] = [
        ("UPDATE objects SET sort_key=sort_key+1 WHERE id=?1", &integrity),
        ("UPDATE objects SET updated_at=updated_at+1 WHERE id=?1", &integrity),
        ("DELETE FROM objects WHERE id=?1", &integrity),
        ("UPDATE objects SET sort_key='soon' WHERE id=?1", &database),
        ("UPDATE objects SET updated_at='later' WHERE id=?1", &database),
    ];
    for (edit, expected) in edits {
        // Altered under the catalogue this transaction already verified, so
        // only the checks of each row can notice.
        let rolled_back = store.atomically(|tx| -> Result<()> {
            assert_eq!(tx.tx.execute(edit, [&id])?, 1, "{edit}");
            assert!(tx.get::<Value>(kind::FOLDER, &ids[2]).is_err_and(|e| expected(&e)), "{edit}");
            assert!(tx.list::<Value>(kind::FOLDER, Some(&ws)).is_err_and(|e| expected(&e)), "{edit}");
            assert!(tx.list::<Value>(kind::FOLDER, None).is_err_and(|e| expected(&e)), "{edit}");
            assert!(tx.object_meta(kind::FOLDER).is_err_and(|e| expected(&e)), "{edit}");
            assert!(tx.get::<Value>(kind::FOLDER, &ids[1]).unwrap().is_some(), "{edit}: the other rows still read");
            Err(StoreError::NotFound("rolled back".into()))
        });
        assert!(matches!(rolled_back, Err(StoreError::NotFound(_))), "{edit}");
    }
    let order: Vec<Value> = store.list::<Value>(kind::FOLDER, Some(&ws)).unwrap().into_iter().map(|f| f["id"].clone()).collect();
    assert_eq!(order.len(), 4);
}

#[test]
fn a_history_listing_seeks_to_its_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Key::random()).unwrap();
    let conn = store.conn().unwrap();
    let plan = |by_workspace: bool, by_request: bool| -> String {
        let sql = format!("EXPLAIN QUERY PLAN {}", Records::history_sql(by_workspace, by_request));
        let mut st = conn.prepare(&sql).unwrap();
        let steps: Vec<String> = st.query_map(params!["w", "r", 10], |r| r.get(3)).unwrap().map(|step| step.unwrap()).collect();
        steps.join("; ")
    };
    for by_request in [false, true] {
        let plan = plan(true, by_request);
        assert!(plan.contains("SEARCH history USING INDEX history_ws (workspace_id=?)"), "{plan}");
        assert!(!plan.contains("SCAN"), "{plan}");
    }
    // Neither other listing binds a workspace, so both read the whole table.
    assert!(plan(false, true).contains("SCAN history") && plan(false, false).contains("SCAN history"));
}
