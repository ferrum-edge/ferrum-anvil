//! `Store::list_load_reports_with`: a listing keeps what it projects from
//! each load report, one decoded report at a time, and fails on the same
//! reports as `Store::list_load_reports`.

use anvil_domain::Id;
use anvil_storage::store::DB_FILE;
use anvil_storage::{Key, Store, StoreError};
use rusqlite::{Connection, params};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::cell::Cell;

thread_local! {
    /// Decoded reports held now, and the most held at once.
    static HELD: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// A decoded report that counts while it is held.
struct Counted(Value);

impl<'de> Deserialize<'de> for Counted {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let report = Value::deserialize(d)?;
        let (now, most) = HELD.get();
        HELD.set((now + 1, most.max(now + 1)));
        Ok(Counted(report))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let (now, most) = HELD.get();
        HELD.set((now - 1, most));
    }
}

/// A report whose `n` must be a number to decode.
#[derive(Debug, Deserialize)]
struct Numbered {
    n: u64,
}

fn put(store: &Store, ws: &Id, started_at: i64, n: Value) -> Id {
    let run = Id::new();
    let report = json!({"run_id": run, "plan": {"id": Id::new(), "workspace_id": ws}, "n": n, "timeline": vec![0; 256]});
    store.put_load_report(&run, Some(ws), started_at, &report).unwrap();
    run
}

#[test]
fn a_projected_listing_holds_one_report_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Key::random()).unwrap();
    let (a, b) = (Id::new(), Id::new());
    for i in 0..8u32 {
        put(&store, &a, i64::from(i % 5), json!(i));
        put(&store, &b, i64::from(i), json!(100 + i));
    }
    for ws in [Some(&a), Some(&b), None] {
        HELD.set((0, 0));
        let rows = store.list_load_reports_with(ws, |r: Counted| r.0["n"].clone()).unwrap();
        assert_eq!(HELD.get(), (0, 1));
        let full: Vec<Value> = store.list_load_reports(ws).unwrap();
        assert_eq!(rows, full.iter().map(|r| r["n"].clone()).collect::<Vec<_>>(), "the same reports, in the same order");
        assert_eq!(rows.len(), if ws.is_some() { 8 } else { 16 });
    }
    assert!(store.list_load_reports_with(Some(&Id::new()), |r: Counted| r.0["n"].clone()).unwrap().is_empty());
}

#[test]
fn a_report_that_fails_still_fails_the_whole_listing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Key::random()).unwrap();
    let ws = Id::new();
    let oldest = put(&store, &ws, 1, json!(1));
    let unreadable = put(&store, &ws, 2, json!("not a number"));
    put(&store, &ws, 3, json!(3));
    let list = || store.list_load_reports_with(Some(&ws), |r: Numbered| r.n);

    // One that does not decode, after one that does.
    assert!(matches!(list(), Err(StoreError::Serde(_))));
    // One that does not authenticate is named, even behind the other.
    let db = Connection::open(dir.path().join(DB_FILE)).unwrap();
    let payload: Vec<u8> = db.query_row("SELECT payload FROM load_reports WHERE id=?1", params![oldest.to_string()], |r| r.get(0)).unwrap();
    db.execute("UPDATE load_reports SET payload=x'00' WHERE id=?1", params![oldest.to_string()]).unwrap();
    for failed in [list().map(|_| ()), store.list_load_reports::<Numbered>(Some(&ws)).map(|_| ())] {
        assert!(matches!(failed, Err(StoreError::ObjectIntegrity { kind, id }) if kind == "load report" && id == oldest.to_string()));
    }
    db.execute("UPDATE load_reports SET payload=?1 WHERE id=?2", params![payload, oldest.to_string()]).unwrap();
    store.delete_load_report(&unreadable).unwrap();
    assert_eq!(list().unwrap(), [3, 1]);
}
