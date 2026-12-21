//! F132-F134: what the store accepts as a ferrite-bbs database, and how it
//! upgrades one. A refused file keeps its data, version, and journal mode;
//! a valid old station keeps everything it had; a failed upgrade changes
//! nothing and fails the same way again. Synthetic files only.

use ferrite_store::{APPLICATION_ID, Hold, QueueKey, Store, StoreError};
use rusqlite::Connection;

/// The schema this program writes, as its migrations make it (read from a
/// fresh store, so the test doesn't copy them).
fn version_now() -> i64 {
    Store::open_in_memory().unwrap().schema_version().unwrap()
}

fn shape(c: &Connection) -> (i64, i32, String, Vec<String>) {
    let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
    let app: i32 = c.pragma_query_value(None, "application_id", |r| r.get(0)).unwrap();
    let mode: String = c.pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
    let mut st = c.prepare("SELECT name FROM sqlite_schema ORDER BY name").unwrap();
    let names = st.query_map([], |r| r.get(0)).unwrap().map(|n| n.unwrap()).collect();
    (v, app, mode, names)
}

/// Opening `path` is refused as not ours, naming the file, and leaves it
/// exactly as it was; read-only opening says the same.
fn refused(path: &std::path::Path, why: &str) {
    let before = shape(&Connection::open(path).unwrap());
    for result in [Store::open(path).map(|_| ()), Store::open_existing(path).map(|_| ())] {
        match result {
            Err(StoreError::NotOurs(m)) => {
                assert!(m.contains(&path.display().to_string()) && m.contains(why), "{m}")
            }
            other => panic!("{why}: {other:?}"),
        }
    }
    assert_eq!(shape(&Connection::open(path).unwrap()), before, "{why}: untouched");
}

#[test]
fn files_that_arent_a_station_are_left_alone() {
    let dir = tempfile::tempdir().unwrap();

    // F132: someone else's database.
    let other = dir.path().join("other.db");
    let c = Connection::open(&other).unwrap();
    c.execute_batch("CREATE TABLE notes(id INTEGER PRIMARY KEY); INSERT INTO notes VALUES(7)")
        .unwrap();
    drop(c);
    refused(&other, "not a ferrite-bbs database (it has notes");
    let c = Connection::open(&other).unwrap();
    assert_eq!(c.query_row("SELECT id FROM notes", [], |r| r.get::<_, i64>(0)).unwrap(), 7);
    drop(c);

    // Another application's id.
    let tagged = dir.path().join("tagged.db");
    let c = Connection::open(&tagged).unwrap();
    c.pragma_update(None, "application_id", 0x1234_5678).unwrap();
    c.execute_batch("CREATE TABLE t(x)").unwrap();
    drop(c);
    refused(&tagged, "belongs to another application");

    // F133: the current version number with no schema behind it.
    let hollow = dir.path().join("hollow.db");
    let c = Connection::open(&hollow).unwrap();
    c.pragma_update(None, "user_version", version_now()).unwrap();
    drop(c);
    refused(&hollow, "has no table");

    // A station missing one column of its version.
    let short = dir.path().join("short.db");
    {
        let s = Store::open(&short).unwrap();
        drop(s);
        let c = Connection::open(&short).unwrap();
        c.execute_batch("ALTER TABLE forward_queue DROP COLUMN eligible_at").unwrap();
    }
    refused(&short, "its table forward_queue has no column eligible_at");

    // F134's fixture: no version, but a table a migration makes.
    let collision = dir.path().join("collision.db");
    let c = Connection::open(&collision).unwrap();
    c.execute_batch("CREATE TABLE drafts(id INTEGER PRIMARY KEY)").unwrap();
    drop(c);
    refused(&collision, "not a ferrite-bbs database");

    // A new file is a new station, and says so from then on.
    let new = dir.path().join("new.db");
    let s = Store::open(&new).unwrap();
    assert_eq!(s.schema_version().unwrap(), version_now());
    drop(s);
    let app: i32 = Connection::open(&new)
        .unwrap()
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .unwrap();
    assert_eq!(app, APPLICATION_ID);
    assert!(Store::open_existing(&new).is_ok());
}

/// Builds a station at schema version 9 (before the application id), with a
/// message in tech under UID 11 with a BID, a second one held, a delivery to
/// a rewritten recipient, and a read mark.
fn old_station(path: &std::path::Path, migrations: usize) {
    let c = Connection::open(path).unwrap();
    for sql in ferrite_store::schema_migrations().iter().take(migrations) {
        c.execute_batch(sql).unwrap();
    }
    c.pragma_update(None, "user_version", migrations as i64).unwrap();
    c.execute_batch(
        "INSERT INTO users (id, login, roles, created_at) VALUES (1, 'Q3DEF', 'user', 1);
         INSERT INTO areas (id, name, kind, uid_validity, next_uid) VALUES (1, 'tech', 'public', 88, 13);
         INSERT INTO messages (id, bid, kind, raw, origin, to_addr)
             VALUES (1, '11_Q2XYZ', 'B', X'80FF00', 'test', 'tech@ww'),
                    (2, '12_Q2XYZ', 'B', X'41', 'test', 'tech@ww');
         INSERT INTO message_areas (message_id, area_id, uid) VALUES (1, 1, 11);
         INSERT INTO message_areas (message_id, area_id, uid, hold_reason) VALUES (2, 1, 12, 'manual');
         INSERT INTO bid_history (bid, first_seen, source) VALUES ('11_Q2XYZ', 1, 'test');
         INSERT INTO forward_queue (message_id, partner, recipient, state, updated_at)
             VALUES (1, 'SMTP', 'pat@example.org', 'pending', 5);
         INSERT INTO read_marks (user_id, area_id, high_water_uid) VALUES (1, 1, 11);",
    )
    .unwrap();
}

/// A valid old station upgrades with everything it had, and its original
/// is kept beside it, still at the old version.
#[test]
fn an_old_station_keeps_everything_and_its_original() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");
    old_station(&path, 9);
    let mut s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), version_now());
    let list = s.list_area(1, 1).unwrap();
    assert_eq!(list.iter().map(|e| e.uid).collect::<Vec<_>>(), [11, 12], "UIDs kept");
    assert!(list[0].read && !list[1].read, "read mark kept");
    assert!(list[0].held.is_none() && list[1].held.is_some(), "hold kept");
    assert!(s.bid_seen("11_Q2XYZ").unwrap());
    assert_eq!(s.read_message(1, 11, 1).unwrap().unwrap().1.raw, [128, 255, 0]);
    let held = s.held_messages().unwrap();
    assert_eq!((held.len(), held[0].2.uid), (1, 12));
    let rows = s.deliveries(1).unwrap();
    assert_eq!(rows[0].recipient.as_deref(), Some("pat@example.org"));
    assert_eq!(
        s.delivery_state(&QueueKey::new(1, "SMTP", Some("pat@example.org"))).unwrap().as_deref(),
        Some("pending")
    );
    // Numbering carries on.
    let uid = s
        .transaction(|tx| {
            let id = tx.insert_message(&ferrite_store::NewMessage {
                origin: "test".into(),
                raw: b"x".to_vec(),
                ..Default::default()
            })?;
            tx.add_to_area(id, 1, Some(&Hold::Manual))
        })
        .unwrap();
    assert_eq!(uid, 13);
    drop(s);

    let copy = dir.path().join(format!("ferrite.db.before-v{}", version_now()));
    let c = Connection::open(&copy).unwrap();
    assert_eq!(shape(&c).0, 9, "the original, as it was");
    assert_eq!(
        c.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0)).unwrap(),
        2
    );
    // Opening again upgrades nothing and copies nothing.
    drop(Store::open(&path).unwrap());
    assert!(!dir.path().join(format!("ferrite.db.before-v{}.2", version_now())).exists());
}

/// F134: an upgrade that fails part way (here migration 10 meets a column
/// already there) changes nothing: the file stays at its version with its
/// data, fails the same way the next time, and the copy kept beside it
/// restores the station.
#[test]
fn a_failed_upgrade_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrite.db");
    old_station(&path, 9);
    Connection::open(&path)
        .unwrap()
        .execute_batch("ALTER TABLE messages ADD COLUMN msgid TEXT")
        .unwrap();
    let before = shape(&Connection::open(&path).unwrap());
    for _ in 0..2 {
        assert!(Store::open(&path).is_err());
        let after = shape(&Connection::open(&path).unwrap());
        assert_eq!(
            (after.0, after.1, &after.3),
            (before.0, before.1, &before.3),
            "still version 9"
        );
    }
    let c = Connection::open(&path).unwrap();
    assert_eq!(
        c.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0)).unwrap(),
        2
    );
    drop(c);
    // Restoring from the copy, under its fixed name, gives a working station
    // once the cause is gone; here the copy has the same extra column, so
    // the operator removes it and opens again.
    let copy = dir.path().join(format!("ferrite.db.before-v{}", version_now()));
    assert!(copy.exists());
    std::fs::copy(&copy, &path).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("ALTER TABLE messages DROP COLUMN msgid")
        .unwrap();
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), version_now());
    assert_eq!(s.list_area(1, 1).unwrap().len(), 2);
}
