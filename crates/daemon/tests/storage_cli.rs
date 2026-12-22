//! F138 at the command line: `ferrite-bbs storage` shows visible against
//! retained; with --purge-older-than it previews, changing nothing; --apply
//! keeps a copy first, then purges. Synthetic data.

use std::path::Path;
use std::process::Command;

use ferrite_store::{AreaKind, NewMessage, Store};

fn storage(db: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
        .arg("storage")
        .args(args)
        .arg("--db")
        .arg(db)
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn storage_previews_then_purges_with_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ferrite.db");
    {
        let mut s = Store::open(&db).unwrap();
        s.transaction(|tx| {
            let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            for n in 0..3 {
                let id = tx.insert_message(&NewMessage {
                    bid: Some(format!("{n}_Q2XYZ")),
                    kind: Some('B'),
                    date_sent: Some(1),
                    raw: vec![b'x'; 1000],
                    origin: "test".into(),
                    ..Default::default()
                })?;
                tx.add_to_area(id, tech, None)?;
            }
            tx.expire_bulletins(1_000).map(|_| ())
        })
        .unwrap();
    }
    let (ok, out) = storage(&db, &[]);
    assert!(ok, "{out}");
    assert!(out.contains("retained     3 messages"), "{out}");

    let (ok, out) = storage(&db, &["--purge-older-than", "0"]);
    assert!(ok, "{out}");
    assert!(out.contains("would take 3 messages"), "{out}");
    assert_eq!(Store::open(&db).unwrap().storage_report().unwrap().messages, 3, "a preview");

    let (ok, out) = storage(&db, &["--purge-older-than", "0", "--apply"]);
    assert!(ok, "{out}");
    assert!(out.contains("kept a copy") && out.contains("purged       3 messages"), "{out}");
    let s = Store::open(&db).unwrap();
    assert_eq!(s.storage_report().unwrap().messages, 0);
    assert!(s.bid_seen("0_Q2XYZ").unwrap(), "its BID is still refused");
    let copy = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("ferrite.db.before-purge-"))
        .expect("the copy");
    let kept = Store::open_existing(&dir.path().join(copy)).unwrap();
    assert_eq!(kept.storage_report().unwrap().messages, 3, "the copy has them");
}
