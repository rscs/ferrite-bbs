//! `ferrite-bbs import-jnos --db`: a database appears only when the import
//! passed its check, and a failed run can simply be run again. Fake calls.

use std::path::Path;
use std::process::{Command, Output};

fn import(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
        .current_dir(dir)
        .args(["import-jnos", ".", "--db", "result.db"])
        .output()
        .unwrap()
}

/// Everything in `dir` but the spool: what a run left behind.
fn left(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "mail")
        .collect();
    names.sort();
    names
}

/// F42, F46: a spool with mail the importer couldn't read fails, and leaves
/// no database (not even a partial one); fixed, it imports; run again, it
/// refuses to touch the database it made.
#[test]
fn only_a_checked_import_is_written() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("mail")).unwrap();
    let file = d.path().join("mail/tech.txt");
    std::fs::write(&file, b"Subject: recovered mail\r\n\r\nbody\r\n").unwrap();
    let failed = import(d.path());
    let out = String::from_utf8_lossy(&failed.stdout);
    assert!(!failed.status.success(), "{out}");
    assert!(out.contains("not written"), "{out}");
    assert!(left(d.path()).is_empty(), "nothing left: {:?}", left(d.path()));

    std::fs::write(
        &file,
        b"From pat Sat Dec 19 14:51:19 2026\r\nX-BBS-Msg-Type: B\r\n\r\nbody\r\n",
    )
    .unwrap();
    let ok = import(d.path());
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(left(d.path()), ["result.db"]);
    let store = ferrite_store::Store::open(&d.path().join("result.db")).unwrap();
    assert_eq!(store.count(ferrite_store::Table::Messages).unwrap(), 1);
    drop(store);

    let again = import(d.path());
    assert!(!again.status.success(), "an existing database stays as it is");
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
}

/// A run that fails partway (here, no mail directory) also leaves nothing.
#[test]
fn a_failed_run_leaves_nothing() {
    let d = tempfile::tempdir().unwrap();
    let failed = import(d.path());
    assert!(!failed.status.success());
    assert!(left(d.path()).is_empty(), "{:?}", left(d.path()));
}

/// F114: the report says how current its source is (its newest file) and
/// names the last message in each area, so a dry run of the live spool can
/// be compared with the snapshot that was imported. A message added after
/// the copy shows in both.
#[test]
fn the_report_shows_how_current_the_source_is() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("mail")).unwrap();
    let file = d.path().join("mail/tech.txt");
    let message = |n: u32| {
        format!(
            "From Q3DEF Sat Dec 19 14:51:19 2026\r\nTo: tech@ww\r\nFrom: q3def@q3def\r\n\
             Subject: note {n}\r\nMessage-ID: <{n}_Q3DEF@q3def.bbs>\r\n\r\nbody {n}\r\n\r\n"
        )
    };
    std::fs::write(&file, message(1)).unwrap();
    let dry_run = |dir: &Path| {
        let out = Command::new(env!("CARGO_BIN_EXE_ferrite-bbs"))
            .current_dir(dir)
            .args(["import-jnos", "."])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let before = dry_run(d.path());
    assert!(before.contains("newest file   mail/tech.txt, modified "), "{before}");
    let row = |report: &str| {
        report.lines().find(|l| l.trim_start().starts_with("tech ")).unwrap().to_string()
    };
    assert!(row(&before).ends_with("1_Q3DEF"), "{before}");

    // Written after the snapshot: the live spool's report differs.
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str(&message(2));
    std::fs::write(&file, text).unwrap();
    let after = dry_run(d.path());
    assert!(row(&after).contains(" 2 "), "{after}");
    assert!(row(&after).ends_with("2_Q3DEF"), "{after}");
}

/// F128's next cases, through import and storage: the multipart fixture
/// the IMAP tests take apart (a binary attachment, a folded subject, a
/// quoted boundary, a Latin-1 part with a leading dot, trailing blank lines)
/// comes out of the store exactly as it was in the spool.
#[test]
fn a_multipart_message_survives_import_byte_for_byte() {
    let eml: &[u8] = include_bytes!("../../imap/testdata/multipart.eml");
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("mail")).unwrap();
    let mut spool = b"From q3def Sat Dec 19 14:51:19 2026\r\n".to_vec();
    spool.extend_from_slice(eml);
    std::fs::write(d.path().join("mail/tech.txt"), &spool).unwrap();
    let out = import(d.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    let store = ferrite_store::Store::open(&d.path().join("result.db")).unwrap();
    let tech = store.area_id("tech").unwrap().unwrap();
    let entry = store.list_area(tech, 0).unwrap().remove(0);
    let (_, raw) = store.read_message(tech, entry.uid, 0).unwrap().unwrap();
    assert_eq!(raw.raw, eml, "stored byte for byte");
}
