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
