//! Imports a small synthetic JNOS directory. All calls are fake (Q#XXX).

use std::path::Path;

use ferrite_import::{Options, import_jnos};
use ferrite_store::{Store, Table};

fn message(bid: &str, to: &str, kind: &str, hold: Option<&str>, body: &str) -> String {
    let hold = hold.map(|h| format!("X-BBS-Hold: {h}\r\n")).unwrap_or_default();
    format!(
        "From q2xyz%q2xyz.#rich.ny.usa.noam@q1abc.example.org Sat Dec 19 14:51:19 2026\r\n\
         Received: from q1abc.example.org by q1abc.example.org (test) with SMTP\r\n\
         \tid AA35 ; Sat, 19 Dec 2026 14:51:19 EST\r\n\
         Date: 15 Aug 25 18:54:00 GMT\r\n\
         {hold}Message-Id: <{bid}@q2xyz.bbs>\r\n\
         From: q2xyz@q2xyz.#rich.ny.usa.noam\r\n\
         To: {to}\r\n\
         Subject: test {bid}\r\n\
         X-BBS-Msg-Type: {kind}\r\n\
         \r\n\
         R:250815/1854z @:Q2XYZ.#RICH.NY.USA.NOAM $:{bid}\r\n\
         \r\n\
         {body}\r\n\
         \r\n"
    )
}

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    let p = dir.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

fn fixture() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    write(
        dir,
        "areas",
        b"-----\ntech        Technical\nempty       Listed but no file\n# footer\n",
    );

    // tech: two bulletins (one held), and an 8-bit body. A body line starting with
    // "From " mustn't split the message.
    let mut tech = message("1001_Q2XYZ", "tech@ww", "B", Some("Age"), "first");
    tech += &message("1002_Q2XYZ", "tech@ww", "B", None, "From the archive, line two");
    let mut tech = tech.into_bytes();
    tech.extend_from_slice(&message("1003_Q2XYZ", "all@usa", "P", None, "caf").into_bytes());
    tech.extend_from_slice(b"\xe9\r\n\r\n"); // Latin-1 e-acute, invalid UTF-8
    write(dir, "mail/tech.txt", &tech);

    // misc (not in areas): a cross-post of 1002, a conflicting reuse of 1001, and
    // an SMTP message with no BID.
    let mut misc = message("1002_Q2XYZ", "tech@ww", "B", None, "From the archive, line two");
    misc += &message("1001_Q2XYZ", "tech@ww", "B", None, "different text, same BID");
    misc += "From test@example.org Tue Dec 15 15:11:29 2026\r\n\
             Received: from example.org by q1abc.example.org (test) with SMTP\r\n\
             \tid AA10 ; Tue, 15 Dec 2026 15:11:25 EST\r\n\
             Subject: smtp test\r\n\
             Date: Tue, 15 Dec 2026 15:11:28 EST\r\n\
             Message-Id: <11@q1abc.example.org>\r\n\
             \r\n\
             hello\r\n\r\n";
    write(dir, "mail/misc.txt", misc.as_bytes());

    // A personal mailbox: a file named after a callsign.
    write(dir, "mail/q3def.txt", message("1004_Q2XYZ", "q3def@q1abc", "P", None, "hi").as_bytes());
    write(dir, "mail/tech.inf", b"");

    write(dir, "history", b"1001_Q2XYZ 1797709879\n9999_Q5JKL 1797700000\n");
    write(
        dir,
        "users.dat",
        b"q1abc 1797712218 M0   A X     -nPat -hQ1ABC.#WEST.NY.USA.NOAM -epat@example.org CT\n\
          q3def 1797775430 M20           -n -h -e CN\n",
    );
    write(dir, "wp/wpages", b"q3def@q1abc 1797710454    \nq4ghi%q5jkl 1797710444\n");
    write(dir, "wp/wpagebbs", b"Q2XYZ.#RICH.NY.USA.NOAM           1797713751    \n");
    write(dir, "rewrite", b"*@ww tech\n");
    write(
        dir,
        "ftpusers",
        b"# comment\ntcpperm * /pub 1024 #telnet login\nq1abc pw-one /home 0x0407f\n\
          q2xyz pw-two /pub 24703\nq3def pw-three /pub 1\nguest * /pub 33792\n",
    );
    d
}

#[test]
fn imports_a_jnos_directory() {
    let d = fixture();
    let mut store = Store::open_in_memory().unwrap();
    let report = import_jnos(d.path(), &mut store, &Options::default()).unwrap();
    let shown = report.to_string();

    assert!(report.verify_failures.is_empty(), "{shown}");
    assert_eq!(report.verified_files, 3, "{shown}");
    assert_eq!(report.messages, 7);
    assert_eq!(report.cross_posted, 1, "1002 is in tech and misc");
    assert_eq!(report.bid_conflicts, 1, "1001 reused with different text");
    assert_eq!(report.without_bid, 2, "the SMTP message and the conflicting copy");
    assert_eq!(report.holds.get("Age"), Some(&1));
    assert_eq!(report.by_type.get("P"), Some(&2));
    assert_eq!(report.by_type.get("none"), Some(&1));
    assert_eq!(report.listed_without_file, vec!["empty"]);
    assert_eq!(report.files_not_listed, vec!["misc", "q3def"]);
    assert_eq!(report.history_entries, 2);
    assert_eq!(report.users, 2);
    assert_eq!((report.accounts, report.passwords), (3, 3));
    assert_eq!(report.sysops, vec!["Q1ABC", "Q2XYZ"]);
    assert_eq!(report.templates.len(), 2, "tcpperm and guest aren't accounts");
    assert!(!shown.contains("pw-"), "passwords never appear in the report");
    let q1 = store.user_by_login("q1abc").unwrap().unwrap();
    assert!(ferrite_store::auth::verify_password(q1.password_hash.as_deref().unwrap(), "pw-one"));
    assert_eq!(q1.name.as_deref(), Some("Pat"), "users.dat fields survive the ftpusers import");
    assert!(q1.expert);
    let q2 = store.user_by_login("Q2XYZ").unwrap().unwrap();
    assert!(q2.has_role("bbs"));
    assert_eq!((report.wp_users, report.wp_bbs), (2, 1));
    assert!(report.warnings.iter().any(|w| w.contains("BID 1001_Q2XYZ already used")), "{shown}");
    assert!(report.not_imported.iter().any(|(f, _)| f.starts_with("rewrite")), "{shown}");

    // Six stored messages: 1002's cross-post is one row in two areas.
    assert_eq!(store.count(Table::Messages).unwrap(), 6);
    assert_eq!(store.count(Table::MessageAreas).unwrap(), 7);
    // History has the file's two BIDs plus those of the imported messages.
    assert_eq!(store.count(Table::BidHistory).unwrap(), 5);

    let tech = report.areas.iter().find(|a| a.name == "tech").unwrap();
    assert_eq!((tech.messages, tech.held, tech.listed), (3, 1, true));
}

#[test]
fn a_failed_import_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    // No mail directory at all.
    let mut store = Store::open_in_memory().unwrap();
    assert!(import_jnos(d.path(), &mut store, &Options::default()).is_err());
    assert_eq!(store.count(Table::Areas).unwrap(), 0);
}

#[test]
fn finds_files_under_spool_too() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "spool/areas", b"tech Technical\n");
    write(
        d.path(),
        "spool/mail/tech.txt",
        message("2001_Q2XYZ", "tech@ww", "B", None, "x").as_bytes(),
    );
    let mut store = Store::open_in_memory().unwrap();
    let report = import_jnos(d.path(), &mut store, &Options::default()).unwrap();
    assert_eq!(report.messages, 1);
    assert!(report.files_not_listed.is_empty());
}
