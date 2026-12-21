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

/// F42: a file with mail the importer couldn't read fails the check, even
/// with nothing to compare; an empty file still passes.
#[test]
fn unread_bytes_fail_the_check() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "mail/tech.txt", b"Subject: recovered mail\r\n\r\nbody\r\n");
    write(d.path(), "mail/empty.txt", b"");
    write(d.path(), "mail/blank.txt", b"\r\n");
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!(r.messages, 0);
    assert_eq!(r.verify_failures, ["mail/tech.txt (33 bytes not in any message)"], "{r}");
    assert_eq!(r.verified_files, 2, "the empty and blank files: {r}");
    assert!(r.to_string().contains("DIFFERENT"), "{r}");
}

/// F43: a quoted separator followed by prose doesn't split a bulletin in
/// two; the look-alike is reported with its offset.
#[test]
fn a_quoted_separator_stays_in_its_message() {
    let d = tempfile::tempdir().unwrap();
    let text = message(
        "901_Q2XYZ",
        "tech@ww",
        "B",
        None,
        "Log excerpt:\r\n\r\nFrom archive Sat Dec 19 14:52:01 2026\r\nplain text, no headers",
    );
    write(d.path(), "mail/tech.txt", text.as_bytes());
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!(r.messages, 1, "{r}");
    assert_eq!(r.verified_files, 1);
    let at = text.find("From archive").unwrap();
    assert!(r.warnings.iter().any(|w| w.contains(&format!("offset {at}"))), "{r}");
}

/// F44, F45: the importer fills a new store only. Into one with data it
/// refuses before writing: a retry can't duplicate mail, and an existing
/// user's unread mail stays unread.
#[test]
fn a_store_with_data_is_refused() {
    let d = tempfile::tempdir().unwrap();
    write(
        d.path(),
        "mail/tech.txt",
        b"From pat Sat Dec 19 14:51:19 2026\r\nSubject: hello\r\n\r\none\r\n\r\n",
    );
    write(d.path(), "users.dat", b"q3def 1797775430 M20 -nPat -h -e CN\n");
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!(r.verified_files, 1);
    let again = import_jnos(d.path(), &mut s, &Options::default());
    assert!(matches!(again, Err(ferrite_import::ImportError::NotEmpty)), "{again:?}");
    assert_eq!(s.count(Table::Messages).unwrap(), 1, "no duplicate");

    let mut s = Store::open_in_memory().unwrap();
    let (user, other) = s
        .transaction(|tx| {
            let user = tx.upsert_user(&ferrite_store::UserRecord {
                login: "Q3DEF".into(),
                ..Default::default()
            })?;
            let a = tx.ensure_area("other", None, ferrite_store::AreaKind::Public, true)?;
            let m = tx.insert_message(&ferrite_store::NewMessage {
                origin: "test".into(),
                raw: b"Subject: older\r\n\r\nexisting\r\n".to_vec(),
                ..Default::default()
            })?;
            tx.add_to_area(m, a, None)?;
            Ok((user, a))
        })
        .unwrap();
    assert!(import_jnos(d.path(), &mut s, &Options::default()).is_err());
    assert!(!s.list_area(other, user).unwrap()[0].read, "still unread");
    assert_eq!(s.count(Table::Messages).unwrap(), 1, "nothing imported");
}

/// F46: an unknown message type is imported without a type, not a failed
/// import, and the record is named.
#[test]
fn an_unknown_type_is_kept_and_named() {
    let d = tempfile::tempdir().unwrap();
    write(
        d.path(),
        "mail/tech.txt",
        b"From pat Sat Dec 19 14:51:19 2026\r\nX-BBS-Msg-Type: X\r\n\r\nbody\r\n",
    );
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!((r.messages, r.verified_files), (1, 1), "{r}");
    assert!(
        r.warnings
            .iter()
            .any(|w| w == "mail/tech.txt, message 1: unknown type 'X'; imported without a type"),
        "{r}"
    );
}

/// F47: a bulletin with no Date or Received is as old as its separator says;
/// one with no date at all is never expired automatically.
#[test]
fn undated_bulletins_and_expiry() {
    let d = tempfile::tempdir().unwrap();
    write(
        d.path(),
        "mail/tech.txt",
        b"From pat Sat Dec 19 14:51:19 2026\r\nX-BBS-Msg-Type: B\r\nSubject: hello\r\n\r\none\r\n\r\n",
    );
    write(
        d.path(),
        "mail/misc.txt",
        b"From pat Sat Dec 19 14:51:19 2026\r\nX-BBS-Msg-Type: B\r\nSubject: kept\r\n\r\ntwo\r\n",
    );
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!((r.messages, r.undated), (2, 0), "{r}");
    // Long before December 2026: nothing that recent goes.
    assert_eq!(s.transaction(|tx| tx.expire_bulletins(1_000_000_000)).unwrap(), 0);
    // After it: they go.
    assert_eq!(s.transaction(|tx| tx.expire_bulletins(1_900_000_000)).unwrap(), 2);

    // With no date anywhere, a bulletin never expires.
    let mut s = Store::open_in_memory().unwrap();
    s.transaction(|tx| {
        let a = tx.ensure_area("tech", None, ferrite_store::AreaKind::Public, true)?;
        let m = tx.insert_message(&ferrite_store::NewMessage {
            kind: Some('B'),
            origin: "test".into(),
            raw: b"Subject: ageless\r\n\r\nx\r\n".to_vec(),
            ..Default::default()
        })?;
        tx.add_to_area(m, a, None)
    })
    .unwrap();
    assert_eq!(s.transaction(|tx| tx.expire_bulletins(i64::MAX)).unwrap(), 0);
}

/// F48: each line of users.dat is decoded on its own, so a Latin-1 line
/// can't garble a UTF-8 one; the Latin-1 line is reported.
#[test]
fn names_decode_line_by_line() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "mail/tech.txt", b"");
    write(
        d.path(),
        "users.dat",
        b"q3def 1797775430 M20 -nJos\xc3\xa9 -h -e CN\nq4ghi 1797775430 M20 -nRen\xe9 -h -e CN\n",
    );
    let mut s = Store::open_in_memory().unwrap();
    let r = import_jnos(d.path(), &mut s, &Options::default()).unwrap();
    assert_eq!(s.user_by_login("Q3DEF").unwrap().unwrap().name.as_deref(), Some("José"));
    assert_eq!(s.user_by_login("Q4GHI").unwrap().unwrap().name.as_deref(), Some("René"));
    assert!(r.warnings.iter().any(|w| w == "users.dat:2: not UTF-8; read as Latin-1"), "{r}");
}
