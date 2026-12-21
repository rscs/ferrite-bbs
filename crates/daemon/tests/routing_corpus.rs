//! Import a JNOS directory, translate its rules, and replay every message: each
//! must be filed where JNOS filed it.
//!
//! The public test uses a synthetic directory (fake calls). The private test runs
//! the same check on a real JNOS snapshot, and only when pointed at one:
//!
//! ```sh
//! FERRITE_PRIVATE_JNOS='C:\Temp\jnos' FERRITE_PRIVATE_CALL=Q1ABC cargo test --test routing_corpus -- --ignored --nocapture
//! ```

use std::path::Path;

use ferrite_core::MessageType;
use ferrite_routing::translate::{self, JnosFiles};
use ferrite_routing::{Directory, Input, Outcome, Router, Routes, Station};
use ferrite_store::Store;

fn replay(jnos: &Path, call: &str) -> (usize, Vec<String>, Router) {
    let mut store = Store::open_in_memory().unwrap();
    ferrite_import::import_jnos(jnos, &mut store, &Default::default()).unwrap();
    let f = ferrite_import::read_routing_files(jnos).unwrap();
    let station = Station { callsign: call.parse().unwrap(), hosts: vec![] };
    let t = translate::translate(
        &JnosFiles {
            rewrite: f.rewrite.as_deref(),
            alias: f.alias.as_deref(),
            forward: f.forward.as_deref(),
        },
        &station,
        &f.areas,
    );
    // Through the rendered text, as a user would load it.
    let routes = Routes::parse("rendered", &translate::render(&t, "test")).unwrap();
    let d = store.directory().unwrap();
    let dir = Directory {
        areas: d.areas.into_iter().collect(),
        users: d.users.into_iter().collect(),
        wp_users: d.wp_users.into_iter().collect(),
        wp_bbs: d.wp_bbs.into_iter().collect(),
    };
    let router = Router::new(routes, station, dir);

    let corpus = store.corpus().unwrap();
    let mut differ = Vec::new();
    for m in &corpus {
        let to = m.to_addr.clone().unwrap_or_default();
        let r = router.route(&Input {
            to: &to,
            from: m.from_addr.as_deref(),
            kind: m.kind.and_then(MessageType::from_letter),
            received_from: None,
        });
        let got: Vec<String> = match &r.outcome {
            Outcome::Delivered { filings, .. } => filings.iter().map(|f| f.area.clone()).collect(),
            other => vec![format!("{other:?}")],
        };
        let mut want = m.areas.clone();
        want.sort();
        if got != want {
            differ.push(format!("{to}: JNOS {want:?}, rules {got:?}\n  {}", r.trace.join("\n  ")));
        }
    }
    (corpus.len(), differ, router)
}

fn write(dir: &Path, name: &str, text: &str) {
    let p = dir.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn msg(bid: &str, to: &str, kind: &str) -> String {
    format!(
        "From q2xyz@q2xyz.#rich.ny.usa.noam Sat Dec 19 14:51:19 2026\r\n\
         Date: 19 Dec 26 14:51:00 GMT\r\nMessage-Id: <{bid}@q2xyz.bbs>\r\n\
         From: q2xyz@q2xyz.#rich.ny.usa.noam\r\nTo: {to}\r\nSubject: s\r\n\
         X-BBS-Msg-Type: {kind}\r\n\r\nbody\r\n\r\n"
    )
}

#[test]
fn synthetic_jnos_directory_replays_exactly() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    write(dir, "areas", "tech Technical\ntcpip TCP/IP\nall General\nnts Radiograms\n");
    write(
        dir,
        "rewrite",
        "*@q1abc.example.org $1 r\njnos*@ww tcpip\nfbb@ww tcpip\n*@ww all #catch-all\n\
         105*@ntsny nts\n*@ntsny q2xyz\n*@*.ny.usa.noam q2xyz\n",
    );
    write(dir, "alias", "nts nts nts_log\nq2xyz q2xyz\nall all !ng!all\n");
    write(dir, "forward.bbs", "---\nQ2XYZ 0023\nnetrom Q2XYZ-7\nq2xyz\nall\ntech\ntcpip\n---\n");
    write(
        dir,
        "mail/tcpip.txt",
        &(msg("1_Q2XYZ", "jnos2@ww", "B") + &msg("2_Q2XYZ", "fbb@ww", "P")),
    );
    write(dir, "mail/all.txt", &msg("3_Q2XYZ", "misc@ww", "B"));
    write(dir, "mail/nts.txt", &msg("4_Q2XYZ", "10591@ntsny", "T"));
    write(dir, "mail/nts_log.txt", &msg("4_Q2XYZ", "10591@ntsny", "T"));

    let (n, differ, router) = replay(dir, "Q1ABC");
    assert_eq!(n, 4, "the NTS copy in two areas is one message");
    assert!(differ.is_empty(), "{}", differ.join("\n"));

    // Forwarding, which the filing replay can't see.
    let fwd = |to, kind, from_partner: Option<&str>| match router
        .route(&Input { to, from: None, kind: Some(kind), received_from: from_partner })
        .outcome
    {
        Outcome::Delivered { forward, filings, .. } => {
            (forward, filings.into_iter().map(|f| f.area).collect::<Vec<_>>())
        }
        other => panic!("{other:?}"),
    };
    use MessageType::{Bulletin as B, Personal as P, Traffic as T};
    assert_eq!(fwd("q3def@q3def.#nyc.ny.usa.noam", P, None).0, vec!["Q2XYZ"]);
    assert_eq!(fwd("11201@ntsny", T, None).0, vec!["Q2XYZ"]);
    assert_eq!(fwd("11201@ntsny", T, Some("Q2XYZ")).1, vec!["hold"], "a loop is held");
    assert_eq!(fwd("tech@ww", B, Some("Q2XYZ")).0, Vec::<String>::new(), "not back to the sender");
}

#[test]
#[ignore = "needs a private JNOS snapshot: set FERRITE_PRIVATE_JNOS and FERRITE_PRIVATE_CALL, pass --ignored"]
fn private_jnos_snapshot_replays_exactly() {
    let jnos = std::env::var("FERRITE_PRIVATE_JNOS")
        .expect("FERRITE_PRIVATE_JNOS: the JNOS directory (this test only runs on purpose)");
    let call = std::env::var("FERRITE_PRIVATE_CALL").expect("FERRITE_PRIVATE_CALL: its callsign");
    let (n, differ, _) = replay(Path::new(&jnos), &call);
    assert!(n > 0);
    println!("replayed {n} messages from the snapshot");
    assert!(differ.is_empty(), "{} of {n} differ:\n{}", differ.len(), differ.join("\n"));
}
