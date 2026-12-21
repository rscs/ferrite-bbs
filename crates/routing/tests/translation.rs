//! JNOS rules translated, rendered as TOML, loaded, and routed: the result
//! has to send each message where the rule says. Synthetic rules and fake
//! calls throughout.

use ferrite_core::MessageType::{self, Bulletin, Personal};
use ferrite_routing::translate::{self, JnosFiles, Translation};
use ferrite_routing::{Directory, Input, Outcome, Router, Routes, Station};

fn station() -> Station {
    Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] }
}

fn translated(files: JnosFiles<'_>) -> Translation {
    translate::translate(&files, &station(), &Default::default())
}

fn router(t: &Translation, dir: Directory) -> Router {
    let routes = Routes::parse("generated", &translate::render(t, "synthetic input")).unwrap();
    Router::new(routes, station(), dir)
}

/// Where `to` from `from` files, as (area, held), or what else happened.
fn filed(rules: &str, to: &str, kind: MessageType, from: Option<&str>, dir: Directory) -> String {
    let t = translated(JnosFiles { rewrite: Some(rules), ..Default::default() });
    let r = router(&t, dir).route(&Input { to, from, kind: Some(kind), received_from: None });
    match &r.outcome {
        Outcome::Delivered { filings, .. } if filings.len() == 1 && filings[0].hold.is_none() => {
            filings[0].area.clone()
        }
        other => format!("{other:?}\n{}", r.trace.join("\n")),
    }
}

/// F86: the first matching line wins, sender rule or not, in either order.
/// System mail still skips sender rules.
#[test]
fn the_first_matching_line_wins() {
    let tech =
        |rules: &str, from| filed(rules, "tech@ww", Bulletin, Some(from), Directory::default());
    assert_eq!(tech("tech@ww archive\n*@*:pat alternate", "pat"), "archive");
    assert_eq!(tech("*@*:pat alternate\ntech@ww archive", "pat"), "alternate");
    assert_eq!(tech("*@*:pat alternate\ntech@ww archive", "sam"), "archive", "not pat");
    assert_eq!(
        tech("*@*:*mailer-daemon* alternate\ntech@ww archive", "mailer-daemon@q1abc"),
        "archive",
        "system mail skips sender rules"
    );
}

/// F87: `?` matches a digit too, so a callsign host is placed; and a bare
/// name's rule holds whether the directory knows the user's home or not.
#[test]
fn placement_covers_what_could_match() {
    assert_eq!(
        filed("*@q?xyz archive", "pat@q2xyz", Personal, None, Directory::default()),
        "archive"
    );
    let mut dir = Directory::default();
    assert_eq!(filed("q3def archive", "q3def", Personal, None, dir.clone()), "archive");
    dir.wp_users.insert("q3def".into(), "q2xyz".into());
    dir.wp_bbs.insert("q2xyz".into(), "q2xyz.ny.usa.noam".into());
    assert_eq!(
        filed("q3def archive", "q3def", Personal, None, dir.clone()),
        "archive",
        "known home"
    );
    dir.users.insert("q3def".into());
    assert_eq!(filed("q3def archive", "q3def", Personal, None, dir), "archive", "a local user");
}

/// F88: a rewrite of some users at a host isn't "this host is us": the rule
/// stays, its capture works, and the host isn't made local for other users.
#[test]
fn a_restricted_host_rewrite_stays_a_rule() {
    let rules = "desk*@q1abc.example.org $1 r";
    let t = translated(JnosFiles { rewrite: Some(rules), ..Default::default() });
    assert_eq!(t.rules_dropped, 0);
    assert!(t.routes.local.hosts.is_empty(), "{:?}", t.routes.local.hosts);
    assert_eq!(
        filed(rules, "deskpat@q1abc.example.org", Personal, None, Directory::default()),
        "pat"
    );
    assert_ne!(filed(rules, "sam@q1abc.example.org", Personal, None, Directory::default()), "sam");
    // The unrestricted form is still the built-in local host.
    let t =
        translated(JnosFiles { rewrite: Some("*@q1abc.example.org $1 r"), ..Default::default() });
    assert_eq!(
        (t.rules_dropped, t.routes.local.hosts.clone()),
        (1, vec!["q1abc.example.org".to_string()])
    );
}

/// F89: only this station's system mail is the built-in exemption; an
/// ordinary sender's rewrite stays a rule.
#[test]
fn an_ordinary_sender_rule_is_kept() {
    let rules = "*@q1abc.example.org:pat $1 r";
    let t = translated(JnosFiles { rewrite: Some(rules), ..Default::default() });
    assert_eq!(t.rules_dropped, 0, "{:?}", t.notes);
    assert_eq!(
        filed(rules, "sam@q1abc.example.org", Personal, Some("pat"), Directory::default()),
        "sam"
    );
    let t = translated(JnosFiles {
        rewrite: Some("*@q1abc*:mailer-daemon@q1abc $1 r"),
        ..Default::default()
    });
    assert_eq!(t.rules_dropped, 1, "the system-mail exemption is still built in");
}

/// F90: an SSID with a destination of its own keeps it, beside the general
/// "this station's SSIDs" fallback.
#[test]
fn an_ssid_rule_keeps_its_destination() {
    let rules = "q1abc-7 archive r\nq1abc-* q1abc r";
    let t = translated(JnosFiles { rewrite: Some(rules), ..Default::default() });
    assert_eq!(t.rules_dropped, 1, "only the general one is built in");
    assert_eq!(filed(rules, "q1abc-7", Personal, None, Directory::default()), "archive");
    assert_eq!(filed(rules, "q1abc-3", Personal, None, Directory::default()), "q1abc");
}

/// F91: forwarding hours that aren't `hhhh` are noted, with the token and
/// line, and the rules don't load until fixed; no hours means any time.
#[test]
fn malformed_hours_stop_the_rules() {
    let t = translated(JnosFiles {
        forward: Some("Q2XYZ 220\nnetrom Q2XYZ-7\n"),
        ..Default::default()
    });
    assert!(
        t.notes.iter().any(|n| n.source == "forward.bbs:1" && n.message.contains("\"220\"")),
        "{:?}",
        t.notes
    );
    assert!(Routes::parse("generated", &translate::render(&t, "x")).is_err());
    let t = translated(JnosFiles {
        forward: Some("Q2XYZ 0023\nnetrom Q2XYZ-7\n"),
        ..Default::default()
    });
    assert_eq!(t.routes.partner[0].hours.as_deref(), Some("00-23"));
    let t =
        translated(JnosFiles { forward: Some("Q2XYZ\nnetrom Q2XYZ-7\n"), ..Default::default() });
    assert_eq!(t.routes.partner[0].hours, None);
}

/// F92: a queue two partners list goes to both, and the translation says
/// so, naming both.
#[test]
fn a_shared_queue_goes_to_every_partner() {
    let t = translated(JnosFiles {
        forward: Some(
            "Q2XYZ 0023\nnetrom Q2XYZ-7\noutbox\n---\nQ4GHI 0023\nnetrom Q4GHI-7\noutbox\n",
        ),
        ..Default::default()
    });
    assert!(
        t.notes
            .iter()
            .any(|n| n.message.contains("outbox") && n.message.contains("Q2XYZ and Q4GHI")),
        "{:?}",
        t.notes
    );
    let r = router(&t, Directory::default()).route(&Input {
        to: "outbox",
        from: None,
        kind: Some(Personal),
        received_from: None,
    });
    assert!(
        matches!(&r.outcome, Outcome::Delivered { forward, .. } if forward == &["Q2XYZ", "Q4GHI"]),
        "{:?}",
        r.outcome
    );
}

/// F93: an alias loop longer than a name naming itself fails to route (and
/// is noted); `all all` still files in `all`.
#[test]
fn alias_loops_fail() {
    let t = translated(JnosFiles {
        alias: Some("team group\ngroup team\nall all\n"),
        ..Default::default()
    });
    assert!(t.notes.iter().any(|n| n.message.contains("team -> group -> team")), "{:?}", t.notes);
    let route = |to| {
        router(&t, Directory::default()).route(&Input {
            to,
            from: None,
            kind: Some(Personal),
            received_from: None,
        })
    };
    let r = route("team");
    assert!(
        matches!(&r.outcome, Outcome::Failed { reason } if reason.contains("loop")),
        "{:?}",
        r.outcome
    );
    let r = route("all");
    assert!(
        matches!(&r.outcome, Outcome::Delivered { filings, .. } if filings[0].area == "all"),
        "{:?}",
        r.outcome
    );
}
