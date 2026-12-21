//! Routing: which areas a message is filed in, which partners it is forwarded
//! to, or why it is refused. Replaces JNOS's `rewrite`, `alias`, and the area
//! lists of `forward.bbs`.
//!
//! - [`rules`]: the `routes.toml` schema
//! - [`engine`]: the router and its step-by-step trace (`route simulate`)
//! - [`translate`]: converts JNOS `rewrite`, `alias`, and `forward.bbs`

pub mod engine;
pub mod glob;
pub mod rules;
pub mod translate;

pub use engine::{
    Class, Delivery, Directory, Filing, Input, Outcome, Routed, Router, SMTP_QUEUE, SMTP_TARGET,
    Station,
};
pub use rules::{Partner, Routes, Rule, RulesError};

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_core::MessageType::{Bulletin as B, Personal as P, Traffic as T};

    const RULES: &str = r#"
        [local]
        hosts = ["q1abc.example.org", "*.q1abc.example.org"]

        [[sender]]
        to = "*@*"
        from = "q5jkl"
        refuse = true
        source = "sender-rule"

        [[flood]]
        to = "*@ww"
        category = "jnos*"
        deliver = ["tcpip"]

        [[flood]]
        designator = "euro"
        refuse = true

        [[hierarchical]]
        host = "*.ny.usa.noam"
        deliver = ["q2xyz"]

        [[nts]]
        zip = "crony"
        deliver = ["cro"]

        [[nts]]
        country = "*"
        deliver = ["intl"]

        [[nts]]
        state = "ny"
        zip = "105*"
        deliver = ["nts"]

        [[nts]]
        deliver = ["q2xyz"]

        [[local_rule]]
        to = "sysop"
        deliver = ["q1abc"]

        [alias]
        nts = ["nts", "nts_log"]
        all = ["all", "!ng!all"]
        q2xyz = ["q2xyz"]

        [[partner]]
        call = "Q2XYZ"
        areas = ["tech", "all", "tcpip"]
        queues = ["q2xyz"]
    "#;

    fn router() -> Router {
        let routes = Routes::parse("test", RULES).unwrap();
        let station = Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
        let mut dir = Directory::default();
        for a in ["tech", "all", "tcpip", "nts", "nts_log", "hold", "cro", "intl"] {
            dir.areas.insert(a.into());
        }
        dir.wp_users.insert("q3def".into(), "q4ghi".into());
        dir.wp_bbs.insert("q4ghi".into(), "q4ghi.#nyc.ny.usa.noam".into());
        Router::new(routes, station, dir)
    }

    fn route(to: &str, from: Option<&str>, kind: Option<ferrite_core::MessageType>) -> Routed {
        router().route(&Input { to, from, kind, received_from: None })
    }

    fn filed(r: &Routed) -> (Vec<String>, Vec<String>) {
        match &r.outcome {
            Outcome::Delivered { filings, forward, .. } => {
                (filings.iter().map(|f| f.area.clone()).collect(), forward.clone())
            }
            other => panic!("{other:?}\n{}", r.trace.join("\n")),
        }
    }

    #[test]
    fn flood_rules_and_default_category() {
        let r = route("jnos2@ww", None, Some(B));
        assert_eq!(filed(&r), (vec!["tcpip".into()], vec!["Q2XYZ".into()]));
        // No rule: filed by category; tech is carried by the partner.
        assert_eq!(
            filed(&route("tech@ww", None, Some(B))),
            (vec!["tech".into()], vec!["Q2XYZ".into()])
        );
        assert!(matches!(route("x@euro", None, Some(B)).outcome, Outcome::Refused { .. }));
    }

    #[test]
    fn personal_rules_never_catch_bulletins() {
        // A hierarchical rule for *.ny.usa.noam can't touch a flood bulletin.
        let r = route("all@ny.usa.noam", None, Some(B));
        assert_eq!(filed(&r).0, vec!["all".to_string()]);
    }

    #[test]
    fn white_pages_completes_bare_addresses() {
        let r = route("q3def@q4ghi", None, Some(P));
        assert_eq!(filed(&r), (vec![], vec!["Q2XYZ".into()]), "{}", r.trace.join("\n"));
        assert!(r.trace.iter().any(|t| t.starts_with("white pages: q3def -> q3def@q4ghi.#nyc")));
        // A bare call with no host, known to WP, is completed too.
        assert_eq!(filed(&route("q3def", None, Some(P))).1, vec!["Q2XYZ".to_string()]);
    }

    #[test]
    fn local_addresses_aliases_and_ssids() {
        assert_eq!(filed(&route("sysop", None, Some(P))).0, vec!["q1abc".to_string()]);
        assert_eq!(filed(&route("q1abc-7", None, Some(P))).0, vec!["q1abc".to_string()]);
        assert_eq!(
            filed(&route("pat@mail.q1abc.example.org", None, None)).0,
            vec!["pat".to_string()]
        );
        // The user%host@us route hack.
        let r = route("q3def%q4ghi@q1abc.example.org", None, None);
        assert_eq!(filed(&r).1, vec!["Q2XYZ".to_string()], "{}", r.trace.join("\n"));
        // An alias with a newsgroup gateway target files the area and skips the gateway.
        let r = route("all", None, Some(B));
        assert_eq!(filed(&r).0, vec!["all".to_string()]);
        assert!(r.trace.iter().any(|t| t.contains("!ng!all")));
    }

    #[test]
    fn nts_by_zip_with_copy() {
        let r = route("10591@ntsny", None, Some(T));
        assert_eq!(filed(&r).0, vec!["nts".to_string(), "nts_log".to_string()]);
        let r = route("11201@ntsny", None, Some(T));
        assert_eq!(filed(&r), (vec![], vec!["Q2XYZ".into()]));
    }

    /// RRI's DTN addressing: certified radiograms to `CROxx@NTSxx` go to the
    /// state's Certified Radio Operators, by the part before the `@`; foreign
    /// traffic is `call@-xxx`. Ordinary ZIP traffic is untouched.
    #[test]
    fn certified_and_foreign_nts() {
        assert_eq!(filed(&route("CRONY@NTSNY", None, Some(T))).0, ["cro"]);
        assert_eq!(filed(&route("crony@ntsny", None, Some(P))).0, ["cro"], "even if sent as SP");
        assert_eq!(filed(&route("Q5JKL@-DEU", None, Some(T))).0, ["intl"]);
        assert_eq!(filed(&route("CRODEU@-DEU", None, Some(T))).0, ["intl"]);
        // `country = "*"` doesn't catch domestic traffic.
        assert_eq!(filed(&route("10591@ntsny", None, Some(T))).0, ["nts", "nts_log"]);
        assert_eq!(filed(&route("11201@ntsny", None, Some(T))), (vec![], vec!["Q2XYZ".into()]));
    }

    #[test]
    fn never_back_to_the_sender() {
        // NTS traffic for a ZIP we don't serve, from the partner we'd send it to:
        // held as a loop, not bounced back.
        let r = router().route(&Input {
            to: "11201@ntsny",
            from: None,
            kind: Some(T),
            received_from: Some("Q2XYZ-7"),
        });
        match &r.outcome {
            Outcome::Delivered { filings, forward, .. } => {
                assert!(forward.is_empty());
                assert_eq!(filings[0].area, "hold");
                assert_eq!(filings[0].hold.as_deref(), Some("route leads back to Q2XYZ"));
            }
            other => panic!("{other:?}"),
        }
        assert!(r.trace.iter().any(|t| t.contains("not back to q2xyz")));
        let r = router().route(&Input {
            to: "tech@ww",
            from: None,
            kind: Some(B),
            received_from: Some("Q2XYZ"),
        });
        assert_eq!(filed(&r), (vec!["tech".into()], vec![]));
    }

    #[test]
    fn sender_rules_and_system_mail() {
        let r = route("tech@ww", Some("q5jkl@q5jkl.#x.ny.usa.noam"), Some(B));
        assert!(matches!(r.outcome, Outcome::Refused { ref by } if by == "sender-rule"));
        // The station's own MAILER-DAEMON is never subject to sender rules.
        let r = route("tech@ww", Some("mailer-daemon@q1abc"), Some(B));
        assert_eq!(filed(&r).0, vec!["tech".to_string()]);
    }

    #[test]
    fn unrouted_personal_mail_is_held() {
        let r = route("q5jkl@q5jkl.#x.ca.usa.noam", None, Some(P));
        match r.outcome {
            Outcome::Delivered { filings, .. } => {
                assert_eq!(
                    filings,
                    vec![Filing { area: "hold".into(), hold: Some("no route".into()) }]
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// F30: what a partner carries goes out only if some of it isn't held. A
    /// rule's hold on a queue it names holds that delivery too.
    #[test]
    fn deliveries_wait_for_holds() {
        let routes = Routes::parse(
            "t",
            r#"
[alias]
both = ["tech@ww", "news@ww"]

[[flood]]
category = "tech"
deliver = ["tech"]
hold = "review"

[[flood]]
category = "news"
deliver = ["news"]

[[flood]]
category = "queued"
deliver = ["q4ghi"]
hold = "review"

[[partner]]
call = "Q4GHI"
areas = ["tech", "news"]
queues = ["q4ghi"]
"#,
        )
        .unwrap();
        let router = Router::new(
            routes,
            Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] },
            Directory::default(),
        );
        let deliveries = |to: &str| match router
            .route(&Input {
                to,
                from: None,
                kind: Some(ferrite_core::MessageType::Bulletin),
                received_from: None,
            })
            .outcome
        {
            Outcome::Delivered { deliveries, .. } => deliveries,
            other => panic!("{other:?}"),
        };
        let held = |d: Vec<Delivery>| d.into_iter().map(|d| (d.queue, d.held)).collect::<Vec<_>>();
        assert_eq!(
            held(deliveries("tech@ww")),
            [("Q4GHI".to_string(), Some("review".to_string()))]
        );
        assert_eq!(held(deliveries("news@ww")), [("Q4GHI".to_string(), None)]);
        assert_eq!(held(deliveries("both")), [("Q4GHI".to_string(), None)], "one copy isn't held");
        assert_eq!(
            held(deliveries("queued@ww")),
            [("Q4GHI".to_string(), Some("review".to_string()))]
        );
    }

    /// F27, F28: a delivery goes to the address routing made of the message:
    /// a rewrite's result, or each of an alias's internet addresses, once.
    #[test]
    fn deliveries_carry_their_address() {
        let routes = Routes::parse(
            "t",
            r#"
[alias]
team = ["a@example.org", "b@example.net", "a@example.org"]
pals = ["q5jkl@q2xyz.#nyc.ny.usa.noam", "q4ghi@q2xyz.#nyc.ny.usa.noam"]

[[internet]]
to = "old@example.org"
rewrite = "new@example.net"

[[internet]]
deliver = ["!smtp"]

[[hierarchical]]
to = "q3def@q5jkl.*"
rewrite = "q3def@q2xyz.#nyc.ny.usa.noam"

[[hierarchical]]
host = "*.ny.usa.noam"
deliver = ["q2xyz"]

[[partner]]
call = "Q2XYZ"
queues = ["q2xyz"]
"#,
        )
        .unwrap();
        let router = Router::new(
            routes,
            Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] },
            Directory::default(),
        );
        let to = |to: &str| match router
            .route(&Input {
                to,
                from: None,
                kind: Some(ferrite_core::MessageType::Personal),
                received_from: None,
            })
            .outcome
        {
            Outcome::Delivered { deliveries, .. } => {
                deliveries.into_iter().map(|d| (d.queue, d.to)).collect::<Vec<_>>()
            }
            other => panic!("{other:?}"),
        };
        let some = |q: &str, a: &str| (q.to_string(), Some(a.to_string()));
        assert_eq!(to("old@example.org"), [some("SMTP", "new@example.net")]);
        assert_eq!(to("pat@example.org"), [("SMTP".to_string(), None)], "its own To");
        assert_eq!(to("team"), [some("SMTP", "a@example.org"), some("SMTP", "b@example.net")]);
        assert_eq!(
            to("q3def@q5jkl.#nyc.ny.usa.noam"),
            [some("Q2XYZ", "q3def@q2xyz.#nyc.ny.usa.noam")],
            "to a BBS too: a user who moved"
        );
        assert_eq!(
            to("pals"),
            [some("Q2XYZ", "q5jkl@q2xyz.#nyc.ny.usa.noam")],
            "a BBS partner gets a message once"
        );
    }
}
