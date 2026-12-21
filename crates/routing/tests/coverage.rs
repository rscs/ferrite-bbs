//! Cases the routing unit tests missed: every hour boundary, the window
//! across midnight, and partner areas matched without regard to case, held
//! and sender-excluded too. Fake calls throughout.

use ferrite_core::MessageType;
use ferrite_routing::rules::{in_hours, parse_hours};
use ferrite_routing::{Input, Outcome, Router, Routes, Station};

/// F108: every valid hour at either end parses; 24 and up at either end, or
/// both, don't.
#[test]
fn hour_boundaries() {
    for h in 0..=23 {
        assert_eq!(parse_hours(&format!("{h:02}-00")), Some((h, 0)));
        assert_eq!(parse_hours(&format!("00-{h:02}")), Some((0, h)));
    }
    for s in ["24-00", "00-24", "24-24", "25-03", "23-99", "-1-03", "0023", ""] {
        assert_eq!(parse_hours(s), None, "{s}");
    }
}

/// F108: when a window is open, including one across midnight.
#[test]
fn windows_across_midnight() {
    let open = |w: (u8, u8)| (0..24).filter(|&h| in_hours(w, h)).collect::<Vec<u8>>();
    assert_eq!(open((22, 2)), [0, 1, 2, 22, 23]);
    assert_eq!(open((8, 17)), (8..=17).collect::<Vec<u8>>());
    assert_eq!(open((0, 23)), (0..24).collect::<Vec<u8>>(), "all day");
    assert_eq!(open((5, 5)), [5], "one hour");
}

fn routed(rules: &str, to: &str, received_from: Option<&str>) -> Outcome {
    let routes = Routes::parse("test", rules).unwrap();
    let station = Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
    Router::new(routes, station, Default::default())
        .route(&Input { to, kind: Some(MessageType::Bulletin), from: None, received_from })
        .outcome
}

/// F109: a partner carries an area however its name is written, and the
/// forward goes to that partner, not just the local filing.
#[test]
fn partner_areas_ignore_case() {
    for area in ["tech", "TECH", "Tech"] {
        let rules = format!("[[partner]]\ncall = 'Q2XYZ'\nareas = ['{area}']\n");
        let Outcome::Delivered { forward, filings, .. } = routed(&rules, "tech@ww", None) else {
            panic!("{area}")
        };
        assert_eq!(forward, ["Q2XYZ"], "{area}");
        assert_eq!(filings[0].area, "tech");
    }
}

/// F109: in mixed case, a held filing makes a held delivery, and the
/// partner the bulletin came from doesn't get it back.
#[test]
fn partner_areas_in_mixed_case_hold_and_exclude() {
    let rules = "[[flood]]\ncategory = 'tech'\ndeliver = ['TECH']\nhold = 'review'\n\
                 [[partner]]\ncall = 'Q2XYZ'\nareas = ['Tech']\n\
                 [[partner]]\ncall = 'Q4GHI'\nareas = ['tECH']\n";
    let Outcome::Delivered { deliveries, .. } = routed(rules, "tech@ww", None) else { panic!() };
    let held: Vec<(String, Option<String>)> =
        deliveries.into_iter().map(|d| (d.queue, d.held)).collect();
    assert_eq!(
        held,
        [
            ("Q2XYZ".to_string(), Some("review".to_string())),
            ("Q4GHI".to_string(), Some("review".to_string()))
        ]
    );
    let Outcome::Delivered { forward, .. } = routed(rules, "tech@ww", Some("q2xyz-7")) else {
        panic!()
    };
    assert_eq!(forward, ["Q4GHI"], "not back to Q2XYZ, whatever the case");
}
