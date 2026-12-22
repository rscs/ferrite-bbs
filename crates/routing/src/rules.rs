//! The routing rules file (`routes.toml`): schema and loading.
//!
//! Rules are grouped by the kind of address they apply to. A message's destination
//! is classified first, and only that class's section is consulted, so a rule
//! written for personal mail can never catch a flood bulletin. Within a section,
//! rules are tried in order and the first match wins.
//!
//! ```toml
//! [local]
//! hosts = ["q1abc.example.org", "*.q1abc.example.org"]
//!
//! [[sender]]
//! from = "q5jkl"
//! refuse = true
//!
//! [[flood]]
//! designator = "ww"
//! category = "jnos*"
//! deliver = ["tcpip"]
//!
//! [[hierarchical]]
//! host = "*.ny.usa.noam"
//! deliver = ["q2xyz"]
//!
//! [[nts]]
//! state = "ny"
//! zip = "105*"
//! deliver = ["nts"]
//!
//! [alias]
//! nts = ["nts", "nts_log"]
//! sysop = ["q1abc"]
//!
//! [[partner]]
//! call = "Q2XYZ"
//! connect = "netrom Q2XYZ-7"
//! areas = ["tech", "all"]
//! queues = ["q2xyz"]
//!
//! [default]
//! flood = { deliver = ["$category"] }
//! hierarchical = { deliver = ["hold"], hold = "no route" }
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The whole rules file.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Routes {
    #[serde(default)]
    pub local: Local,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sender: Vec<Rule>,
    /// Rules for addresses that resolve to this station (`sysop`, `tech`,
    /// `q3def@q1abc`).
    #[serde(default, rename = "local_rule", skip_serializing_if = "Vec::is_empty")]
    pub local_rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flood: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hierarchical: Vec<Rule>,
    /// Personal mail with no hierarchy that White Pages couldn't complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bare: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nts: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub internet: Vec<Rule>,
    /// Local names and what they deliver to: areas, users, partner queues, or
    /// other addresses.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alias: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partner: Vec<Partner>,
    #[serde(default)]
    pub default: Defaults,
}

/// What counts as this station, beyond its own callsign.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Local {
    /// Host names (globs allowed) that mean "this station".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// One rule. Every condition given must match; an omitted condition matches
/// anything. Exactly one of `refuse`, `deliver`, or `rewrite` says what to do.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Glob over the destination address as received, lower case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Glob over the sender. A pattern with `@` matches the whole sender address;
    /// one without matches only the part before the `@`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Flood sections: glob over the category (`tech` in `tech@ww`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Flood sections: glob over the designator (`ww`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub designator: Option<String>,
    /// Hierarchical and internet sections: glob over the host, after White Pages
    /// completion for hierarchical addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// NTS sections: glob over the ZIP code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip: Option<String>,
    /// NTS sections: the two-letter state, as a glob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// NTS sections: the country of a foreign destination (`call@-deu`), as a
    /// glob. Domestic traffic has none, so `country = "*"` matches only
    /// foreign traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,

    /// Refuse the message.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refuse: bool,
    /// Local names to deliver to. `$1`.. refer to `to` captures; `$category`,
    /// `$user`, and `$zip` to the parsed address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deliver: Vec<String>,
    /// Hold what this rule delivers, with this reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    /// Rewrite the destination (`$1@$2`) and route it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<String>,
    /// For `rewrite`: run the rules again on the result (JNOS's `r` flag). When
    /// false, the result is only resolved, without consulting rules.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub again: bool,

    /// Where this rule came from, for `route simulate` (e.g. `rewrite:87`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// A forwarding partner (the `forward.bbs` replacement).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Partner {
    pub call: String,
    /// Hours when forwarding runs, `HH-HH` (inclusive), in UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hours: Option<String>,
    /// How to connect: `netrom Q2XYZ-7`, `telnet host:port`, or `tcp host:port`
    /// (a plain TCP connection, binary-clean, so B1 can run over it: LinBPQ's
    /// FBB port, FBB stations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<String>,
    /// Areas whose messages are forwarded to this partner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub areas: Vec<String>,
    /// Names that mean "send to this partner" without filing locally.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queues: Vec<String>,
    /// The partner is reached through this station's own JNOS, relaying
    /// under the same call during the Stage A cutover. JNOS stamps its R:
    /// line, with our call, on what it relays in, and again on what it
    /// forwards on, so ferrite counts the relay's stamp on top of the trail
    /// as its own (not a loop) and adds no R: line of its own when sending:
    /// the trail shows this station once, as it did under JNOS alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay: bool,
    /// Lines sent after logging in, before forwarding: e.g. `["BBS"]` to
    /// reach the mailbox of a LinBPQ node from its FBB port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after_login: Vec<String>,
    /// B1 over telnet, as FBB does it: offered on telnet to this partner,
    /// calling or called, with each 0xFF byte doubled and nothing else
    /// changed (LinFBB's telnet port). Off for JNOS, whose telnet carries
    /// B1 unescaped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub b1_over_telnet: bool,
    /// Where calls to this partner by telnet or TCP come from, overriding
    /// `[forward] source`: for a partner reached over another network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<std::net::IpAddr>,
}

impl Routes {
    /// Whether `login` (a forwarding account, its call with or without an
    /// SSID) is a partner set for [`Partner::b1_over_telnet`].
    pub fn b1_over_telnet(&self, login: &str) -> bool {
        let base = |c: &str| c.split('-').next().unwrap_or("").to_ascii_uppercase();
        self.partner.iter().any(|p| p.b1_over_telnet && base(&p.call) == base(login))
    }
}

/// What happens when no rule in a section matches.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default = "deliver_name")]
    pub local: Rule,
    #[serde(default = "deliver_category")]
    pub flood: Rule,
    #[serde(default = "hold_no_route")]
    pub hierarchical: Rule,
    #[serde(default = "hold_no_route")]
    pub bare: Rule,
    #[serde(default = "hold_no_route")]
    pub nts: Rule,
    #[serde(default = "hold_no_route")]
    pub internet: Rule,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            local: deliver_name(),
            flood: deliver_category(),
            hierarchical: hold_no_route(),
            bare: hold_no_route(),
            nts: hold_no_route(),
            internet: hold_no_route(),
        }
    }
}

fn deliver_name() -> Rule {
    Rule { deliver: vec!["$user".into()], source: Some("default".into()), ..Default::default() }
}

fn deliver_category() -> Rule {
    Rule { deliver: vec!["$category".into()], source: Some("default".into()), ..Default::default() }
}

fn hold_no_route() -> Rule {
    Rule {
        deliver: vec!["hold".into()],
        hold: Some("no route".into()),
        source: Some("default".into()),
        ..Default::default()
    }
}

/// Why a rules file couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("{path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("{path}:{line}:{column}: {message}")]
    Parse { path: String, line: usize, column: usize, message: String },
    #[error("{path}: {message}")]
    Invalid { path: String, message: String },
}

impl Routes {
    pub fn load(path: &Path) -> Result<Self, RulesError> {
        let shown = path.display().to_string();
        let text = std::fs::read_to_string(path)
            .map_err(|source| RulesError::Io { path: shown.clone(), source })?;
        Self::parse(&shown, &text)
    }

    /// Parses and validates rules text. `path` is used only in messages.
    pub fn parse(path: &str, text: &str) -> Result<Self, RulesError> {
        let routes: Routes = toml::from_str(text).map_err(|e| {
            let message = e.message().trim_end().to_string();
            match e.span() {
                Some(span) => {
                    let before = &text[..span.start.min(text.len())];
                    let line = before.matches('\n').count() + 1;
                    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
                    RulesError::Parse { path: path.into(), line, column, message }
                }
                None => RulesError::Invalid { path: path.into(), message },
            }
        })?;
        routes.validate().map_err(|message| RulesError::Invalid { path: path.into(), message })?;
        Ok(routes)
    }

    fn validate(&self) -> Result<(), String> {
        let sections: [(&str, &[Rule]); 7] = [
            ("sender", &self.sender),
            ("local_rule", &self.local_rules),
            ("flood", &self.flood),
            ("hierarchical", &self.hierarchical),
            ("bare", &self.bare),
            ("nts", &self.nts),
            ("internet", &self.internet),
        ];
        for (name, rules) in sections {
            for (i, r) in rules.iter().enumerate() {
                check_rule(r).map_err(|e| format!("[[{name}]] rule {}: {e}", i + 1))?;
                let allowed: &[&str] = match name {
                    "flood" => &["category", "designator"],
                    "hierarchical" | "internet" => &["host"],
                    "nts" => &["zip", "state", "country"],
                    _ => &[],
                };
                for (field, set) in [
                    ("category", r.category.is_some()),
                    ("designator", r.designator.is_some()),
                    ("host", r.host.is_some()),
                    ("zip", r.zip.is_some()),
                    ("state", r.state.is_some()),
                    ("country", r.country.is_some()),
                ] {
                    if set && !allowed.contains(&field) {
                        return Err(format!(
                            "[[{name}]] rule {}: `{field}` doesn't apply in this section",
                            i + 1
                        ));
                    }
                }
            }
        }
        let d = &self.default;
        for (name, r) in [
            ("local", &d.local),
            ("flood", &d.flood),
            ("hierarchical", &d.hierarchical),
            ("bare", &d.bare),
            ("nts", &d.nts),
            ("internet", &d.internet),
        ] {
            check_rule(r).map_err(|e| format!("[default] {name}: {e}"))?;
        }
        for p in &self.partner {
            if p.call.parse::<ferrite_core::Callsign>().is_err() {
                return Err(format!("[[partner]] {:?} isn't a valid callsign", p.call));
            }
            if let Some(h) = &p.hours
                && parse_hours(h).is_none()
            {
                return Err(format!("[[partner]] {}: hours {h:?} should look like 00-23", p.call));
            }
        }
        Ok(())
    }
}

fn check_rule(r: &Rule) -> Result<(), String> {
    let actions = usize::from(r.refuse)
        + usize::from(!r.deliver.is_empty())
        + usize::from(r.rewrite.is_some());
    if actions != 1 {
        return Err("needs exactly one of `refuse`, `deliver`, or `rewrite`".into());
    }
    if r.hold.is_some() && r.deliver.is_empty() {
        return Err("`hold` needs `deliver`".into());
    }
    Ok(())
}

/// `"00-23"` -> `(0, 23)`.
/// Whether `hour` (UTC, 0 to 23) falls in `from`..=`to`, which wraps past
/// midnight when `from` is later than `to` (`22-02`: 22, 23, 0, 1, 2).
pub fn in_hours((from, to): (u8, u8), hour: u8) -> bool {
    if from <= to { (from..=to).contains(&hour) } else { hour >= from || hour <= to }
}

pub fn parse_hours(s: &str) -> Option<(u8, u8)> {
    let (a, b) = s.split_once('-')?;
    let (a, b): (u8, u8) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a < 24 && b < 24).then_some((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_example_parses() {
        let doc = include_str!("rules.rs");
        let example: String = doc
            .lines()
            .skip_while(|l| !l.starts_with("//! ```toml"))
            .skip(1)
            .take_while(|l| !l.starts_with("//! ```"))
            .map(|l| l.trim_start_matches("//!").strip_prefix(' ').unwrap_or("").to_string() + "\n")
            .collect();
        let r = Routes::parse("example", &example).unwrap();
        assert_eq!(r.flood.len(), 1);
        assert_eq!(r.alias["nts"], vec!["nts", "nts_log"]);
        assert_eq!(r.default.hierarchical.hold.as_deref(), Some("no route"));
    }

    #[test]
    fn errors_name_the_line_or_rule() {
        let e =
            Routes::parse("r.toml", "[[flood]]\ncategory = \"x\"\ndelivr = [\"a\"]\n").unwrap_err();
        assert!(e.to_string().starts_with("r.toml:3:"), "{e}");

        let e = Routes::parse("r.toml", "[[flood]]\ncategory = \"x\"\n").unwrap_err();
        assert!(e.to_string().contains("exactly one"), "{e}");

        let e = Routes::parse("r.toml", "[[bare]]\nzip = \"1*\"\nrefuse = true\n").unwrap_err();
        assert!(e.to_string().contains("`zip` doesn't apply"), "{e}");

        let e = Routes::parse("r.toml", "[[partner]]\ncall = \"QNODE\"\n").unwrap_err();
        assert!(e.to_string().contains("valid callsign"), "{e}");
    }

    #[test]
    fn round_trips_through_toml() {
        let r = Routes {
            flood: vec![Rule {
                to: Some("tech@ww".into()),
                deliver: vec!["tech".into()],
                source: Some("rewrite:3".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = toml::to_string(&r).unwrap();
        assert_eq!(Routes::parse("x", &text).unwrap(), r);
    }

    #[test]
    fn b1_over_telnet_by_login() {
        let r = Routes::parse(
            "r.toml",
            "[[partner]]\ncall = \"Q4GHI\"\nb1_over_telnet = true\n[[partner]]\ncall = \"Q2XYZ\"\n",
        )
        .unwrap();
        assert!(r.b1_over_telnet("q4ghi") && r.b1_over_telnet("Q4GHI-1"));
        assert!(!r.b1_over_telnet("Q2XYZ") && !r.b1_over_telnet("Q3DEF"));
    }

    #[test]
    fn hours() {
        assert_eq!(parse_hours("00-23"), Some((0, 23)));
        assert_eq!(parse_hours("22-02"), Some((22, 2)));
        assert_eq!(parse_hours("0-24"), None);
    }
}
