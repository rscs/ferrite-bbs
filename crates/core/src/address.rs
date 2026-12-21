//! Destination address classification.
//!
//! Every destination is classified *before* any routing rule runs, so that rules
//! match on parsed fields instead of on raw text. Classification is syntax plus the
//! message type. It doesn't know this station's own call or the user table. Telling
//! "local" from "remote", and completing a bare `call@bbs` from White Pages, are
//! later routing steps.
//!
//! The decision table, tried in order (the first row that applies wins):
//!
//! | Row | Condition                                                   | Result         |
//! |-----|-------------------------------------------------------------|----------------|
//! | 1   | host is `nts` + two letters, and type is T, or user is digits or `cro` + the same two letters | NTS |
//! | 2   | host is `-` + a two- or three-letter country (`-deu`)       | NTS, foreign   |
//! | 3   | no `@`, type T                                              | NTS, no state  |
//! | 4   | no `@`, type B                                              | Flood, no designator |
//! | 5   | no `@`, type P or unknown                                   | Bare user      |
//! | 6   | type B                                                      | Flood          |
//! | 7   | dotted host with a `#region` component                      | Hierarchical   |
//! | 8   | dotted host ending in a continent code (`noam`, `euro`)     | Hierarchical   |
//! | 9   | dotted host ending in a country code + short continent (`ita.eu`) | Hierarchical |
//! | 10  | dotted host ending in a packet country code                 | Hierarchical   |
//! | 11  | any other dotted host                                       | Internet       |
//! | 12  | undotted host is a callsign                                 | Bare `user@bbs` |
//! | 13  | any other undotted host                                     | Flood          |
//!
//! Rows 1 and 2 follow the Digital Traffic Network's addressing (Radio Relay
//! International, "Addressing Traffic to Certified Radio Operators", May
//! 2024): `zip@NTSxx` where xx is a US state or Canadian province; `call@-xxx`
//! abroad, where xxx is the three-letter ISO country code; and, for certified
//! radiograms only (precedence C), `CROxx@NTSxx` or `CROxxx@-xxx`, which hubs
//! route by the part before the `@` to the Certified Radio Operators for that
//! state, province, or country.
//!
//! Row 8 exists because many BBSs end their hierarchy with a two-letter continent
//! code (`eu`, `na`, `af`, `oc`, `sa`). Several of those are also DNS top-level
//! domains (`.eu`, `.na`), so a short code counts only after a country code:
//! `bbs.ita.eu` is hierarchical, `example.eu` is a DNS domain.
//!
//! Rows 11 and 12 decide on the host alone, whatever the type (P, T, or unknown,
//! as for SMTP). Bulletin designators (`ww`, `usa`, `noam`) contain no digit,
//! while BBS callsigns always do. Real traffic needs this: the author's JNOS spool
//! holds messages typed P but addressed to `all@usa` and `fbb@ww`, and those are
//! bulletins. Only type B is trusted outright (row 6).
//!
//! Everything is normalized to lower case. The message store keeps the address
//! exactly as received.

use std::fmt;

use crate::callsign::Callsign;
use crate::message::MessageType;

/// A classified destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A bulletin distribution, `category@designator`. The designator is `None`
    /// for a bulletin addressed only to a category (`SB ALL`), which stays local.
    Flood { category: String, designator: Option<String> },
    /// A route to a person, `user@bbs.#region.state.country.continent`. `bbs` is
    /// `None` when the host begins with a region (`user@#nyc.ny.usa.noam`).
    Hierarchical { user: String, bbs: Option<String>, hierarchy: Vec<String> },
    /// Personal mail with no hierarchy: `user` or `user@bbs`. Routing completes it
    /// from the user table or White Pages before the hierarchical rules run.
    Bare { user: String, bbs: Option<String> },
    /// An NTS radiogram: `zip@ntsXX`, where `state` is the two letters after
    /// `nts` (a state or province), or foreign, `call@-deu`, where `country`
    /// is the letters after the dash and `zip` holds the call. A certified
    /// radiogram's `CROxx` appears as the `zip`.
    Nts { zip: String, state: Option<String>, country: Option<String> },
    /// An RFC 5322 address with a DNS domain.
    Internet { local: String, domain: String },
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flood { category, designator: None } => f.write_str(category),
            Self::Flood { category, designator: Some(d) } => write!(f, "{category}@{d}"),
            Self::Hierarchical { user, bbs, hierarchy } => {
                write!(f, "{user}@")?;
                let mut parts = bbs.iter().chain(hierarchy.iter());
                if let Some(first) = parts.next() {
                    f.write_str(first)?;
                }
                for p in parts {
                    write!(f, ".{p}")?;
                }
                Ok(())
            }
            Self::Bare { user, bbs: None } => f.write_str(user),
            Self::Bare { user, bbs: Some(b) } => write!(f, "{user}@{b}"),
            Self::Nts { zip, country: Some(c), .. } => write!(f, "{zip}@-{c}"),
            Self::Nts { zip, state: None, .. } => f.write_str(zip),
            Self::Nts { zip, state: Some(s), .. } => write!(f, "{zip}@nts{s}"),
            Self::Internet { local, domain } => write!(f, "{local}@{domain}"),
        }
    }
}

/// Which row of the decision table produced a classification. `route simulate`
/// shows this so that a surprising result can be traced to its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    NtsHost,
    NtsCountry,
    TrafficNoHost,
    BulletinNoHost,
    UserNoHost,
    BulletinType,
    RegionComponent,
    ContinentSuffix,
    ShortContinentSuffix,
    CountrySuffix,
    DnsDomain,
    CallsignHost,
    DesignatorHost,
}

impl Rule {
    /// The row number in the decision table in this module's documentation.
    pub fn row(self) -> u8 {
        self as u8 + 1
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::NtsHost => "host is ntsXX",
            Self::NtsCountry => "host is -country (foreign NTS)",
            Self::TrafficNoHost => "no host, type T",
            Self::BulletinNoHost => "no host, type B",
            Self::UserNoHost => "no host",
            Self::BulletinType => "type B",
            Self::RegionComponent => "host has a #region component",
            Self::ContinentSuffix => "host ends in a continent code",
            Self::ShortContinentSuffix => "host ends in a country code and a short continent code",
            Self::CountrySuffix => "host ends in a packet country code",
            Self::DnsDomain => "dotted host without packet hierarchy",
            Self::CallsignHost => "undotted host is a callsign",
            Self::DesignatorHost => "undotted host is not a callsign",
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "row {}: {}", self.row(), self.description())
    }
}

/// The result of classification, with the rule that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    pub address: Address,
    pub rule: Rule,
}

/// Why an address couldn't be classified at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    EmptyUser,
    EmptyHost,
    /// `a..b`, or a leading or trailing dot in the host.
    EmptyComponent,
    InvalidChar(char),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "address is empty"),
            Self::EmptyUser => write!(f, "nothing before the @"),
            Self::EmptyHost => write!(f, "nothing after the @"),
            Self::EmptyComponent => write!(f, "empty component in the host"),
            Self::InvalidChar(c) => write!(f, "address contains invalid character {c:?}"),
        }
    }
}

impl std::error::Error for AddressError {}

/// Continent codes used as the last component of hierarchical addresses.
///
/// This list is checked against the author's station's message corpus in M3, and
/// becomes configurable there.
pub const DEFAULT_CONTINENTS: &[&str] =
    &["noam", "ceam", "soam", "carb", "euro", "asia", "afr", "afri", "aunz", "mdle", "medr"];

/// Two-letter continent codes. Some are also DNS top-level domains, so they count
/// only directly after a country code (decision table row 8). `eu`, `na`, `sa`,
/// `af`, and `oc` all appear in the author's station's spool; `as` is included for
/// Asia by analogy.
pub const DEFAULT_SHORT_CONTINENTS: &[&str] = &["na", "sa", "eu", "af", "as", "oc"];

/// Country codes (ISO 3166-1 alpha-3, as packet hierarchies use them) accepted as
/// the last component when the continent has been left off, as in
/// `q3def@q3def.#wma.ma.usa`.
///
/// Deliberately short, and limited to codes that aren't DNS top-level domains.
pub const DEFAULT_COUNTRIES: &[&str] = &[
    "usa", "can", "mex", "gbr", "irl", "deu", "fra", "ita", "esp", "prt", "nld", "bel", "che",
    "aut", "dnk", "swe", "nor", "fin", "pol", "cze", "aus", "nzl", "jpn", "bra", "arg", "chl",
    "ury", "zaf", "isr", "ind", "phl", "rus", "ukr",
];

/// Classifies destination addresses. The default uses [`DEFAULT_CONTINENTS`] and
/// [`DEFAULT_COUNTRIES`].
#[derive(Debug, Clone)]
pub struct Classifier {
    continents: Vec<String>,
    countries: Vec<String>,
}

impl Default for Classifier {
    fn default() -> Self {
        Self::new(DEFAULT_CONTINENTS.iter().copied(), DEFAULT_COUNTRIES.iter().copied())
    }
}

impl Classifier {
    pub fn new<'a>(
        continents: impl IntoIterator<Item = &'a str>,
        countries: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        Self {
            continents: continents.into_iter().map(str::to_ascii_lowercase).collect(),
            countries: countries.into_iter().map(str::to_ascii_lowercase).collect(),
        }
    }

    /// Classifies `raw` for a message of type `kind`. Pass `None` when the type
    /// isn't known, as with mail arriving by SMTP.
    pub fn classify(
        &self,
        raw: &str,
        kind: Option<MessageType>,
    ) -> Result<Classified, AddressError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(AddressError::Empty);
        }
        if let Some(c) = raw.chars().find(|c| c.is_whitespace() || c.is_control()) {
            return Err(AddressError::InvalidChar(c));
        }
        let lower = raw.to_lowercase();

        // The last @ separates user from host: an RFC 5322 local part may contain one.
        let (user, host) = match lower.rsplit_once('@') {
            None => (lower.as_str(), None),
            Some((u, h)) => {
                if u.is_empty() {
                    return Err(AddressError::EmptyUser);
                }
                if h.is_empty() {
                    return Err(AddressError::EmptyHost);
                }
                (u, Some(h))
            }
        };
        let user = user.to_string();

        let Some(host) = host else {
            // Rows 2 to 4.
            return Ok(match kind {
                Some(MessageType::Traffic) => done(
                    Address::Nts { zip: user, state: None, country: None },
                    Rule::TrafficNoHost,
                ),
                Some(MessageType::Bulletin) => {
                    done(Address::Flood { category: user, designator: None }, Rule::BulletinNoHost)
                }
                _ => done(Address::Bare { user, bbs: None }, Rule::UserNoHost),
            });
        };

        // Row 2. A foreign NTS destination, `call@-deu`. Nothing else uses a
        // host starting with a dash, whatever the message type.
        if let Some(country) = nts_country(host) {
            return Ok(done(
                Address::Nts { zip: user, state: None, country: Some(country) },
                Rule::NtsCountry,
            ));
        }

        let components: Vec<&str> = host.split('.').collect();
        if components.iter().any(|c| c.is_empty()) {
            return Err(AddressError::EmptyComponent);
        }

        // Row 1. NTS wins over the message type: a radiogram is never a bulletin.
        if let Some(state) = nts_state(host)
            && (kind == Some(MessageType::Traffic)
                || user.bytes().all(|b| b.is_ascii_digit())
                || user.strip_prefix("cro") == Some(state.as_str()))
        {
            return Ok(done(
                Address::Nts { zip: user, state: Some(state), country: None },
                Rule::NtsHost,
            ));
        }

        // Row 5.
        if kind == Some(MessageType::Bulletin) {
            let designator = Some(host.to_string());
            return Ok(done(Address::Flood { category: user, designator }, Rule::BulletinType));
        }

        if components.len() > 1 {
            // Rows 6 to 9.
            let last = components[components.len() - 1];
            let rule = if components.iter().any(|c| c.starts_with('#')) {
                Rule::RegionComponent
            } else if self.continents.iter().any(|c| c == last) {
                Rule::ContinentSuffix
            } else if DEFAULT_SHORT_CONTINENTS.contains(&last)
                && self.countries.iter().any(|c| c == components[components.len() - 2])
            {
                Rule::ShortContinentSuffix
            } else if self.countries.iter().any(|c| c == last) {
                Rule::CountrySuffix
            } else {
                let domain = host.to_string();
                return Ok(done(Address::Internet { local: user, domain }, Rule::DnsDomain));
            };
            let (bbs, rest) = if components[0].starts_with('#') {
                (None, &components[..])
            } else {
                (Some(components[0].to_string()), &components[1..])
            };
            let hierarchy = rest.iter().map(|s| s.to_string()).collect();
            return Ok(done(Address::Hierarchical { user, bbs, hierarchy }, rule));
        }

        // Rows 10 and 11: an undotted host, decided by the host alone.
        let bbs = Some(host.to_string());
        Ok(if Callsign::looks_like(host) {
            done(Address::Bare { user, bbs }, Rule::CallsignHost)
        } else {
            done(Address::Flood { category: user, designator: bbs }, Rule::DesignatorHost)
        })
    }
}

fn done(address: Address, rule: Rule) -> Classified {
    Classified { address, rule }
}

/// `ntsny` -> `ny`. Exactly `nts` followed by two ASCII letters.
/// `-deu` -> `deu`: a dash and two or three letters.
fn nts_country(host: &str) -> Option<String> {
    let rest = host.strip_prefix('-')?;
    ((2..=3).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| rest.to_string())
}

fn nts_state(host: &str) -> Option<String> {
    let rest = host.strip_prefix("nts")?;
    (rest.len() == 2 && rest.bytes().all(|b| b.is_ascii_alphabetic())).then(|| rest.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use MessageType::{Bulletin as B, Personal as P, Traffic as T};

    fn class(raw: &str, kind: Option<MessageType>) -> Classified {
        Classifier::default().classify(raw, kind).unwrap()
    }

    /// The decision table from the module docs, one or more cases per row.
    #[test]
    fn decision_table() {
        let cases: &[(&str, Option<MessageType>, Rule, &str)] = &[
            ("10591@NTSNY", Some(T), Rule::NtsHost, "10591@ntsny"),
            ("10591@ntsny", None, Rule::NtsHost, "10591@ntsny"),
            ("10591@ntsny", Some(B), Rule::NtsHost, "10591@ntsny"),
            ("10591", Some(T), Rule::TrafficNoHost, "10591"),
            ("ALL", Some(B), Rule::BulletinNoHost, "all"),
            ("q1abc", Some(P), Rule::UserNoHost, "q1abc"),
            ("sysop", None, Rule::UserNoHost, "sysop"),
            ("VHF@NOAM", Some(B), Rule::BulletinType, "vhf@noam"),
            ("tech@ww", Some(B), Rule::BulletinType, "tech@ww"),
            ("hold@q2xyz", Some(B), Rule::BulletinType, "hold@q2xyz"),
            ("all@ny.usa.noam", Some(B), Rule::BulletinType, "all@ny.usa.noam"),
            ("q3def@q3def.#wma.ma.usa", Some(P), Rule::RegionComponent, "q3def@q3def.#wma.ma.usa"),
            ("x@#nyc.ny.usa.noam", Some(P), Rule::RegionComponent, "x@#nyc.ny.usa.noam"),
            ("q4ghi@q4ghi.md.usa.noam", Some(P), Rule::ContinentSuffix, "q4ghi@q4ghi.md.usa.noam"),
            (
                "q5jkl@q5jkl.ilom.ita.eu",
                Some(P),
                Rule::ShortContinentSuffix,
                "q5jkl@q5jkl.ilom.ita.eu",
            ),
            ("q5jkl@q5jkl.wi.usa.na", None, Rule::ShortContinentSuffix, "q5jkl@q5jkl.wi.usa.na"),
            ("info@example.eu", None, Rule::DnsDomain, "info@example.eu"),
            ("q3def@q3def.ma.usa", Some(P), Rule::CountrySuffix, "q3def@q3def.ma.usa"),
            ("pat@q1abc.example.org", Some(P), Rule::DnsDomain, "pat@q1abc.example.org"),
            ("pat@q1abc.example.org", None, Rule::DnsDomain, "pat@q1abc.example.org"),
            ("q3def@q2xyz", Some(P), Rule::CallsignHost, "q3def@q2xyz"),
            ("12345@q2xyz", Some(T), Rule::CallsignHost, "12345@q2xyz"),
            ("q3def@q2xyz", None, Rule::CallsignHost, "q3def@q2xyz"),
            ("all@usa", None, Rule::DesignatorHost, "all@usa"),
            // Seen in real spools: bulletins sent with type P.
            ("all@usa", Some(P), Rule::DesignatorHost, "all@usa"),
            ("fbb@ww", Some(P), Rule::DesignatorHost, "fbb@ww"),
        ];
        for &(raw, kind, rule, shown) in cases {
            let c = class(raw, kind);
            assert_eq!(c.rule, rule, "{raw} {kind:?}");
            assert_eq!(c.address.to_string(), shown, "{raw} {kind:?}");
        }
    }

    #[test]
    fn hierarchical_fields() {
        let c = class("Q3DEF@Q3DEF.#WMA.MA.USA.NOAM", Some(P));
        assert_eq!(
            c.address,
            Address::Hierarchical {
                user: "q3def".into(),
                bbs: Some("q3def".into()),
                hierarchy: vec!["#wma".into(), "ma".into(), "usa".into(), "noam".into()],
            }
        );
    }

    #[test]
    fn bare_bbs_is_not_a_bulletin() {
        // The case from review item A1-2: personal mail to an undotted BBS call.
        assert!(matches!(class("q3def@q2xyz", Some(P)).address, Address::Bare { .. }));
    }

    #[test]
    fn mistyped_bulletin_is_flood() {
        let c = class("all@usa", Some(P));
        let expected = Address::Flood { category: "all".into(), designator: Some("usa".into()) };
        assert_eq!(c.address, expected);
    }

    #[test]
    fn nts_needs_a_zip_unless_typed() {
        // ntsXX with a non-ZIP user isn't traffic unless the message is typed T.
        let c = class("joe@ntsny", Some(P));
        assert_eq!(c.rule, Rule::DesignatorHost);
        assert_eq!(class("joe@ntsny", Some(T)).rule, Rule::NtsHost);
        // The NTS packet addressing convention.
        for (raw, kind) in
            [("CRONY@NTSNY", Some(P)), ("crony@ntsny", Some(B)), ("CRONY@NTSNY", None)]
        {
            let c = class(raw, kind);
            assert_eq!(c.rule, Rule::NtsHost, "{raw}");
            assert_eq!(c.address.to_string(), "crony@ntsny");
        }
        assert_ne!(
            class("crotx@ntsny", Some(P)).rule,
            Rule::NtsHost,
            "cro + another state isn't the convention"
        );
        for (raw, kind) in
            [("Q4GHI@-DEU", Some(T)), ("LONDON@-GBR", Some(P)), ("CRODEU@-DEU", None)]
        {
            let c = class(raw, kind);
            assert_eq!(c.rule, Rule::NtsCountry, "{raw}");
            assert!(matches!(&c.address, Address::Nts { country: Some(_), state: None, .. }));
        }
        assert_eq!(class("Q4GHI@-DEU", Some(T)).address.to_string(), "q4ghi@-deu");
        assert_ne!(class("q4ghi@-de.x", Some(T)).rule, Rule::NtsCountry);
        // ntsny.org is a DNS domain, not an NTS address.
        assert_eq!(class("10591@ntsny.org", None).rule, Rule::DnsDomain);
    }

    #[test]
    fn last_at_splits_user_from_host() {
        let c = class("\"odd@local\"@example.com", None);
        assert_eq!(
            c.address,
            Address::Internet { local: "\"odd@local\"".into(), domain: "example.com".into() }
        );
    }

    #[test]
    fn errors() {
        let k = Classifier::default();
        assert_eq!(k.classify("  ", None), Err(AddressError::Empty));
        assert_eq!(k.classify("@q2xyz", None), Err(AddressError::EmptyUser));
        assert_eq!(k.classify("q3def@", None), Err(AddressError::EmptyHost));
        assert_eq!(k.classify("q3def@a..b", None), Err(AddressError::EmptyComponent));
        assert_eq!(k.classify("q3def@.usa", None), Err(AddressError::EmptyComponent));
        assert_eq!(k.classify("q3 def@q2xyz", None), Err(AddressError::InvalidChar(' ')));
    }

    #[test]
    fn custom_lists() {
        let k = Classifier::new(["noam"], []);
        // Without "usa" in the country list, a continent-less hierarchy reads as DNS.
        assert_eq!(k.classify("q3def@q3def.ma.usa", Some(P)).unwrap().rule, Rule::DnsDomain);
    }

    #[test]
    fn rule_rows_match_the_table() {
        assert_eq!(Rule::NtsHost.row(), 1);
        assert_eq!(Rule::NtsCountry.row(), 2);
        assert_eq!(Rule::ShortContinentSuffix.row(), 9);
        assert_eq!(Rule::DesignatorHost.row(), 13);
    }
}
