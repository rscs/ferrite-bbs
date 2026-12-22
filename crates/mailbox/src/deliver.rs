//! Posting a message: the one path every way in (BBS, SMTP, forwarding) uses.
//!
//! Check the BID and route; then, in one transaction, assign the BID if none
//! was given, build the stored message, file it in each area, queue it for
//! each partner, and record the BID. [`post_all`] does several in one
//! transaction, all or nothing.

use ferrite_core::{Bid, Callsign, MessageType};
use ferrite_routing::{Delivery, Directory, Filing, Input, Outcome, Router, Routes, Station};
use ferrite_store::{AreaKind, Hold, NewMessage, Store, StoreError, Tx};

/// A message to post.
#[derive(Debug, Clone)]
pub struct Post<'a> {
    pub kind: MessageType,
    pub to: &'a str,
    /// The full sender address, e.g. `q3def@q1abc.#nyc.ny.usa.noam`.
    pub from: &'a str,
    pub subject: &'a str,
    /// The text, with CRLF line endings.
    pub body: &'a [u8],
    /// A BID given by the sender. `None` assigns one.
    pub bid: Option<&'a str>,
    /// Where it came from, e.g. `telnet:Q3DEF`.
    pub origin: &'a str,
    /// The partner it arrived from, which never gets it back.
    pub received_from: Option<&'a str>,
    /// A complete message to store as received (headers and body), as from
    /// SMTP or forwarding. `body` is then ignored, and only headers the message
    /// lacks are added.
    pub raw: Option<&'a [u8]>,
    /// A trace line to put first, e.g. an SMTP `Received:` header (no CRLF).
    pub received: Option<&'a str>,
    /// Hold every filing for this reason, e.g. a message that is too old or
    /// has looped. Its deliveries wait for a sysop's release, except a loop's:
    /// forwarding is what loops, so a released loop is only filed.
    pub force_hold: Option<Hold>,
    /// When it was originally sent (epoch seconds), if known, e.g. from the
    /// originating station's R: line. Defaults to now.
    pub date_sent: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    pub message_id: i64,
    pub bid: String,
    pub filings: Vec<Filing>,
    /// The queues it went into ready to go (not waiting for a hold).
    pub forward: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PostError {
    #[error("BID {0} has already been seen")]
    DuplicateBid(String),
    #[error("invalid BID: {0}")]
    BadBid(String),
    #[error("refused by {0}")]
    Refused(String),
    #[error("can't route: {0}")]
    Unroutable(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The directory routing needs, from the store.
pub fn directory(store: &Store) -> Result<Directory, StoreError> {
    let d = store.directory()?;
    Ok(Directory {
        areas: d.areas.into_iter().collect(),
        users: d.users.into_iter().collect(),
        wp_users: d.wp_users.into_iter().collect(),
        wp_bbs: d.wp_bbs.into_iter().collect(),
    })
}

/// Routes and stores `p`. Runs on the store thread.
/// What a post is routed by: the rules and the station as they stood when
/// it was submitted (A32.1). A front end takes these before it queues its
/// store job, so a reload while the store is busy can't move a post that was
/// already submitted to the other side of a rule change; a post submitted
/// after the reload follows the new rules. Built from a [`Context`] with
/// [`Context::post_rules`], or directly (a test needs nothing else).
///
/// [`Context`]: crate::Context
/// [`Context::post_rules`]: crate::Context::post_rules
#[derive(Debug, Clone)]
pub struct PostRules {
    pub routes: std::sync::Arc<Routes>,
    pub station: Station,
}

impl PostRules {
    /// [`post`] under these rules.
    pub fn post(&self, store: &mut Store, p: &Post<'_>) -> Result<Posted, PostError> {
        post(store, &self.routes, &self.station, p)
    }
}

pub fn post(
    store: &mut Store,
    routes: &Routes,
    station: &Station,
    p: &Post<'_>,
) -> Result<Posted, PostError> {
    let prepared = prepare(store, routes, station, p)?;
    let now = jiff::Timestamp::now();
    Ok(store.transaction(|tx| commit(tx, station, p, &prepared, now, &[]))?)
}

/// What became of one message in [`post_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filed {
    Posted(Posted),
    /// Its BID was already seen: accepted and dropped, as a BBS does.
    Duplicate(String),
}

/// Routes and stores several messages (an SMTP message's recipients) all or
/// nothing: either every one is stored, or, on any error, none is. A
/// duplicate BID isn't an error; that message is just dropped.
pub fn post_all(
    store: &mut Store,
    routes: &Routes,
    station: &Station,
    posts: &[Post<'_>],
) -> Result<Vec<Filed>, PostError> {
    let mut prepared = Vec::with_capacity(posts.len());
    for p in posts {
        prepared.push(match prepare(store, routes, station, p) {
            Ok(x) => Ok(x),
            Err(PostError::DuplicateBid(b)) => Err(b),
            Err(e) => return Err(e),
        });
    }
    let now = jiff::Timestamp::now();
    // A BID made for one message mustn't be one another message here brings,
    // or the batch could never be stored (F29).
    let given: Vec<String> =
        prepared.iter().filter_map(|p| p.as_ref().ok()?.given_bid.clone()).collect();
    Ok(store.transaction(|tx| {
        let mut out = Vec::with_capacity(posts.len());
        for (p, prep) in posts.iter().zip(&prepared) {
            out.push(match prep {
                Ok(prep) => Filed::Posted(commit(tx, station, p, prep, now, &given)?),
                Err(bid) => Filed::Duplicate(bid.clone()),
            });
        }
        Ok(out)
    })?)
}

/// A message checked and routed, ready to store.
#[derive(Debug)]
struct Prepared {
    given_bid: Option<String>,
    filings: Vec<Filing>,
    deliveries: Vec<Delivery>,
    wp_updates: Vec<crate::wp::Entry>,
}

/// Checks the BID and routes `p`. Reads only.
fn prepare(
    store: &Store,
    routes: &Routes,
    station: &Station,
    p: &Post<'_>,
) -> Result<Prepared, PostError> {
    let given_bid = match p.bid {
        Some(b) => {
            Some(b.parse::<Bid>().map_err(|e| PostError::BadBid(e.to_string()))?.to_string())
        }
        None => None,
    };
    if let Some(b) = &given_bid
        && store.bid_seen(b)?
    {
        return Err(PostError::DuplicateBid(b.clone()));
    }

    let router = Router::new(routes.clone(), station.clone(), directory(store)?);
    let routed = router.route(&Input {
        to: p.to,
        from: Some(p.from),
        kind: Some(p.kind),
        received_from: p.received_from,
    });
    let (mut filings, mut deliveries) = match routed.outcome {
        Outcome::Delivered { filings, deliveries, .. } => (filings, deliveries),
        Outcome::Refused { by } => return Err(PostError::Refused(by)),
        Outcome::Failed { reason } => return Err(PostError::Unroutable(reason)),
    };

    // White Pages traffic is read, not filed.
    let to_wp = filings.iter().any(|f| crate::wp::SINKS.contains(&f.area.as_str()));
    filings.retain(|f| !crate::wp::SINKS.contains(&f.area.as_str()));
    let wp_updates = if to_wp {
        let body = p.raw.map_or(p.body, ferrite_core::message::body_of);
        crate::wp::parse_body(body)
    } else {
        Vec::new()
    };

    if let Some(h) = &p.force_hold {
        let reason = match h {
            Hold::Loop => "loop".to_string(),
            Hold::Age => "age".to_string(),
            Hold::Manual => "manual".to_string(),
            Hold::Rule(r) | Hold::Other(r) => r.clone(),
        };
        if filings.is_empty() {
            filings.push(Filing { area: "hold".into(), hold: Some(reason.clone()) });
        }
        for f in &mut filings {
            f.hold = Some(reason.clone());
        }
        if matches!(h, Hold::Loop) {
            deliveries.clear();
        } else {
            // Kept, waiting: the release sends them (F31).
            for d in &mut deliveries {
                d.held = Some(reason.clone());
            }
        }
    }
    // A delivery that waits needs a held copy a sysop can see and release.
    if let Some(reason) = deliveries.iter().find_map(|d| d.held.clone())
        && filings.iter().all(|f| f.hold.is_none())
    {
        filings.push(Filing { area: "hold".into(), hold: Some(reason) });
    }

    Ok(Prepared { given_bid, filings, deliveries, wp_updates })
}

/// Stores a prepared message: inside the caller's transaction.
fn commit(
    tx: &Tx<'_>,
    station: &Station,
    p: &Post<'_>,
    prepared: &Prepared,
    now: jiff::Timestamp,
    avoid: &[String],
) -> Result<Posted, StoreError> {
    let Prepared { given_bid, filings, deliveries, wp_updates } = prepared;
    let own = station.callsign.base().to_string();
    let bid = match given_bid {
        Some(b) => b.clone(),
        // The next number whose BID nobody has used: not a stored message,
        // not the history (a partner may remember it), not one of this
        // batch's (F29).
        None => loop {
            let n = tx.next_counter("bid")?;
            let b = format!("{}_{own}", base36(n));
            if b.len() > MAX_BID {
                return Err(StoreError::Invalid(format!("BID {b} is longer than {MAX_BID}")));
            }
            if !tx.bid_taken(&b)? && !avoid.contains(&b) {
                break b;
            }
        },
    };
    let raw = match p.raw {
        Some(r) => wrap_raw(p, r, &bid, &own),
        None => build_raw(p, &bid, &own, now),
    };
    let envelope =
        format!("From {} {}\r\n", p.from, now.strftime("%a %b %e %H:%M:%S %Y")).into_bytes();
    let id = tx.insert_message(&NewMessage {
        bid: Some(bid.clone()),
        kind: Some(p.kind.letter()),
        to_addr: Some(p.to.to_string()),
        from_addr: Some(p.from.to_string()),
        subject: Some(p.subject.to_string()),
        date_sent: Some(p.date_sent.unwrap_or(now.as_second())),
        date_sent_raw: None,
        received_at: Some(now.as_second()),
        envelope: Some(envelope),
        raw,
        origin: p.origin.to_string(),
    })?;
    for f in filings {
        let kind = if f.area == "hold" {
            AreaKind::Hold
        } else if Callsign::looks_like(&f.area) {
            AreaKind::Private
        } else {
            AreaKind::Public
        };
        let area = tx.ensure_area(&f.area, None, kind, kind == AreaKind::Public)?;
        let hold = f.hold.as_ref().map(|reason| match (reason.as_str(), &p.force_hold) {
            (_, Some(h)) => h.clone(),
            (r, None) if r.starts_with("route leads back") => Hold::Loop,
            (r, None) => Hold::Rule(r.to_string()),
        });
        tx.add_to_area(id, area, hold.as_ref())?;
    }
    for d in deliveries {
        tx.queue_delivery(id, &d.queue, d.to.as_deref(), d.held.is_some())?;
    }
    tx.record_bid(&bid, now.as_second(), p.origin)?;

    // What it teaches White Pages. A held message teaches nothing until it's
    // released; killed, it never does (F50).
    let held = filings.iter().any(|f| f.hold.is_some());
    let learn = |kind: &str, call: &str, value: &str, at: i64, source: &str| match (held, kind) {
        (false, "user") => tx.upsert_wp_user(call, value, at, source),
        (false, _) => tx.upsert_wp_bbs(call, value, at, source),
        (true, "user") => tx.defer_wp_user(id, call, value, at, source),
        (true, _) => tx.defer_wp_bbs(id, call, value, at, source),
    };
    // Each update line is as of its own date, so one that arrives late
    // can't undo a newer one (F49).
    for e in wp_updates {
        let Some(at) = crate::wp::entry_time(&e.date, now.as_second()) else { continue };
        let bbs = crate::wp::bbs_of(&e.home);
        learn("user", &e.call, bbs, at, "wp-update")?;
        if e.home.contains('.') {
            learn("bbs", bbs, &e.home, at, "wp-update")?;
        }
    }
    // Forwarded mail says where its sender lives: user@BBS.HIERARCHY, as of
    // when it was sent. This only fills in what WP updates haven't said.
    if p.received_from.is_some()
        && let Some((user, host)) = p.from.split_once('@')
        && Callsign::looks_like(user)
        && host.contains('.')
    {
        let host = host.to_ascii_uppercase();
        let bbs = crate::wp::bbs_of(&host);
        if Callsign::looks_like(bbs) {
            let at = p.date_sent.unwrap_or(now.as_second()).min(now.as_second());
            learn("user", &user.to_ascii_uppercase(), bbs, at, "message")?;
            learn("bbs", bbs, &host, at, "message")?;
        }
    }
    let forward: std::collections::BTreeSet<String> =
        deliveries.iter().filter(|d| d.held.is_none()).map(|d| d.queue.clone()).collect();
    Ok(Posted {
        message_id: id,
        bid,
        filings: filings.clone(),
        forward: forward.into_iter().collect(),
    })
}

/// The stored form: RFC 822-style headers as JNOS writes them, then the body.
fn build_raw(p: &Post<'_>, bid: &str, own: &str, now: jiff::Timestamp) -> Vec<u8> {
    let mut raw = format!(
        "Date: {}\r\nMessage-Id: <{bid}@{}.bbs>\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nX-BBS-Msg-Type: {}\r\n\r\n",
        now.strftime("%a, %d %b %Y %H:%M:%S +0000"),
        own.to_ascii_lowercase(),
        p.from,
        p.to,
        p.subject,
        p.kind.letter()
    )
    .into_bytes();
    raw.extend_from_slice(p.body);
    if !p.body.is_empty() && !p.body.ends_with(b"\r\n") {
        raw.extend_from_slice(b"\r\n");
    }
    raw
}

/// A received message stored as is, after a trace line and any of the headers
/// a BBS needs that it doesn't have: `Message-Id` carrying the BID, and
/// `X-BBS-Msg-Type`.
fn wrap_raw(p: &Post<'_>, raw: &[u8], bid: &str, own: &str) -> Vec<u8> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let has = |name: &str| head.starts_with(name) || head.contains(&format!("\n{name}"));
    let mut out = Vec::with_capacity(raw.len() + 200);
    if let Some(r) = p.received {
        out.extend_from_slice(r.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has("message-id:") {
        out.extend_from_slice(
            format!("Message-Id: <{bid}@{}.bbs>\r\n", own.to_ascii_lowercase()).as_bytes(),
        );
    }
    if !has("x-bbs-msg-type:") {
        out.extend_from_slice(format!("X-BBS-Msg-Type: {}\r\n", p.kind.letter()).as_bytes());
    }
    out.extend_from_slice(raw);
    if !raw.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// The longest BID forwarding carries.
const MAX_BID: usize = 12;

/// Upper-case base 36, so a counter stays short inside a 12-character BID.
fn base36(mut n: i64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if n <= 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base36_values() {
        assert_eq!(base36(1), "1");
        assert_eq!(base36(35), "Z");
        assert_eq!(base36(36), "10");
        assert_eq!(base36(36 * 36 * 36 * 36 * 36 - 1), "ZZZZZ");
    }
}
