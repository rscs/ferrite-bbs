//! The routing engine.
//!
//! Resolution order, fixed and shown step by step in the trace:
//!
//! 1. **Parse**: classify the destination (`ferrite_core::Classifier`).
//! 2. **Local**: is it addressed to this station? (own callsign or hosts, a known
//!    local name, an SSID of the station's call, or the `user%host@us` route hack).
//! 3. **Sender** rules, unless the sender is this station's own system mail.
//! 4. The section for the address's class: `local_rule`, `flood`, `hierarchical`,
//!    `bare`, `nts`, or `internet`. For `bare`, if no rule matches, White Pages
//!    completes the address and the `hierarchical` section is tried.
//! 5. The section's default, if no rule matched.
//! 6. **Resolve** delivered names: alias, partner queue, or area or mailbox.
//! 7. **Forward set**: partners carrying any area the message was filed in, except
//!    the partner it came from.

use std::collections::{BTreeSet, HashMap, HashSet};

use ferrite_core::{Address, Callsign, Classifier, MessageType};

use crate::glob;
use crate::rules::{Routes, Rule};

/// A delivery target meaning "send by SMTP to the destination's domain".
pub const SMTP_TARGET: &str = "!smtp";
/// The forward-queue name for internet delivery.
pub const SMTP_QUEUE: &str = "SMTP";

/// The most rewrites and alias hops one message may take.
const MAX_DEPTH: usize = 8;

/// This station's identity.
#[derive(Debug, Clone)]
pub struct Station {
    pub callsign: Callsign,
    /// Host names that mean this station (globs). The callsign always does.
    pub hosts: Vec<String>,
}

/// What routing needs to know about the store. Keys are lower case.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    pub areas: HashSet<String>,
    pub users: HashSet<String>,
    /// White Pages: user callsign -> home BBS callsign.
    pub wp_users: HashMap<String, String>,
    /// White Pages: BBS callsign -> full hierarchical address.
    pub wp_bbs: HashMap<String, String>,
}

/// A message to route.
#[derive(Debug, Clone)]
pub struct Input<'a> {
    pub to: &'a str,
    pub from: Option<&'a str>,
    pub kind: Option<MessageType>,
    /// The partner it arrived from, which never gets it back.
    pub received_from: Option<&'a str>,
}

/// The class of a destination, which selects the rules section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    Local,
    Flood,
    Hierarchical,
    Bare,
    Nts,
    Internet,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Flood => "flood",
            Self::Hierarchical => "hierarchical",
            Self::Bare => "bare",
            Self::Nts => "nts",
            Self::Internet => "internet",
        }
    }
}

/// Where a message is filed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Filing {
    pub area: String,
    pub hold: Option<String>,
}

/// One delivery a message needs besides its filings: a queue, the address it
/// goes to there, and whether it waits for a hold to be released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// A partner's call, or [`SMTP_QUEUE`].
    pub queue: String,
    /// The address to deliver to when it isn't the message's own `To`: what a
    /// rewrite, an alias, or a route hack made of it. `None`: its own `To`.
    pub to: Option<String>,
    /// Why it waits: everything it came from is held (a rule's hold, or held
    /// filings in the areas a partner carries). It goes when they're released.
    pub held: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Refused {
        by: String,
    },
    Delivered {
        filings: Vec<Filing>,
        /// The queues it goes to, one each: those of `deliveries`.
        forward: Vec<String>,
        /// Each delivery. Internet mail has one per recipient; a BBS partner
        /// one per message (it's offered once, by BID).
        deliveries: Vec<Delivery>,
    },
    /// Nothing could be delivered: an unparseable address, a rewrite loop, or
    /// only unsupported targets.
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct Routed {
    pub outcome: Outcome,
    pub trace: Vec<String>,
}

/// Parsed fields used by rule conditions and `$name` substitutions.
#[derive(Debug, Clone, Default)]
struct Fields {
    user: String,
    category: String,
    designator: String,
    host: String,
    zip: String,
    state: String,
    country: String,
}

#[derive(Debug)]
pub struct Router {
    routes: Routes,
    station: Station,
    dir: Directory,
    classifier: Classifier,
}

#[derive(Default)]
struct Ctx {
    trace: Vec<String>,
    filings: BTreeSet<Filing>,
    queued: Vec<Delivery>,
    refused: Option<String>,
    failed: Option<String>,
    /// The address as given, and the one being routed now (after rewrites,
    /// aliases, and route hacks).
    original: String,
    addr: String,
}

impl Ctx {
    /// A delivery to `queue` of the address being routed now.
    fn delivery(&self, queue: &str, hold: Option<&str>) -> Delivery {
        Delivery {
            queue: queue.to_string(),
            to: (!self.addr.is_empty() && self.addr != self.original).then(|| self.addr.clone()),
            held: hold.map(String::from),
        }
    }
}

/// Adds a delivery, merging it with one it duplicates: internet mail per
/// recipient, a BBS partner per message (the first address wins). A merged
/// delivery waits only if both did.
fn add_delivery(list: &mut Vec<Delivery>, d: Delivery) {
    let same = |e: &Delivery| e.queue == d.queue && (d.queue != SMTP_QUEUE || e.to == d.to);
    match list.iter_mut().find(|e| same(e)) {
        Some(e) => {
            if d.held.is_none() {
                e.held = None;
            }
        }
        None => list.push(d),
    }
}

impl Router {
    pub fn new(routes: Routes, mut station: Station, dir: Directory) -> Self {
        station.hosts.extend(routes.local.hosts.iter().map(|h| h.to_lowercase()));
        Self { routes, station, dir, classifier: Classifier::default() }
    }

    pub fn routes(&self) -> &Routes {
        &self.routes
    }

    /// The class an address falls in, which picks its rules section. `None` if it
    /// can't be parsed.
    pub fn class_of(&self, to: &str, kind: Option<MessageType>) -> Option<Class> {
        let c = self.classifier.classify(to, kind).ok()?;
        Some(match self.locate(&c.address) {
            Located::Is(class, _) => class,
            Located::Reroute(_) => Class::Local,
        })
    }

    pub fn route(&self, input: &Input<'_>) -> Routed {
        let mut ctx = Ctx::default();
        let to = input.to.trim().to_lowercase();
        let from = input.from.map(|f| f.trim().to_lowercase());
        ctx.original = to.clone();
        ctx.addr = to.clone();

        // Sender rules see the address as received.
        match &from {
            Some(f) if self.is_system_sender(f) => {
                ctx.trace.push(format!("sender: {f} is this station's system mail; rules skipped"));
            }
            Some(f) => {
                for (i, rule) in self.routes.sender.iter().enumerate() {
                    if let Some(caps) = self.rule_matches(rule, &to, Some(f), &Fields::default()) {
                        ctx.trace.push(format!("sender: rule {} ({}) matched", i + 1, src(rule)));
                        self.apply(rule, &caps, &Fields::default(), input, &mut ctx, 0);
                        return self.finish(input, ctx);
                    }
                }
                ctx.trace.push("sender: no match".into());
            }
            None => ctx.trace.push("sender: none given".into()),
        }

        self.route_address(&to, input, true, &mut ctx, 0);
        self.finish(input, ctx)
    }

    /// Routes `to`, which is then the address deliveries go to, until this
    /// returns.
    fn route_address(
        &self,
        to: &str,
        input: &Input<'_>,
        use_rules: bool,
        ctx: &mut Ctx,
        depth: usize,
    ) {
        let outer = std::mem::replace(&mut ctx.addr, to.trim().to_lowercase());
        self.route_address_now(to, input, use_rules, ctx, depth);
        ctx.addr = outer;
    }

    fn route_address_now(
        &self,
        to: &str,
        input: &Input<'_>,
        use_rules: bool,
        ctx: &mut Ctx,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            ctx.failed = Some(format!("more than {MAX_DEPTH} rewrites or alias hops"));
            return;
        }
        let classified = match self.classifier.classify(to, input.kind) {
            Ok(c) => c,
            Err(e) => {
                ctx.failed = Some(format!("can't parse {to:?}: {e}"));
                return;
            }
        };
        ctx.trace.push(format!(
            "parse: {to} -> {} ({})",
            describe(&classified.address),
            classified.rule
        ));

        let (class, fields) = match self.locate(&classified.address) {
            Located::Is(class, fields) => (class, fields),
            Located::Reroute(new) => {
                ctx.trace.push(format!("local: route hack -> {new}"));
                return self.route_address(&new, input, use_rules, ctx, depth + 1);
            }
        };
        if class == Class::Local {
            ctx.trace.push(format!("local: {} is this station's", fields.user));
        }

        if use_rules {
            if let Some((rule, caps, f, n)) = self.first_match(class, to, input.from, &fields) {
                ctx.trace.push(format!("{}: rule {n} ({}) matched", class.name(), src(rule)));
                return self.apply(rule, &caps, &f, input, ctx, depth);
            }
            ctx.trace.push(format!("{}: no match", class.name()));
            if class == Class::Bare {
                if let Some(host) = self.complete(&fields) {
                    let f = Fields { host: host.clone(), ..fields.clone() };
                    ctx.trace
                        .push(format!("white pages: {} -> {}@{host}", fields.user, fields.user));
                    if let Some((rule, caps, f, n)) =
                        self.first_match(Class::Hierarchical, to, input.from, &f)
                    {
                        ctx.trace.push(format!("hierarchical: rule {n} ({}) matched", src(rule)));
                        return self.apply(rule, &caps, &f, input, ctx, depth);
                    }
                    ctx.trace.push("hierarchical: no match".into());
                    return self.apply_default(Class::Hierarchical, &f, input, ctx, depth);
                }
                ctx.trace.push(format!("white pages: nothing for {}", fields.user));
            }
        }
        self.apply_default(class, &fields, input, ctx, depth);
    }

    fn apply_default(
        &self,
        class: Class,
        f: &Fields,
        input: &Input<'_>,
        ctx: &mut Ctx,
        depth: usize,
    ) {
        let d = &self.routes.default;
        let rule = match class {
            Class::Local => &d.local,
            Class::Flood => &d.flood,
            Class::Hierarchical => &d.hierarchical,
            Class::Bare => &d.bare,
            Class::Nts => &d.nts,
            Class::Internet => &d.internet,
        };
        ctx.trace.push(format!("{}: default", class.name()));
        self.apply(rule, &[], f, input, ctx, depth);
    }

    fn first_match<'r>(
        &'r self,
        class: Class,
        to: &str,
        from: Option<&str>,
        fields: &Fields,
    ) -> Option<(&'r Rule, Vec<String>, Fields, usize)> {
        let from = from.map(str::to_lowercase);
        // System mail skips sender rules, in whichever section they sit.
        let system = from.as_deref().is_some_and(|f| self.is_system_sender(f));
        let section = match class {
            Class::Local => &self.routes.local_rules,
            Class::Flood => &self.routes.flood,
            Class::Hierarchical => &self.routes.hierarchical,
            Class::Bare => &self.routes.bare,
            Class::Nts => &self.routes.nts,
            Class::Internet => &self.routes.internet,
        };
        section.iter().enumerate().filter(|(_, r)| !(system && r.from.is_some())).find_map(
            |(i, r)| {
                self.rule_matches(r, to, from.as_deref(), fields)
                    .map(|c| (r, c, fields.clone(), i + 1))
            },
        )
    }

    /// Captures from `to` if every condition of `rule` holds.
    fn rule_matches(
        &self,
        rule: &Rule,
        to: &str,
        from: Option<&str>,
        f: &Fields,
    ) -> Option<Vec<String>> {
        let caps = match &rule.to {
            Some(p) => glob::captures(p, to)?,
            None => Vec::new(),
        };
        if let Some(p) = &rule.from {
            let from = from?;
            let subject =
                if p.contains('@') { from } else { from.split('@').next().unwrap_or(from) };
            if !glob::matches(p, subject) {
                return None;
            }
        }
        let field_ok = |pat: &Option<String>, value: &str| {
            pat.as_ref().is_none_or(|p| glob::matches(p, value))
        };
        (field_ok(&rule.category, &f.category)
            && field_ok(&rule.designator, &f.designator)
            && field_ok(&rule.host, &f.host)
            && field_ok(&rule.zip, &f.zip)
            && field_ok(&rule.state, &f.state)
            // A country rule is for foreign traffic only: domestic has none,
            // and `*` would otherwise match the empty value.
            && (rule.country.is_none() || !f.country.is_empty())
            && field_ok(&rule.country, &f.country))
        .then_some(caps)
    }

    fn apply(
        &self,
        rule: &Rule,
        caps: &[String],
        f: &Fields,
        input: &Input<'_>,
        ctx: &mut Ctx,
        depth: usize,
    ) {
        if rule.refuse {
            ctx.trace.push(format!("refuse ({})", src(rule)));
            ctx.refused = Some(src(rule).to_string());
            return;
        }
        if let Some(template) = &rule.rewrite {
            let new = expand(template, caps, f);
            let how = if rule.again { "and route again" } else { "without rules" };
            ctx.trace.push(format!("rewrite -> {new} ({how})"));
            return self.route_address(&new, input, rule.again, ctx, depth + 1);
        }
        for name in &rule.deliver {
            let name = expand(name, caps, f);
            self.resolve(&name, rule.hold.as_deref(), input, ctx, depth, &mut Vec::new());
        }
    }

    fn resolve(
        &self,
        name: &str,
        hold: Option<&str>,
        input: &Input<'_>,
        ctx: &mut Ctx,
        depth: usize,
        visiting: &mut Vec<String>,
    ) {
        let name = name.trim().to_lowercase();
        if name.is_empty() {
            return;
        }
        if visiting.len() > MAX_DEPTH {
            ctx.failed = Some(format!("alias chain too deep at {name}"));
            return;
        }
        if name.contains('@') {
            ctx.trace.push(format!("resolve: {name} is an address; routing it"));
            return self.route_address(&name, input, true, ctx, depth + 1);
        }
        if name == SMTP_TARGET {
            let d = ctx.delivery(SMTP_QUEUE, hold);
            ctx.trace.push(match &d.to {
                Some(a) => format!("resolve: !smtp: queued for internet delivery to {a}"),
                None => "resolve: !smtp: queued for internet delivery".into(),
            });
            add_delivery(&mut ctx.queued, d);
            return;
        }
        if let Some(target) = name.strip_prefix("!ng!") {
            ctx.trace
                .push(format!("resolve: !ng!{target} (newsgroup gateway) unsupported; skipped"));
            return;
        }
        if let Some(targets) = self.routes.alias.get(&name) {
            match visiting.iter().position(|v| *v == name) {
                None => {
                    ctx.trace.push(format!("resolve: alias {name} -> {}", targets.join(", ")));
                    visiting.push(name.clone());
                    for t in targets {
                        self.resolve(t, hold, input, ctx, depth, visiting);
                    }
                    visiting.pop();
                    return;
                }
                // A target naming the alias itself (`all -> all`) skips the
                // alias step on the way down. It is then a partner queue or an
                // area like any other name.
                Some(i) if i + 1 == visiting.len() => {}
                // A longer loop (`team -> group -> team`) is an error, not a
                // filing under whichever name it came back to (F93).
                Some(i) => {
                    let path = format!("{} -> {name}", visiting[i..].join(" -> "));
                    ctx.trace.push(format!("resolve: alias loop {path}"));
                    ctx.failed = Some(format!("alias loop: {path}"));
                    return;
                }
            }
        }
        // A queue several partners list goes to each of them (F92).
        let owners: Vec<String> = self
            .routes
            .partner
            .iter()
            .filter(|p| p.queues.iter().any(|q| q.eq_ignore_ascii_case(&name)))
            .map(|p| p.call.to_uppercase())
            .collect();
        if !owners.is_empty() {
            for call in owners {
                let d = ctx.delivery(&call, hold);
                ctx.trace.push(match &d.to {
                    Some(a) => format!("resolve: {name} is a queue for partner {call}, to {a}"),
                    None => format!("resolve: {name} is a queue for partner {call}"),
                });
                add_delivery(&mut ctx.queued, d);
            }
            return;
        }
        self.file(&name, hold, ctx);
    }

    fn file(&self, area: &str, hold: Option<&str>, ctx: &mut Ctx) {
        let kind = if self.dir.areas.contains(area) { "area" } else { "new area or mailbox" };
        match hold {
            Some(h) => ctx.trace.push(format!("file: {area} ({kind}), held: {h}")),
            None => ctx.trace.push(format!("file: {area} ({kind})")),
        }
        ctx.filings.insert(Filing { area: area.to_string(), hold: hold.map(String::from) });
    }

    fn finish(&self, input: &Input<'_>, mut ctx: Ctx) -> Routed {
        if let Some(by) = ctx.refused {
            return Routed { outcome: Outcome::Refused { by }, trace: ctx.trace };
        }
        let mut deliveries = std::mem::take(&mut ctx.queued);
        for p in &self.routes.partner {
            let carried: Vec<Filing> = ctx
                .filings
                .iter()
                .filter(|f| p.areas.iter().any(|a| a.eq_ignore_ascii_case(&f.area)))
                .cloned()
                .collect();
            if !carried.is_empty() {
                let names: Vec<&str> = carried.iter().map(|f| f.area.as_str()).collect();
                ctx.trace.push(format!("forward: {} carries {}", p.call, names.join(", ")));
                // Held filings don't go out until released (F30); one that
                // isn't held is enough to send it now.
                let held = if carried.iter().all(|f| f.hold.is_some()) {
                    carried[0].hold.clone()
                } else {
                    None
                };
                if let Some(h) = &held {
                    ctx.trace.push(format!("forward: {} waits for the hold ({h})", p.call));
                }
                add_delivery(
                    &mut deliveries,
                    Delivery { queue: p.call.to_uppercase(), to: None, held },
                );
            }
        }
        if let Some(src) = input.received_from {
            let src = base_call(src);
            let before = deliveries.len();
            deliveries.retain(|d| base_call(&d.queue) != src);
            if deliveries.len() < before {
                ctx.trace.push(format!("forward: not back to {src}, which sent it"));
                if ctx.filings.is_empty() && deliveries.is_empty() {
                    // Its only route leads back where it came from: a loop. Hold it.
                    let reason = format!("route leads back to {}", src.to_uppercase());
                    self.file("hold", Some(&reason), &mut ctx);
                }
            }
        }
        if ctx.filings.is_empty() && deliveries.is_empty() {
            let reason = ctx.failed.take().unwrap_or_else(|| "nothing to deliver to".into());
            ctx.trace.push(format!("failed: {reason}"));
            return Routed { outcome: Outcome::Failed { reason }, trace: ctx.trace };
        }
        let forward: BTreeSet<String> = deliveries.iter().map(|d| d.queue.clone()).collect();
        Routed {
            outcome: Outcome::Delivered {
                filings: ctx.filings.into_iter().collect(),
                forward: forward.into_iter().collect(),
                deliveries,
            },
            trace: ctx.trace,
        }
    }

    // ---- locality ----

    fn own_base(&self) -> String {
        self.station.callsign.base().to_ascii_lowercase()
    }

    fn is_own_host(&self, host: &str) -> bool {
        base_call(host) == self.own_base()
            || self.station.hosts.iter().any(|h| glob::matches(h, host))
    }

    fn is_local_name(&self, name: &str) -> bool {
        self.routes.alias.contains_key(name)
            || self.dir.areas.contains(name)
            || self.dir.users.contains(name)
            || self.routes.partner.iter().any(|p| p.queues.iter().any(|q| q == name))
            || base_call(name) == self.own_base()
    }

    /// The station's own call with any SSID becomes the bare call.
    fn local_name(&self, name: &str) -> String {
        if name.parse::<Callsign>().is_ok() && base_call(name) == self.own_base() {
            self.own_base()
        } else {
            name.to_string()
        }
    }

    fn is_system_sender(&self, from: &str) -> bool {
        let (user, host) = from.split_once('@').unwrap_or((from, ""));
        matches!(user, "mailer-daemon" | "postmaster")
            && (host.is_empty() || self.is_own_host(host))
    }

    fn locate(&self, a: &Address) -> Located {
        let local = |name: &str| {
            let user = self.local_name(name);
            Located::Is(Class::Local, Fields { user, ..Default::default() })
        };
        match a {
            Address::Flood { category, designator: None } => local(category),
            Address::Flood { category, designator: Some(d) } if self.is_own_host(d) => {
                local(category)
            }
            Address::Flood { category, designator: Some(d) } => Located::Is(
                Class::Flood,
                Fields {
                    user: category.clone(),
                    category: category.clone(),
                    designator: d.clone(),
                    ..Default::default()
                },
            ),
            Address::Bare { user, bbs: None } => {
                let known_remote = Callsign::looks_like(user)
                    && !self.is_local_name(user)
                    && self.dir.wp_users.contains_key(user);
                if known_remote {
                    Located::Is(Class::Bare, Fields { user: user.clone(), ..Default::default() })
                } else {
                    local(user)
                }
            }
            Address::Bare { user, bbs: Some(b) } if self.is_own_host(b) => local(user),
            Address::Bare { user, bbs: Some(b) } => Located::Is(
                Class::Bare,
                Fields { user: user.clone(), host: b.clone(), ..Default::default() },
            ),
            Address::Hierarchical { user, bbs: Some(b), .. } if self.is_own_host(b) => local(user),
            Address::Hierarchical { user, bbs, hierarchy } => {
                let host =
                    bbs.iter().chain(hierarchy.iter()).cloned().collect::<Vec<_>>().join(".");
                Located::Is(
                    Class::Hierarchical,
                    Fields { user: user.clone(), host, ..Default::default() },
                )
            }
            Address::Internet { local: user, domain } if self.is_own_host(domain) => {
                match user.rsplit_once('%') {
                    Some((u, h)) => Located::Reroute(format!("{u}@{h}")),
                    None => local(user),
                }
            }
            Address::Internet { local: user, domain } => Located::Is(
                Class::Internet,
                Fields { user: user.clone(), host: domain.clone(), ..Default::default() },
            ),
            Address::Nts { zip, state, country } => Located::Is(
                Class::Nts,
                Fields {
                    user: zip.clone(),
                    zip: zip.clone(),
                    state: state.clone().unwrap_or_default(),
                    country: country.clone().unwrap_or_default(),
                    ..Default::default()
                },
            ),
        }
    }

    /// White Pages completion of a bare address: the full hierarchical host.
    fn complete(&self, f: &Fields) -> Option<String> {
        let bbs = if f.host.is_empty() {
            self.dir.wp_users.get(&f.user)?.clone()
        } else {
            f.host.clone()
        };
        Some(self.dir.wp_bbs.get(&bbs).cloned().unwrap_or(bbs)).filter(|h| h.contains('.'))
    }
}

enum Located {
    Is(Class, Fields),
    Reroute(String),
}

fn src(rule: &Rule) -> &str {
    rule.source.as_deref().unwrap_or("unnamed rule")
}

fn base_call(s: &str) -> String {
    s.split('-').next().unwrap_or(s).to_ascii_lowercase()
}

/// `$category`, `$designator`, `$user`, `$host`, `$zip`, `$state`, `$country`, then `$1`..`$9`.
fn expand(template: &str, caps: &[String], f: &Fields) -> String {
    let named = template
        .replace("$category", &f.category)
        .replace("$designator", &f.designator)
        .replace("$user", &f.user)
        .replace("$host", &f.host)
        .replace("$zip", &f.zip)
        .replace("$state", &f.state)
        .replace("$country", &f.country);
    glob::substitute(&named, caps)
}

fn describe(a: &Address) -> String {
    match a {
        Address::Flood { category, designator } => match designator {
            Some(d) => format!("flood, category={category}, designator={d}"),
            None => format!("flood, category={category}, no designator"),
        },
        Address::Hierarchical { user, bbs, hierarchy } => {
            format!(
                "hierarchical, user={user}, bbs={}, hierarchy={}",
                bbs.as_deref().unwrap_or("-"),
                hierarchy.join(".")
            )
        }
        Address::Bare { user, bbs } => {
            format!("bare, user={user}, bbs={}", bbs.as_deref().unwrap_or("-"))
        }
        Address::Nts { zip, state, country } => format!(
            "nts, zip={zip}, state={}, country={}",
            state.as_deref().unwrap_or("-"),
            country.as_deref().unwrap_or("-")
        ),
        Address::Internet { local, domain } => format!("internet, local={local}, domain={domain}"),
    }
}
