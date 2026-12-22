//! Sysop pages beyond the hold queue: accounts and their roles, and the
//! forwarding queue.

use std::fmt::Write as _;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::{Web, esc, page, seg};

/// The roles an account can have, as `ferrite-bbs user roles` takes them.
use ferrite_mailbox::auth::ROLES;

pub(crate) async fn users(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(me) = web.session(&headers).await.filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    let users = match web.read_store(|s| s.users()).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let mut body = format!(
        "<p>{} accounts. Roles: {}. New accounts and passwords: <code>ferrite-bbs user add</code> and \
         <code>user passwd</code>.</p><table><tr><th>Login</th><th>Name</th><th>Home BBS</th>\
         <th>Last login</th><th>Roles</th></tr>",
        users.len(),
        ROLES.join(", ")
    );
    for u in &users {
        let last = u
            .last_login_at
            .and_then(|t| jiff::Timestamp::from_second(t).ok())
            .map(|t| t.strftime("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let _ = write!(
            body,
            "<tr><td><a href=\"/area/{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/sysop/users\"><input type=\"hidden\" name=\"login\" value=\"{}\">\
             <input name=\"roles\" value=\"{}\" size=\"24\"> <button>Save</button></form></td></tr>",
            seg(&u.login.to_ascii_lowercase()),
            esc(&u.login),
            esc(u.name.as_deref().unwrap_or("")),
            esc(u.home_bbs.as_deref().unwrap_or("")),
            last,
            esc(&u.login),
            esc(&u.roles)
        );
    }
    body.push_str("</table><dl>");
    for (role, meaning) in ferrite_mailbox::auth::ROLE_MEANINGS {
        let _ = write!(body, "<dt>{role}</dt><dd>{meaning}</dd>");
    }
    body.push_str(
        "</dl><p>A change applies to the account's open sessions at their next command,          on every interface; a disabled account's sessions end there.</p>",
    );
    page(&web, "Users", Some(&me), &body).into_response()
}

#[derive(Deserialize)]
pub(crate) struct RolesForm {
    login: String,
    roles: String,
}

pub(crate) async fn set_roles(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<RolesForm>,
) -> Response {
    let Some(me) = web.session(&headers).await.filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    // Parsed as every interface parses roles (F110).
    let roles = match ferrite_mailbox::auth::parse_roles(&f.roles) {
        Ok(r) => r,
        Err(e) => {
            let body = format!("<p>Not changed: {}.</p>", esc(&e));
            return (StatusCode::BAD_REQUEST, page(&web, "Users", Some(&me), &body))
                .into_response();
        }
    };
    let login = f.login.trim().to_uppercase();
    if login.eq_ignore_ascii_case(&me.login) && !roles.split(',').any(|r| r == "sysop") {
        let body = "<p>That would take away your own sysop role. Use another sysop account, \
                    or <code>ferrite-bbs user roles</code>.</p>";
        return (StatusCode::BAD_REQUEST, page(&web, "Users", Some(&me), body)).into_response();
    }
    let (l, r) = (login.clone(), roles.clone());
    let changed = web
        .store(move |s| {
            let Some(u) = s.user_by_login(&l)? else { return Ok(None) };
            s.transaction(|tx| tx.set_roles(u.id, &r))?;
            Ok(Some(u.id))
        })
        .await;
    match changed {
        Ok(Some(id)) => {
            web.refresh_sessions(id, &roles);
            tracing::info!(by = %me.login, user = %login, roles = %roles, "web: roles changed");
            Redirect::to("/sysop/users").into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no such user").into_response(),
        Err(r) => r,
    }
}

pub(crate) async fn queue(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(me) = web.session(&headers).await.filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    let (counts, listing, held, unresolved) = match web
        .read_store(|s| {
            Ok((
                s.forward_counts()?,
                s.forward_listing(None, LISTED)?,
                s.held_messages()?.len(),
                s.forward_unresolved(ferrite_routing::SMTP_QUEUE)?,
            ))
        })
        .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut body = String::new();
    if counts.is_empty() {
        body.push_str("<p>Nothing is waiting to be forwarded.</p>");
    } else {
        body.push_str("<table><tr><th>Partner</th><th>Waiting</th></tr>");
        for (partner, n) in &counts {
            let _ = write!(body, "<tr><td>{}</td><td>{n}</td></tr>", esc(partner));
        }
        body.push_str("</table><p>To forward now: <code>ferrite-bbs forward kick</code>.</p>");
        body.push_str(&listing_table(&listing));
        let total: i64 = counts.iter().map(|(_, n)| n).sum();
        if total > listing.len() as i64 {
            let _ = write!(body, "<p>The first {} of {total} are shown.</p>", listing.len());
        }
    }
    let _ = write!(body, "<p><a href=\"/sysop/held\">{held} held</a> for review.</p>");
    // Internet mail whose outcome nobody confirmed (F120): kept apart from
    // what a peer refused, since the far end may have these.
    if !unresolved.is_empty() {
        body.push_str(
            "<h2>Internet mail with an unconfirmed outcome</h2>\
             <table><tr><th>Message</th><th>To</th><th>State</th><th>What happened</th></tr>",
        );
        for u in &unresolved {
            let what = match (&u.unconfirmed, u.state.as_str()) {
                (Some(w), _) => w.clone(),
                (None, _) => "stopped mid-delivery; not retried until requeued".into(),
            };
            let _ = write!(
                body,
                "<tr><td>{} {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                u.message_id,
                esc(&u.msgid),
                esc(&u.address),
                esc(&u.state),
                esc(&what)
            );
        }
        body.push_str(
            "</table><p>The far end may already have these. \
             <code>ferrite-bbs forward unresolved</code> lists them with what to do.</p>",
        );
    }
    page(&web, "Forward queue", Some(&me), &body).into_response()
}

/// How many waiting deliveries the queue page lists.
const LISTED: i64 = 500;

fn when(t: Option<i64>) -> String {
    t.and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// When a waiting delivery goes next.
fn next_try(l: &ferrite_store::QueueListing) -> String {
    match (l.state.as_str(), l.next_attempt_at) {
        ("deferred", Some(t)) => format!("after {}", when(Some(t))),
        _ => "next round".into(),
    }
}

/// The waiting deliveries, each linking to its message.
fn listing_table(listing: &[ferrite_store::QueueListing]) -> String {
    let mut t = String::from(
        "<table><tr><th>Partner</th><th>#</th><th>Type</th><th>To</th><th>From</th>         <th>Subject</th><th>BID</th><th>Size</th><th>Received</th><th>Tries</th>         <th>Next</th></tr>",
    );
    for l in listing {
        let subject = l.subject.as_deref().filter(|s| !s.is_empty()).unwrap_or("(no subject)");
        let _ = write!(
            t,
            "<tr><td>{}</td><td>{id}</td><td>{}</td><td>{}</td><td>{}</td>             <td><a href=\"/sysop/queue/{id}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td>             <td>{}</td><td>{}</td></tr>",
            esc(&l.partner),
            l.kind.map(String::from).unwrap_or_default(),
            esc(l.to()),
            esc(l.from_addr.as_deref().unwrap_or("")),
            esc(subject),
            esc(l.bid.as_deref().unwrap_or("")),
            l.size,
            when(l.received_at),
            l.attempts,
            next_try(l),
            id = l.message_id,
        );
    }
    t.push_str("</table>");
    t
}

/// One queued message: its deliveries in every state, where it's filed,
/// and the message itself.
pub(crate) async fn queued(
    State(web): State<Web>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Response {
    let Some(me) = web.session(&headers).await.filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    let (deliveries, raw) =
        match web.read_store(move |s| Ok((s.message_queue(id)?, s.message_raw(id)?))).await {
            Ok(x) => x,
            Err(r) => return r,
        };
    let (Some(first), Some(raw)) = (deliveries.first(), raw) else {
        return (StatusCode::NOT_FOUND, "no such message in the forward queue").into_response();
    };
    let mut body = String::from(
        "<div class=\"actions\"><a href=\"/sysop/queue\">Back to the forward queue</a></div>",
    );
    let _ = write!(
        body,
        "<p>From: {}<br>To: {}<br>BID: {}<br>Received: {}<br>Size: {} bytes<br>{}</p>",
        esc(first.from_addr.as_deref().unwrap_or("")),
        esc(first.to_addr.as_deref().unwrap_or("")),
        esc(first.bid.as_deref().unwrap_or("")),
        when(first.received_at),
        first.size,
        match &first.filed {
            Some((area, uid)) =>
                format!("Filed in <a href=\"/area/{}/{uid}\">{} #{uid}</a>", seg(area), esc(area)),
            None => "Not filed in any area here: it's only passing through.".into(),
        }
    );
    body.push_str(
        "<table><tr><th>Partner</th><th>To</th><th>State</th><th>Tries</th><th>Last change</th>         <th>Next</th></tr>",
    );
    for d in &deliveries {
        let waiting = matches!(d.state.as_str(), "pending" | "deferred");
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&d.partner),
            esc(d.to()),
            esc(&d.state),
            d.attempts,
            when(Some(d.updated_at)),
            if waiting { next_try(d) } else { String::new() },
        );
    }
    body.push_str("</table>");
    let text = ferrite_core::message::decode_text(&raw);
    let _ = write!(body, "<pre>{}</pre>", esc(&text));
    let title = first.subject.as_deref().filter(|s| !s.is_empty()).unwrap_or("(no subject)");
    page(&web, title, Some(&me), &body).into_response()
}
