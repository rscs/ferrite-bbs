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
    let (counts, held, unresolved) = match web
        .read_store(|s| {
            Ok((
                s.forward_counts()?,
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
