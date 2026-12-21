//! The user's own settings: registration (name, home BBS, expert mode), the
//! password, and SSH keys.

use std::fmt::Write as _;

use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::{Web, esc, page};

/// Outcome codes shown after a change. Fixed texts, so nothing from the
/// request is reflected into the page.
fn notice(code: &str) -> &'static str {
    match code {
        "profile" => "Registration saved.",
        "password" => "Password changed.",
        "wrong" => "That isn't your current password.",
        "short" => "Use at least 6 characters.",
        "mismatch" => "The new passwords don't match.",
        "key-added" => "Key added.",
        "key-removed" => "Key removed.",
        "key-bad" => "That isn't an Ed25519 public key (ssh-ed25519 AAAA...).",
        _ => "",
    }
}

#[derive(Deserialize)]
pub(crate) struct Notice {
    #[serde(default)]
    done: String,
}

pub(crate) async fn settings(
    State(web): State<Web>,
    headers: HeaderMap,
    Query(q): Query<Notice>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let login = me.login.clone();
    let (user, keys) = match web
        .read_store(move |s| {
            let u = s.user_by_login(&login)?;
            let keys = match &u {
                Some(u) => s.ssh_keys(u.id)?,
                None => Vec::new(),
            };
            Ok((u, keys))
        })
        .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(user) = user else { return Redirect::to("/").into_response() };
    let mut body = String::new();
    let n = notice(&q.done);
    if !n.is_empty() {
        let _ = write!(body, "<p class=\"notice\">{}</p>", esc(n));
    }
    let _ = write!(
        body,
        "<h2>Registration</h2><form method=\"post\" action=\"/settings/profile\">\
         <p><label>Name <input name=\"name\" value=\"{}\" size=\"30\"></label></p>\
         <p><label>Home BBS <input name=\"home_bbs\" value=\"{}\" size=\"40\" placeholder=\"Q2XYZ.#NJ.USA.NOAM\"></label></p>\
         <p><label><input type=\"checkbox\" name=\"expert\" value=\"1\"{}> Expert mode at the BBS prompt (short prompts)</label></p>\
         <p><button>Save</button></p></form>",
        esc(user.name.as_deref().unwrap_or("")),
        esc(user.home_bbs.as_deref().unwrap_or("")),
        if user.expert { " checked" } else { "" }
    );
    body.push_str(
        "<h2>Password</h2><form method=\"post\" action=\"/settings/password\">\
         <p><label>Current <input type=\"password\" name=\"current\" autocomplete=\"current-password\"></label></p>\
         <p><label>New <input type=\"password\" name=\"new\" autocomplete=\"new-password\"></label></p>\
         <p><label>New again <input type=\"password\" name=\"again\" autocomplete=\"new-password\"></label></p>\
         <p><button>Change password</button></p></form>",
    );
    body.push_str("<h2>SSH keys</h2>");
    if keys.is_empty() {
        body.push_str("<p>None yet. With a key you can log in by SSH without a password.</p>");
    } else {
        body.push_str("<table><tr><th>Fingerprint</th><th></th></tr>");
        for k in &keys {
            let fp = ferrite_mailbox::auth::ssh_fingerprint(k);
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td><form method=\"post\" action=\"/settings/keys/remove\">\
                 <input type=\"hidden\" name=\"key\" value=\"{}\"><button>Remove</button></form></td></tr>",
                esc(&fp),
                esc(k)
            );
        }
        body.push_str("</table>");
    }
    body.push_str(
        "<form method=\"post\" action=\"/settings/keys/add\"><p><label>Add a public key \
         (the contents of <code>~/.ssh/id_ed25519.pub</code>)<br>\
         <textarea name=\"key\" rows=\"3\" cols=\"80\"></textarea></label></p><p><button>Add key</button></p></form>",
    );
    page(&web, "Settings", Some(&me), &body).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ProfileForm {
    name: String,
    home_bbs: String,
    #[serde(default)]
    expert: Option<String>,
}

pub(crate) async fn profile(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<ProfileForm>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let (name, home) = (f.name.trim().to_string(), f.home_bbs.trim().to_ascii_uppercase());
    let expert = f.expert.is_some();
    let id = me.user_id;
    match web
        .store(move |s| {
            s.transaction(|tx| tx.update_profile(id, Some(&name), Some(&home), None, Some(expert)))
        })
        .await
    {
        Ok(()) => Redirect::to("/settings?done=profile").into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub(crate) struct PasswordForm {
    current: String,
    new: String,
    again: String,
}

pub(crate) async fn password(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<PasswordForm>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    if f.new != f.again {
        return Redirect::to("/settings?done=mismatch").into_response();
    }
    if f.new.chars().count() < 6 {
        return Redirect::to("/settings?done=short").into_response();
    }
    if ferrite_mailbox::auth::verify(&web.mailbox.store, &me.login, &f.current).await.is_none() {
        return Redirect::to("/settings?done=wrong").into_response();
    }
    let new = f.new;
    let Ok(Ok(hash)) =
        tokio::task::spawn_blocking(move || ferrite_store::auth::hash_password(&new)).await
    else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "couldn't hash").into_response();
    };
    let id = me.user_id;
    match web.store(move |s| s.transaction(|tx| tx.set_password_hash(id, &hash))).await {
        Ok(()) => {
            tracing::info!(user = %me.login, "web: password changed");
            Redirect::to("/settings?done=password").into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub(crate) struct KeyForm {
    key: String,
}

pub(crate) async fn key_add(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<KeyForm>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let Ok((stored, fp)) = ferrite_mailbox::auth::parse_ssh_key(&f.key) else {
        return Redirect::to("/settings?done=key-bad").into_response();
    };
    let id = me.user_id;
    match web.store(move |s| s.transaction(|tx| tx.add_ssh_key(id, &stored))).await {
        Ok(()) => {
            tracing::info!(user = %me.login, fingerprint = %fp, "web: SSH key added");
            Redirect::to("/settings?done=key-added").into_response()
        }
        Err(r) => r,
    }
}

pub(crate) async fn key_remove(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<KeyForm>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let (id, key) = (me.user_id, f.key.trim().to_string());
    match web.store(move |s| s.transaction(|tx| tx.remove_ssh_key(id, &key))).await {
        Ok(_) => Redirect::to("/settings?done=key-removed").into_response(),
        Err(r) => r,
    }
}
