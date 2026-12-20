//! The web interface (basic): log in, list areas, read, post, and, for
//! sysops, the hold queue. Plus `/health` for monitoring, and an Atom feed
//! per area at `/feed/{area}`.
//!
//! Server-rendered HTML with no scripts. Everything shown is escaped. Sessions
//! are a random token in an `HttpOnly`, `SameSite=Strict` cookie. Accounts and
//! passwords are the BBS's. Feed readers can't use the login form, so feeds
//! also take HTTP Basic authentication: serve them over HTTPS (`listen_tls`)
//! when they leave 44net.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, Form, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use ferrite_config::Cidr;
use ferrite_core::MessageType;
use ferrite_mailbox::{Context, Post};
use ferrite_store::{AreaKind, Hold, ListEntry};
use serde::Deserialize;

const SESSION_COOKIE: &str = "ferrite_session";
const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 3600);

#[derive(Debug, Clone)]
struct Login {
    user_id: i64,
    login: String,
    sysop: bool,
    can_send: bool,
    expires: Instant,
}

/// Shared state for the web server.
#[derive(Clone)]
pub struct Web {
    mailbox: Arc<Context>,
    permit: Arc<Vec<Cidr>>,
    sessions: Arc<Mutex<HashMap<String, Login>>>,
    health: Arc<dyn Fn() -> serde_json::Value + Send + Sync>,
}

impl std::fmt::Debug for Web {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Web").finish_non_exhaustive()
    }
}

impl Web {
    /// `health` supplies the `/health` body, e.g. from the daemon's registry.
    pub fn new(
        mailbox: Arc<Context>,
        permit: Vec<Cidr>,
        health: impl Fn() -> serde_json::Value + Send + Sync + 'static,
    ) -> Self {
        Self {
            mailbox,
            permit: Arc::new(permit),
            sessions: Arc::default(),
            health: Arc::new(health),
        }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/", get(home))
            .route("/login", post(login))
            .route("/logout", post(logout))
            .route("/area/{name}", get(area))
            .route("/area/{name}/{uid}", get(read))
            .route("/post", get(post_form).post(post_submit))
            .route("/feed/{name}", get(feed))
            .route("/sysop/held", get(held))
            .route("/sysop/held", post(held_action))
            .route("/health", get(health))
            .layer(middleware::from_fn_with_state(self.clone(), access))
            .with_state(self)
    }

    /// Serves on `listener` until the process ends.
    pub async fn serve(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router().into_make_service_with_connect_info::<Peer>()).await
    }

    fn session(&self, headers: &HeaderMap) -> Option<Login> {
        let token = cookie(headers, SESSION_COOKIE)?;
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        sessions.retain(|_, s| s.expires > now);
        sessions.get(&token).cloned()
    }

    async fn store<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut ferrite_store::Store) -> ferrite_store::Result<R> + Send + 'static,
    ) -> Result<R, Response> {
        match self.mailbox.store.call(f).await {
            Ok(Ok(r)) => Ok(r),
            _ => Err((StatusCode::INTERNAL_SERVER_ERROR, "store error").into_response()),
        }
    }

    /// Serves HTTPS on `listener` with the station certificate.
    pub async fn serve_tls(
        self,
        listener: tokio::net::TcpListener,
        tls: Arc<ferrite_tls::Tls>,
    ) -> std::io::Result<()> {
        let local = listener.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        // Handshakes run in their own tasks, so a slow client can't hold up
        // the others.
        tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = listener.accept().await else { continue };
                let (tls, tx) = (tls.clone(), tx.clone());
                tokio::spawn(async move {
                    match tls.accept(sock).await {
                        Ok(s) => {
                            let _ = tx.send((s, peer)).await;
                        }
                        Err(e) => tracing::debug!(%peer, error = %e, "https: TLS handshake failed"),
                    }
                });
            }
        });
        axum::serve(
            TlsListener { rx, local },
            self.router().into_make_service_with_connect_info::<Peer>(),
        )
        .await
    }
}

/// The client's address, for the access check, from either listener.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

impl
    axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>>
    for Peer
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Peer(*stream.remote_addr())
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        Peer(*stream.remote_addr())
    }
}

/// TLS connections whose handshake has finished.
#[derive(Debug)]
pub struct TlsListener {
    rx: tokio::sync::mpsc::Receiver<(ferrite_tls::BoxIo, SocketAddr)>,
    local: SocketAddr,
}

impl axum::serve::Listener for TlsListener {
    type Io = ferrite_tls::BoxIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accept task has ended: nothing more will arrive.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

/// Refuses connections from outside the permitted networks.
async fn access(
    State(web): State<Web>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    req: Request,
    next: Next,
) -> Response {
    if !ferrite_config::permits(&web.permit, peer.ip()) {
        return (StatusCode::FORBIDDEN, "not permitted from this network").into_response();
    }
    next.run(req).await
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// HTML-escapes text.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escapes a path segment (area names are simple, but stay safe).
fn seg(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn page(web: &Web, title: &str, who: Option<&Login>, body: &str) -> Html<String> {
    let own = web.mailbox.station.callsign.base().to_string();
    let mut nav = String::new();
    if let Some(l) = who {
        let _ = write!(
            nav,
            "<a href=\"/\">Areas</a> · <a href=\"/area/{}\">My mail</a>",
            seg(&l.login.to_ascii_lowercase())
        );
        if l.can_send {
            nav.push_str(" · <a href=\"/post\">Send</a>");
        }
        if l.sysop {
            nav.push_str(" · <a href=\"/sysop/held\">Hold queue</a>");
        }
        let _ = write!(
            nav,
            " · {} <form method=\"post\" action=\"/logout\" style=\"display:inline\"><button>Log out</button></form>",
            esc(&l.login)
        );
    }
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{} - {}</title>\
         <style>body{{font-family:sans-serif;max-width:60em;margin:1em auto;padding:0 1em}}\
         table{{border-collapse:collapse}}td,th{{padding:.2em .6em;text-align:left}}\
         pre{{white-space:pre-wrap;background:#f4f4f4;padding:1em}}</style></head>\
         <body><header><strong>{} BBS</strong> {nav}</header><hr><h1>{}</h1>{body}</body></html>",
        esc(title),
        esc(&own),
        esc(&own),
        esc(title)
    ))
}

fn login_page(web: &Web, message: &str) -> Response {
    let body = format!(
        "{}<form method=\"post\" action=\"/login\"><p><label>Callsign <input name=\"login\" autofocus></label></p>\
         <p><label>Password <input name=\"password\" type=\"password\"></label></p><p><button>Log in</button></p></form>",
        if message.is_empty() {
            String::new()
        } else {
            format!("<p><strong>{}</strong></p>", esc(message))
        }
    );
    page(web, "Log in", None, &body).into_response()
}

async fn home(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(me) = web.session(&headers) else { return login_page(&web, "") };
    let uid = me.user_id;
    let areas = match web.store(move |s| s.areas(uid)).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut body = String::from(
        "<table><tr><th>Area</th><th>Messages</th><th>New</th><th>Description</th></tr>",
    );
    let mine = me.login.to_ascii_lowercase();
    for a in areas {
        let visible = me.sysop
            || (a.kind == AreaKind::Public && (a.listed || a.messages > 0))
            || a.name == mine;
        if !visible {
            continue;
        }
        let _ = write!(
            body,
            "<tr><td><a href=\"/area/{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            seg(&a.name),
            esc(&a.name),
            a.messages,
            a.unread,
            esc(a.description.as_deref().unwrap_or(""))
        );
    }
    body.push_str("</table>");
    page(&web, "Areas", Some(&me), &body).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    login: String,
    password: String,
}

async fn login(State(web): State<Web>, Form(f): Form<LoginForm>) -> Response {
    let login = f.login.trim().to_uppercase();
    let l = login.clone();
    let user = match web.store(move |s| s.user_by_login(&l)).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ok = match user
        .as_ref()
        .filter(|u| !u.has_role("disabled"))
        .and_then(|u| u.password_hash.clone())
    {
        Some(hash) => {
            let pw = f.password;
            tokio::task::spawn_blocking(move || ferrite_store::auth::verify_password(&hash, &pw))
                .await
                .unwrap_or(false)
        }
        None => false,
    };
    let Some(u) = user.filter(|_| ok) else {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return login_page(&web, "Login incorrect.");
    };
    let mut raw = [0u8; 32];
    if getrandom::fill(&mut raw).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "no randomness").into_response();
    }
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let session = Login {
        user_id: u.id,
        login: u.login.clone(),
        sysop: u.is_sysop(),
        can_send: !u.has_role("no-send"),
        expires: Instant::now() + SESSION_LIFETIME,
    };
    web.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(token.clone(), session);
    tracing::info!(user = %u.login, "web login");
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_LIFETIME.as_secs()
    );
    let mut resp = Redirect::to("/").into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn logout(State(web): State<Web>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        web.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&token);
    }
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("ferrite_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

/// The login from the session cookie, or else from HTTP Basic credentials
/// (for feed readers). Basic logins don't make a session.
async fn feed_login(web: &Web, headers: &HeaderMap) -> Option<Login> {
    if let Some(l) = web.session(headers) {
        return Some(l);
    }
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = ferrite_core::base64::decode(b64.trim())?;
    let (login, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    let u = ferrite_mailbox::auth::verify(&web.mailbox.store, login, password).await?;
    Some(Login {
        user_id: u.id,
        login: u.login.clone(),
        sysop: u.is_sysop(),
        can_send: !u.has_role("no-send"),
        expires: Instant::now(),
    })
}

/// How many messages a feed carries: the newest.
const FEED_ENTRIES: usize = 50;

/// An Atom feed (RFC 4287) of an area's newest messages, with their text.
async fn feed(State(web): State<Web>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    let Some(me) = feed_login(&web, &headers).await else {
        let mut resp = (StatusCode::UNAUTHORIZED, "log in with your BBS account").into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"ferrite-bbs\""),
        );
        return resp;
    };
    let name = name.trim_end_matches(".atom").to_ascii_lowercase();
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such area").into_response(),
        Err(r) => return r,
    };
    let sysop = me.sysop;
    let entries = match web
        .store(move |s| {
            let mut list = s.list_area(id, 0)?;
            if !sysop {
                list.retain(|e| e.held.is_none());
            }
            let newest: Vec<ListEntry> = list.into_iter().rev().take(FEED_ENTRIES).collect();
            let mut out = Vec::with_capacity(newest.len());
            for e in newest {
                if let Some((e, raw)) = s.read_message(id, e.uid, 0)? {
                    out.push((e, raw.raw));
                }
            }
            Ok(out)
        })
        .await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = web
        .mailbox
        .station
        .hosts
        .first()
        .cloned()
        .unwrap_or_else(|| web.mailbox.station.callsign.base().to_ascii_lowercase());
    let own = web.mailbox.station.callsign.base().to_string();
    let stamp = |e: &ListEntry| {
        e.received_at
            .or(e.date_sent)
            .and_then(|t| jiff::Timestamp::from_second(t).ok())
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    };
    let updated = entries
        .first()
        .map(|(e, _)| stamp(e))
        .unwrap_or_else(|| jiff::Timestamp::UNIX_EPOCH.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
    let mut x = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let _ = write!(
        x,
        "<feed xmlns=\"http://www.w3.org/2005/Atom\">\n<title>{} at {}</title>\n\
         <id>tag:{},2026:area/{}</id>\n<updated>{updated}</updated>\n\
         <link rel=\"alternate\" href=\"/area/{}\"/>\n",
        xml(&name),
        xml(&own),
        xml(&host),
        xml(&name),
        seg(&name)
    );
    for (e, raw) in &entries {
        let body = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(i) => &raw[i + 4..],
            None => &raw[..],
        };
        let text = String::from_utf8_lossy(body).replace("\r\n", "\n");
        let _ = write!(
            x,
            "<entry>\n<title>{}</title>\n<id>tag:{},2026:area/{}/{}</id>\n\
             <updated>{}</updated>\n<author><name>{}</name></author>\n\
             <link rel=\"alternate\" href=\"/area/{}/{}\"/>\n\
             <content type=\"text\">{}</content>\n</entry>\n",
            xml(e.subject.as_deref().filter(|s| !s.is_empty()).unwrap_or("(no subject)")),
            xml(&host),
            xml(&name),
            e.uid,
            stamp(e),
            xml(e.from_addr.as_deref().unwrap_or("unknown")),
            seg(&name),
            e.uid,
            xml(&text)
        );
    }
    x.push_str("</feed>\n");
    ([(header::CONTENT_TYPE, "application/atom+xml; charset=utf-8")], x).into_response()
}

/// Escapes text for XML, dropping the control characters XML 1.0 forbids.
fn xml(s: &str) -> String {
    esc(&s.chars().filter(|&c| c >= ' ' || matches!(c, '\t' | '\n' | '\r')).collect::<String>())
}

/// The area id if `me` may read it.
async fn readable(web: &Web, me: &Login, name: &str) -> Result<Option<i64>, Response> {
    let n = name.to_ascii_lowercase();
    let mine = n == me.login.to_ascii_lowercase();
    let found = web
        .store(move |s| -> ferrite_store::Result<Option<(i64, AreaKind)>> {
            let Some(id) = s.area_id(&n)? else { return Ok(None) };
            let kind =
                s.areas(0)?.into_iter().find(|a| a.id == id).map_or(AreaKind::Public, |a| a.kind);
            Ok(Some((id, kind)))
        })
        .await?;
    Ok(found.filter(|(_, kind)| me.sysop || mine || *kind == AreaKind::Public).map(|(id, _)| id))
}

async fn area(State(web): State<Web>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    let Some(me) = web.session(&headers) else { return Redirect::to("/").into_response() };
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            let body = if name.eq_ignore_ascii_case(&me.login) {
                "<p>No mail yet.</p>"
            } else {
                "<p>No such area.</p>"
            };
            return page(&web, &name, Some(&me), body).into_response();
        }
        Err(r) => return r,
    };
    let uid = me.user_id;
    let mut list = match web.store(move |s| s.list_area(id, uid)).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    if !me.sysop {
        list.retain(|e| e.held.is_none());
    }
    let mut body = String::from(
        "<table><tr><th>#</th><th></th><th>From</th><th>To</th><th>Date</th><th>Subject</th></tr>",
    );
    for e in list.iter().rev() {
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}{}</td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/area/{}/{}\">{}</a></td></tr>",
            e.uid,
            if e.read { "" } else { "<strong>new</strong> " },
            e.held.as_ref().map(|h| format!("held: {}", esc(h))).unwrap_or_default(),
            esc(e.from_addr.as_deref().unwrap_or("")),
            esc(e.to_addr.as_deref().unwrap_or("")),
            date(e),
            seg(&name.to_ascii_lowercase()),
            e.uid,
            esc(e.subject.as_deref().filter(|s| !s.is_empty()).unwrap_or("(no subject)"))
        );
    }
    body.push_str("</table>");
    page(&web, &name.to_ascii_lowercase(), Some(&me), &body).into_response()
}

fn date(e: &ListEntry) -> String {
    e.date_sent
        .or(e.received_at)
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

async fn read(
    State(web): State<Web>,
    headers: HeaderMap,
    Path((name, n)): Path<(String, i64)>,
) -> Response {
    let Some(me) = web.session(&headers) else { return Redirect::to("/").into_response() };
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such area").into_response(),
        Err(r) => return r,
    };
    let uid = me.user_id;
    let got = match web.store(move |s| s.read_message(id, n, uid)).await {
        Ok(g) => g,
        Err(r) => return r,
    };
    let Some((e, raw)) = got.filter(|(e, _)| e.held.is_none() || me.sysop) else {
        return (StatusCode::NOT_FOUND, "no such message").into_response();
    };
    let _ = web.store(move |s| s.transaction(|tx| tx.mark_read(uid, id, n))).await;
    let text = decode(&raw.raw);
    let body = format!(
        "<p>From: {}<br>To: {}<br>Date: {}<br>BID: {}</p><pre>{}</pre><p><a href=\"/area/{}\">Back to {}</a></p>",
        esc(e.from_addr.as_deref().unwrap_or("")),
        esc(e.to_addr.as_deref().unwrap_or("")),
        date(&e),
        esc(e.bid.as_deref().unwrap_or("")),
        esc(&text),
        seg(&name.to_ascii_lowercase()),
        esc(&name.to_ascii_lowercase())
    );
    page(&web, e.subject.as_deref().unwrap_or("(no subject)"), Some(&me), &body).into_response()
}

/// UTF-8 if valid, otherwise Latin-1.
fn decode(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| char::from(c)).collect(),
    }
}

async fn post_form(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(me) = web.session(&headers) else { return Redirect::to("/").into_response() };
    if !me.can_send {
        return page(&web, "Send", Some(&me), "<p>This account can't send messages.</p>")
            .into_response();
    }
    let body = "<form method=\"post\" action=\"/post\">\
        <p><label>Type <select name=\"kind\"><option value=\"P\">Personal</option>\
        <option value=\"B\">Bulletin</option><option value=\"T\">NTS traffic</option></select></label></p>\
        <p><label>To <input name=\"to\" size=\"40\" placeholder=\"q3def@q2xyz or tech@ww\"></label></p>\
        <p><label>Subject <input name=\"subject\" size=\"60\"></label></p>\
        <p><textarea name=\"body\" rows=\"15\" cols=\"80\"></textarea></p><p><button>Send</button></p></form>";
    page(&web, "Send a message", Some(&me), body).into_response()
}

#[derive(Deserialize)]
struct PostForm {
    kind: String,
    to: String,
    subject: String,
    body: String,
}

async fn post_submit(
    State(web): State<Web>,
    headers: HeaderMap,
    Form(f): Form<PostForm>,
) -> Response {
    let Some(me) = web.session(&headers) else { return Redirect::to("/").into_response() };
    if !me.can_send {
        return (StatusCode::FORBIDDEN, "this account can't send").into_response();
    }
    let Some(kind) = f.kind.chars().next().and_then(MessageType::from_letter) else {
        return (StatusCode::BAD_REQUEST, "bad type").into_response();
    };
    let to = f.to.trim().to_ascii_lowercase();
    if to.is_empty() {
        return page(&web, "Send a message", Some(&me), "<p>Who to? Go back and fill in To.</p>")
            .into_response();
    }
    let body: Vec<u8> = f.body.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
    let from = web.mailbox.sender_address(&me.login);
    let (routes, station, subject, origin) = (
        web.mailbox.routes.clone(),
        web.mailbox.station.clone(),
        f.subject,
        format!("web:{}", me.login),
    );
    let result = web
        .mailbox
        .store
        .call(move |s| {
            ferrite_mailbox::post(
                s,
                &routes,
                &station,
                &Post {
                    kind,
                    to: &to,
                    from: &from,
                    subject: &subject,
                    body: &body,
                    bid: None,
                    origin: &origin,
                    received_from: None,
                    raw: None,
                    received: None,
                    force_hold: None,
                    date_sent: None,
                },
            )
        })
        .await;
    let msg = match result {
        Ok(Ok(p)) => format!("<p>Message queued, BID {}.</p>", esc(&p.bid)),
        Ok(Err(e)) => format!("<p>Not sent: {}</p>", esc(&e.to_string())),
        Err(_) => "<p>Not sent: store unavailable.</p>".into(),
    };
    page(&web, "Send a message", Some(&me), &msg).into_response()
}

async fn held(State(web): State<Web>, headers: HeaderMap) -> Response {
    let Some(me) = web.session(&headers).filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    let list = match web.store(|s| s.held_messages()).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    if list.is_empty() {
        return page(&web, "Hold queue", Some(&me), "<p>Nothing is held.</p>").into_response();
    }
    let mut body = format!(
        "<form method=\"post\" action=\"/sysop/held\"><p>{} held. Select some, then \
         <button name=\"action\" value=\"release\">Release</button> or \
         <button name=\"action\" value=\"kill\">Kill</button></p>\
         <table><tr><th></th><th>Area</th><th>#</th><th>Reason</th><th>From</th><th>To</th><th>Subject</th></tr>",
        list.len()
    );
    for (area, area_id, e) in &list {
        let _ = write!(
            body,
            "<tr><td><input type=\"checkbox\" name=\"pick\" value=\"{area_id}:{}\"></td><td>{}</td><td><a href=\"/area/{}/{}\">{}</a></td>\
             <td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            e.uid,
            esc(area),
            seg(area),
            e.uid,
            e.uid,
            esc(e.held.as_deref().unwrap_or("")),
            esc(e.from_addr.as_deref().unwrap_or("")),
            esc(e.to_addr.as_deref().unwrap_or("")),
            esc(e.subject.as_deref().unwrap_or(""))
        );
    }
    body.push_str("</table></form>");
    page(&web, "Hold queue", Some(&me), &body).into_response()
}

async fn held_action(State(web): State<Web>, headers: HeaderMap, body: String) -> Response {
    let Some(_me) = web.session(&headers).filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    // A repeated `pick` field doesn't fit a struct; parse the form by hand.
    let mut action = String::new();
    let mut picks = Vec::new();
    for pair in body.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = v.replace("%3A", ":").replace("%3a", ":");
        match k {
            "action" => action = v,
            "pick" => {
                if let Some((a, u)) = v.split_once(':')
                    && let (Ok(a), Ok(u)) = (a.parse::<i64>(), u.parse::<i64>())
                {
                    picks.push((a, u));
                }
            }
            _ => {}
        }
    }
    let kill = match action.as_str() {
        "kill" => true,
        "release" => false,
        _ => return (StatusCode::BAD_REQUEST, "unknown action").into_response(),
    };
    let result = web
        .store(move |s| {
            s.transaction(|tx| {
                for (a, u) in &picks {
                    if kill {
                        tx.kill(*a, *u)?;
                    } else {
                        tx.set_hold(*a, *u, None::<&Hold>)?;
                    }
                }
                Ok(())
            })
        })
        .await;
    match result {
        Ok(()) => Redirect::to("/sysop/held").into_response(),
        Err(r) => r,
    }
}

async fn health(State(web): State<Web>) -> Response {
    axum::Json((web.health)()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(esc("<b>\"x\" & 'y'</b>"), "&lt;b&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/b&gt;");
        assert_eq!(seg("wx-nyc"), "wx-nyc");
        assert_eq!(seg("a/b c"), "a%2Fb%20c");
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; ferrite_session=abc; b=2"));
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "nope"), None);
    }
}
