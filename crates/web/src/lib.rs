//! The web interface: log in; list, filter, and page through areas; search
//! everything; read with previous/next, reply, and kill (as the BBS allows);
//! send; mark an area read; settings (registration, password, SSH keys). For
//! sysops: the hold queue, accounts and roles, and the forward queue. Plus
//! `/health` for monitoring, and an Atom feed per area at `/feed/{area}`.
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
use axum::extract::{ConnectInfo, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use ferrite_config::Cidr;
use ferrite_core::MessageType;
use ferrite_mailbox::{Context, Post};
use ferrite_store::{AreaKind, Hold, ListEntry};
use serde::Deserialize;

mod account;
mod sysop;

const SESSION_COOKIE: &str = "ferrite_session";
const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 3600);

#[derive(Debug, Clone)]
struct Login {
    user_id: i64,
    login: String,
    sysop: bool,
    can_send: bool,
    /// The `no-read` role: only their own mailbox.
    no_read: bool,
    expires: Instant,
}

/// Shared state for the web server.
#[derive(Clone)]
pub struct Web {
    mailbox: Arc<Context>,
    permit: ferrite_core::Live<Vec<Cidr>>,
    sessions: Arc<Mutex<HashMap<String, Login>>>,
    health: Arc<dyn Fn() -> serde_json::Value + Send + Sync>,
    /// Places for connections, and for HTTPS handshakes in progress (F124).
    connections: Arc<Admission>,
    handshakes: Arc<Admission>,
}

use ferrite_core::admission::{Admission, Ticket};

/// Connections served at once, without [`Web::with_places`].
pub const DEFAULT_CONNECTIONS: usize = 128;
/// HTTPS handshakes in progress at once, without [`Web::with_places`].
pub const DEFAULT_HANDSHAKES: usize = 32;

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
            permit: ferrite_core::Live::new(permit),
            sessions: Arc::default(),
            health: Arc::new(health),
            connections: Admission::new("web", DEFAULT_CONNECTIONS),
            handshakes: Admission::new("https handshakes", DEFAULT_HANDSHAKES),
        }
    }

    /// Counts connections in `connections` and HTTPS handshakes in
    /// `handshakes` (the daemon's, so `status` shows them). A connection
    /// with no place is closed as soon as it's accepted; one held until it
    /// closes, however it ends.
    pub fn with_places(mut self, connections: Arc<Admission>, handshakes: Arc<Admission>) -> Self {
        self.connections = connections;
        self.handshakes = handshakes;
        self
    }

    /// Uses `permit` as the access list, shared with whoever updates it
    /// (the daemon, on a config reload).
    pub fn with_permit(mut self, permit: ferrite_core::Live<Vec<Cidr>>) -> Self {
        self.permit = permit;
        self
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/", get(home))
            .route("/login", post(login))
            .route("/logout", post(logout))
            .route("/area/{name}", get(area))
            .route("/area/{name}/read", post(read_all))
            .route("/area/{name}/{uid}", get(read))
            .route("/area/{name}/{uid}/kill", post(kill))
            .route("/search", get(search))
            .route("/post", get(post_form).post(post_submit))
            .route("/settings", get(account::settings))
            .route("/settings/profile", post(account::profile))
            .route("/settings/password", post(account::password))
            .route("/settings/keys/add", post(account::key_add))
            .route("/settings/keys/remove", post(account::key_remove))
            .route("/settings/totp/new", post(account::totp_new))
            .route("/settings/totp/confirm", post(account::totp_confirm))
            .route("/settings/totp/remove", post(account::totp_remove))
            .route("/sysop/users", get(sysop::users).post(sysop::set_roles))
            .route("/sysop/queue", get(sysop::queue))
            .route("/sysop/queue/{id}", get(sysop::queued))
            .route("/feed/{name}", get(feed))
            .route("/sysop/held", get(held))
            .route("/sysop/held", post(held_action))
            .route("/health", get(health))
            .layer(middleware::from_fn_with_state(self.clone(), access))
            .with_state(self)
    }

    /// Serves on `listener` until the process ends.
    pub async fn serve(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        self.serve_until(listener, std::future::pending()).await
    }

    /// Serves on `listener` until `stop` resolves, then finishes the
    /// requests under way and returns `Ok`.
    pub async fn serve_until(
        self,
        listener: tokio::net::TcpListener,
        stop: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let places = self.connections.clone();
        axum::serve(
            PlainListener { inner: listener, places },
            self.router()
                .layer(axum::Extension(Https(false)))
                .into_make_service_with_connect_info::<Peer>(),
        )
        .with_graceful_shutdown(stop)
        .await
    }

    /// The session a request belongs to, with the account as the database
    /// has it now: roles changed by the CLI, another listener, or another
    /// sysop apply at once, and a disabled or removed account is logged out
    /// (F84).
    async fn session(&self, headers: &HeaderMap) -> Option<Login> {
        let token = cookie(headers, SESSION_COOKIE)?;
        let cached = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            sessions.retain(|_, s| s.expires > now);
            sessions.get(&token).cloned()?
        };
        let login = cached.login.clone();
        let user = match self.mailbox.store.read(move |s| s.user_by_login(&login)).await {
            Ok(Ok(u)) => u,
            // The store didn't answer: no session, rather than stale rights.
            _ => return None,
        };
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match user.filter(|u| u.id == cached.user_id && !u.has_role("disabled")) {
            None => {
                sessions.remove(&token);
                None
            }
            Some(u) => {
                let entry = sessions.get_mut(&token)?;
                entry.sysop = u.is_sysop();
                entry.can_send = !u.has_role("no-send");
                entry.no_read = u.has_role("no-read");
                Some(entry.clone())
            }
        }
    }

    /// After a sysop changes an account's roles, its open sessions follow.
    fn refresh_sessions(&self, user_id: i64, roles: &str) {
        let has = |r: &str| roles.split(',').any(|x| x == r);
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, l| !(l.user_id == user_id && has("disabled")));
        for l in sessions.values_mut().filter(|l| l.user_id == user_id) {
            l.sysop = has("sysop");
            l.can_send = !has("no-send");
            l.no_read = has("no-read");
        }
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

    /// [`store`](Self::store) for a read, skipped if the request goes away
    /// before it starts (F123).
    async fn read_store<R: Send + 'static>(
        &self,
        f: impl FnOnce(&ferrite_store::Store) -> ferrite_store::Result<R> + Send + 'static,
    ) -> Result<R, Response> {
        match self.mailbox.store.read(f).await {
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
        self.serve_tls_until(listener, tls, std::future::pending()).await
    }

    /// [`serve_tls`](Self::serve_tls) until `stop` resolves.
    pub async fn serve_tls_until(
        self,
        listener: tokio::net::TcpListener,
        tls: Arc<ferrite_tls::Tls>,
        stop: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let local = listener.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let (places, handshaking) = (self.connections.clone(), self.handshakes.clone());
        // The accept loop is part of this future, not a detached task, and
        // owns the listener and the handshakes: when this future is dropped,
        // the port is free at once and handshakes in progress stop (F100).
        // Handshakes run as tasks of their own, so a slow client can't hold
        // up the others.
        let accepting = async move {
            let mut handshakes = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((sock, peer)) => {
                            // A connection's place, and a handshake's, before
                            // any work (F124). The handshake's is given back
                            // when it ends; the connection's travels with it
                            // to the server and lasts as long as it does.
                            let Some(place) = places.try_admit() else {
                                tracing::debug!(%peer, "https: refused, too many connections");
                                continue;
                            };
                            let Some(shaking) = handshaking.try_admit() else {
                                tracing::debug!(%peer, "https: refused, too many handshakes");
                                continue;
                            };
                            let (tls, tx) = (tls.clone(), tx.clone());
                            handshakes.spawn(async move {
                                let accepted = tls.accept(sock).await;
                                drop(shaking);
                                match accepted {
                                    Ok(s) => {
                                        let _ = tx.send((Ticketed { io: s, _place: place }, peer)).await;
                                    }
                                    Err(e) => tracing::debug!(%peer, error = %e, "https: TLS handshake failed"),
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "https: accept failed");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    },
                    Some(_) = handshakes.join_next() => {}
                    () = tx.closed() => return,
                }
            }
        };
        let serving = axum::serve(
            TlsListener { rx, local },
            self.router()
                .layer(axum::Extension(Https(true)))
                .into_make_service_with_connect_info::<Peer>(),
        )
        .with_graceful_shutdown(stop);
        tokio::select! {
            r = serving => r,
            () = accepting => Err(std::io::Error::other("https: the accept loop ended")),
        }
    }
}

/// Whether a request came in over HTTPS: set by the listener it arrived on.
/// One-time code secrets are shown only over HTTPS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Https(pub bool);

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

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, PlainListener>>
    for Peer
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, PlainListener>) -> Self {
        Peer(*stream.remote_addr())
    }
}

/// A connection with its place: given back when the connection is dropped.
#[derive(Debug)]
pub struct Ticketed<Io> {
    io: Io,
    _place: Ticket,
}

impl<Io: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Ticketed<Io> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<Io: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Ticketed<Io> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// Plain HTTP connections, each with a place; one with none is closed at
/// once (F124).
#[derive(Debug)]
pub struct PlainListener {
    inner: tokio::net::TcpListener,
    places: Arc<Admission>,
}

impl axum::serve::Listener for PlainListener {
    type Io = Ticketed<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((io, peer)) => match self.places.try_admit() {
                    Some(place) => {
                        let _ = io.set_nodelay(true);
                        return (Ticketed { io, _place: place }, peer);
                    }
                    None => tracing::debug!(%peer, "http: refused, too many connections"),
                },
                Err(e) => {
                    tracing::warn!(error = %e, "http: accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// TLS connections whose handshake has finished.
#[derive(Debug)]
pub struct TlsListener {
    rx: tokio::sync::mpsc::Receiver<(Ticketed<ferrite_tls::BoxIo>, SocketAddr)>,
    local: SocketAddr,
}

impl axum::serve::Listener for TlsListener {
    type Io = Ticketed<ferrite_tls::BoxIo>;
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
    if !ferrite_config::permits(&web.permit.get(), peer.ip()) {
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
        nav.push_str(" · <a href=\"/search\">Search</a>");
        if l.can_send {
            nav.push_str(" · <a href=\"/post\">Send</a>");
        }
        nav.push_str(" · <a href=\"/settings\">Settings</a>");
        if l.sysop {
            nav.push_str(
                " · <a href=\"/sysop/held\">Hold queue</a> · <a href=\"/sysop/users\">Users</a> \
                 · <a href=\"/sysop/queue\">Forward queue</a>",
            );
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
         pre{{white-space:pre-wrap;background:#f4f4f4;padding:1em}}\
         tr:nth-child(even){{background:#f8f8f8}}.notice{{background:#eef6ee;padding:.5em}}\
         .actions form{{display:inline;margin-right:.5em}}</style></head>\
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
    let Some(me) = web.session(&headers).await else { return login_page(&web, "") };
    let uid = me.user_id;
    let areas = match web.read_store(move |s| s.areas(uid)).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut body = String::from(
        "<table><tr><th>Area</th><th>Messages</th><th>New</th><th>Description</th></tr>",
    );
    let mine = me.login.to_ascii_lowercase();
    for a in areas {
        let visible = me.sysop
            || (a.kind == AreaKind::Public && !me.no_read && (a.listed || a.messages > 0))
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
    let user = match web.read_store(move |s| s.user_by_login(&l)).await {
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
        no_read: u.has_role("no-read"),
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
    if let Some(l) = web.session(headers).await {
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
        no_read: u.has_role("no-read"),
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
        .read_store(move |s| {
            // The newest entries only, from the database (F96).
            let newest = s.list_area_page(id, 0, sysop, None, 0, FEED_ENTRIES as i64)?.entries;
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
        // The body only, decoded as the web reader does (F36).
        let body = ferrite_core::message::body_of(raw);
        let text = ferrite_core::message::decode_text(body).replace("\r\n", "\n");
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
        .read_store(move |s| -> ferrite_store::Result<Option<(i64, AreaKind)>> {
            let Some(id) = s.area_id(&n)? else { return Ok(None) };
            let kind =
                s.areas(0)?.into_iter().find(|a| a.id == id).map_or(AreaKind::Public, |a| a.kind);
            Ok(Some((id, kind)))
        })
        .await?;
    Ok(found
        .filter(|(_, kind)| me.sysop || mine || (*kind == AreaKind::Public && !me.no_read))
        .map(|(id, _)| id))
}

/// Messages per page of an area listing.
const PAGE: usize = 100;

#[derive(Deserialize, Default)]
struct ListQuery {
    #[serde(default)]
    page: Option<usize>,
    /// Filter: subject, from, or to containing this.
    #[serde(default)]
    q: Option<String>,
}

/// One row of a message table; `area` is shown when listing several areas.
fn row(out: &mut String, area_name: &str, e: &ListEntry, show_area: bool) {
    let _ = write!(
        out,
        "<tr><td>{}</td>{}<td>{}{}</td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/area/{}/{}\">{}</a></td></tr>",
        e.uid,
        if show_area {
            format!("<td><a href=\"/area/{}\">{}</a></td>", seg(area_name), esc(area_name))
        } else {
            String::new()
        },
        if e.read { "" } else { "<strong>new</strong> " },
        e.held.as_ref().map(|h| format!("held: {}", esc(h))).unwrap_or_default(),
        esc(e.from_addr.as_deref().unwrap_or("")),
        esc(e.to_addr.as_deref().unwrap_or("")),
        date(e),
        seg(area_name),
        e.uid,
        esc(e.subject.as_deref().filter(|s| !s.is_empty()).unwrap_or("(no subject)"))
    );
}

async fn area(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let name = name.to_ascii_lowercase();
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
    let (uid, sysop) = (me.user_id, me.sysop);
    let filter = q.q.as_deref().map(str::trim).filter(|f| !f.is_empty());
    // Visibility, the filter, and the page are applied in the database: only
    // one page is read, however big the area (F96).
    let wanted = q.page.unwrap_or(1).max(1);
    let f = filter.map(String::from);
    let listing = web
        .read_store(move |s| {
            let page = |n: usize| {
                s.list_area_page(id, uid, sysop, f.as_deref(), ((n - 1) * PAGE) as i64, PAGE as i64)
            };
            let first = page(wanted)?;
            let pages = (first.total as usize).div_ceil(PAGE).max(1);
            // Past the end: the last page.
            if wanted > pages { Ok((page(pages)?, pages)) } else { Ok((first, pages)) }
        })
        .await;
    let (listing, pages) = match listing {
        Ok(l) => l,
        Err(r) => return r,
    };
    let page_no = wanted.min(pages);
    let unread = listing.unread;
    let list = listing.entries;

    let mut body = format!(
        "<div class=\"actions\"><form method=\"get\" action=\"/area/{0}\"><input name=\"q\" value=\"{1}\" \
         placeholder=\"subject, from, or to\"> <button>Filter</button></form>\
         <a href=\"/feed/{0}\">Atom feed</a>",
        seg(&name),
        esc(filter.unwrap_or(""))
    );
    if unread > 0 {
        let _ = write!(
            body,
            " <form method=\"post\" action=\"/area/{}/read\"><button>Mark all read</button></form>",
            seg(&name)
        );
    }
    body.push_str("</div>");
    if list.is_empty() {
        body.push_str(if filter.is_some() {
            "<p>Nothing matches.</p>"
        } else {
            "<p>No messages.</p>"
        });
        return page(&web, &name, Some(&me), &body).into_response();
    }
    body.push_str(
        "<table><tr><th>#</th><th></th><th>From</th><th>To</th><th>Date</th><th>Subject</th></tr>",
    );
    for e in &list {
        row(&mut body, &name, e, false);
    }
    body.push_str("</table>");
    if pages > 1 {
        let qs = filter.map(|f| format!("&amp;q={}", seg(f))).unwrap_or_default();
        body.push_str("<p>Page ");
        for p in 1..=pages {
            if p == page_no {
                let _ = write!(body, "<strong>{p}</strong> ");
            } else {
                let _ = write!(body, "<a href=\"/area/{}?page={p}{qs}\">{p}</a> ", seg(&name));
            }
        }
        body.push_str("</p>");
    }
    page(&web, &name, Some(&me), &body).into_response()
}

async fn read_all(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such area").into_response(),
        Err(r) => return r,
    };
    // What this user sees: held messages are hidden from all but sysops, and
    // stay unread until they can be seen (F35).
    let (uid, held_too) = (me.user_id, me.sysop);
    match web.store(move |s| s.transaction(|tx| tx.mark_visible_read(uid, id, held_too))).await {
        Ok(_) => {
            Redirect::to(&format!("/area/{}", seg(&name.to_ascii_lowercase()))).into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
}

/// The most results a search shows.
const SEARCH_LIMIT: usize = 200;

async fn search(
    State(web): State<Web>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let text = q.q.trim().to_string();
    let mut body = format!(
        "<form method=\"get\" action=\"/search\"><input name=\"q\" value=\"{}\" size=\"40\" autofocus \
         placeholder=\"subject, from, or to\"> <button>Search</button></form>",
        esc(&text)
    );
    if text.is_empty() {
        return page(&web, "Search", Some(&me), &body).into_response();
    }
    let (uid, sysop, no_read, mine) =
        (me.user_id, me.sysop, me.no_read, me.login.to_ascii_lowercase());
    let t = text.clone();
    // The newest matches only, chosen and counted in the database (F96).
    let found = web
        .read_store(move |s| {
            let areas = s.areas(uid)?;
            let visible: Vec<i64> = areas
                .iter()
                .filter(|a| sysop || a.name == mine || (a.kind == AreaKind::Public && !no_read))
                .map(|a| a.id)
                .collect();
            let (hits, total) = s.search(uid, &visible, sysop, &t, SEARCH_LIMIT as i64)?;
            let named = hits
                .into_iter()
                .map(|(area, e)| {
                    let name = areas.iter().find(|a| a.id == area).map(|a| a.name.clone());
                    (name.unwrap_or_default(), e)
                })
                .collect::<Vec<_>>();
            Ok((named, total))
        })
        .await;
    let (hits, total) = match found {
        Ok(h) => h,
        Err(r) => return r,
    };
    let _ = write!(
        body,
        "<p>{total} found{}.</p>",
        if total as usize > SEARCH_LIMIT {
            format!(", the newest {SEARCH_LIMIT} shown")
        } else {
            String::new()
        }
    );
    if !hits.is_empty() {
        body.push_str(
            "<table><tr><th>#</th><th>Area</th><th></th><th>From</th><th>To</th><th>Date</th><th>Subject</th></tr>",
        );
        for (area, e) in hits.iter().take(SEARCH_LIMIT) {
            row(&mut body, area, e, true);
        }
        body.push_str("</table>");
    }
    page(&web, "Search", Some(&me), &body).into_response()
}

fn date(e: &ListEntry) -> String {
    e.date_sent
        .or(e.received_at)
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// Whether `me` may kill a message in `area` from `from`, as at the BBS.
fn may_kill(me: &Login, area: &str, from: Option<&str>) -> bool {
    me.sysop
        || area.eq_ignore_ascii_case(&me.login)
        || ferrite_mailbox::access::sender(from) == me.login.to_ascii_lowercase()
}

async fn read(
    State(web): State<Web>,
    headers: HeaderMap,
    Path((name, n)): Path<(String, i64)>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let name = name.to_ascii_lowercase();
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such area").into_response(),
        Err(r) => return r,
    };
    let (uid, sysop) = (me.user_id, me.sysop);
    let got = match web
        .read_store(move |s| {
            let m = s.read_message(id, n, uid)?;
            // Neighbors, for previous and next links.
            let list: Vec<i64> = s
                .list_area(id, uid)?
                .into_iter()
                .filter(|e| e.held.is_none() || sysop)
                .map(|e| e.uid)
                .collect();
            let pos = list.iter().position(|&u| u == n);
            let prev = pos.and_then(|p| p.checked_sub(1)).map(|p| list[p]);
            let next = pos.and_then(|p| list.get(p + 1).copied());
            Ok((m, prev, next))
        })
        .await
    {
        Ok(g) => g,
        Err(r) => return r,
    };
    let (got, prev, next) = got;
    let Some((e, raw)) = got.filter(|(e, _)| e.held.is_none() || me.sysop) else {
        return (StatusCode::NOT_FOUND, "no such message").into_response();
    };
    let _ = web.store(move |s| s.transaction(|tx| tx.mark_read(uid, id, n))).await;
    let text = ferrite_core::message::decode_text(&raw.raw);
    let mut actions = String::from("<div class=\"actions\">");
    if let Some(p) = prev {
        let _ = write!(actions, "<a href=\"/area/{}/{p}\">&larr; Previous</a> ", seg(&name));
    }
    if let Some(x) = next {
        let _ = write!(actions, "<a href=\"/area/{}/{x}\">Next &rarr;</a> ", seg(&name));
    }
    if me.can_send {
        let subject = e.subject.as_deref().unwrap_or("");
        let subject = if subject.to_ascii_lowercase().starts_with("re:") {
            subject.to_string()
        } else {
            format!("Re: {subject}")
        };
        // A bulletin's reply goes to the same area and distribution; personal
        // mail goes back to its sender.
        let (kind, to) = match e.kind {
            Some('B') => ("B", e.to_addr.clone().unwrap_or_default()),
            _ => ("P", e.from_addr.clone().unwrap_or_default()),
        };
        let _ = write!(
            actions,
            "<a href=\"/post?kind={kind}&amp;to={}&amp;subject={}\">Reply</a> ",
            seg(&to),
            seg(&subject)
        );
    }
    if may_kill(&me, &name, e.from_addr.as_deref()) {
        let _ = write!(
            actions,
            "<form method=\"post\" action=\"/area/{}/{n}/kill\"><button>Kill</button></form>",
            seg(&name)
        );
    }
    let _ = write!(actions, "<a href=\"/area/{}\">Back to {}</a></div>", seg(&name), esc(&name));
    let body = format!(
        "{actions}<p>From: {}<br>To: {}<br>Date: {}<br>BID: {}{}</p><pre>{}</pre>",
        esc(e.from_addr.as_deref().unwrap_or("")),
        esc(e.to_addr.as_deref().unwrap_or("")),
        date(&e),
        esc(e.bid.as_deref().unwrap_or("")),
        e.held
            .as_deref()
            .map(|h| format!("<br><strong>Held: {}</strong>", esc(h)))
            .unwrap_or_default(),
        esc(&text),
    );
    page(&web, e.subject.as_deref().unwrap_or("(no subject)"), Some(&me), &body).into_response()
}

async fn kill(
    State(web): State<Web>,
    headers: HeaderMap,
    Path((name, n)): Path<(String, i64)>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    let name = name.to_ascii_lowercase();
    let id = match readable(&web, &me, &name).await {
        Ok(Some(id)) => id,
        Ok(None) => return (StatusCode::NOT_FOUND, "no such area").into_response(),
        Err(r) => return r,
    };
    let uid = me.user_id;
    let found = match web.read_store(move |s| s.read_message(id, n, uid)).await {
        Ok(f) => f,
        Err(r) => return r,
    };
    let Some((e, _)) = found.filter(|(e, _)| e.held.is_none() || me.sysop) else {
        return (StatusCode::NOT_FOUND, "no such message").into_response();
    };
    if !may_kill(&me, &name, e.from_addr.as_deref()) {
        return (StatusCode::FORBIDDEN, "that message isn't yours to kill").into_response();
    }
    match web.store(move |s| s.transaction(|tx| tx.kill(id, n))).await {
        Ok(_) => {
            tracing::info!(user = %me.login, area = %name, n, "web: killed");
            Redirect::to(&format!("/area/{}", seg(&name))).into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
struct Prefill {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    subject: String,
}

async fn post_form(
    State(web): State<Web>,
    headers: HeaderMap,
    Query(f): Query<Prefill>,
) -> Response {
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
    if !me.can_send {
        return page(&web, "Send", Some(&me), "<p>This account can't send messages.</p>")
            .into_response();
    }
    let option = |v: &str, label: &str| {
        let sel = if f.kind.eq_ignore_ascii_case(v) { " selected" } else { "" };
        format!("<option value=\"{v}\"{sel}>{label}</option>")
    };
    let body = format!(
        "<form method=\"post\" action=\"/post\">\
         <p><label>Type <select name=\"kind\">{}{}{}</select></label></p>\
         <p><label>To <input name=\"to\" size=\"40\" value=\"{}\" placeholder=\"q3def@q2xyz or tech@ww\"></label></p>\
         <p><label>Subject <input name=\"subject\" size=\"60\" value=\"{}\"></label></p>\
         <p><textarea name=\"body\" rows=\"15\" cols=\"80\"{}></textarea></p><p><button>Send</button></p></form>",
        option("P", "Personal"),
        option("B", "Bulletin"),
        option("T", "NTS traffic"),
        esc(&f.to),
        esc(&f.subject),
        if f.to.is_empty() { "" } else { " autofocus" }
    );
    page(&web, "Send a message", Some(&me), &body).into_response()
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
    let Some(me) = web.session(&headers).await else { return Redirect::to("/").into_response() };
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
    // The rules as they are now, at submission (A32.1).
    let (rules, subject, origin) =
        (web.mailbox.post_rules(), f.subject, format!("web:{}", me.login));
    let result = web
        .mailbox
        .store
        .call(move |s| {
            rules.post(
                s,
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
    let Some(me) = web.session(&headers).await.filter(|m| m.sysop) else {
        return Redirect::to("/").into_response();
    };
    let list = match web.read_store(|s| s.held_messages()).await {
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
    let Some(_me) = web.session(&headers).await.filter(|m| m.sysop) else {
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
