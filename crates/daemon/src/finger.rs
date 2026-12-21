//! A finger server (RFC 1288). Empty query: who's on the BBS. `call`: that
//! user's registration. Forwarding (`user@host`) is refused, as RFC 1288's
//! security section recommends.

use std::sync::Arc;
use std::time::Duration;

use ferrite_mailbox::Context;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub async fn session(stream: TcpStream, cx: Arc<Context>) {
    let (r, mut w) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(r).take(512);
    let read = reader.read_line(&mut line);
    if !matches!(tokio::time::timeout(Duration::from_secs(30), read).await, Ok(Ok(_))) {
        return;
    }
    let reply = answer(&cx, &line).await;
    let _ = w.write_all(reply.replace('\n', "\r\n").as_bytes()).await;
}

async fn answer(cx: &Context, query: &str) -> String {
    let q = query.trim();
    // "/W" asks for verbose output; there's only one level here.
    let q = q.strip_prefix("/W").or_else(|| q.strip_prefix("/w")).map_or(q, str::trim);
    if q.contains('@') {
        return "Finger forwarding is not offered.\n".into();
    }
    let own = cx.station.callsign.base().to_string();
    if q.is_empty() {
        let online: Vec<String> =
            cx.online.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        return if online.is_empty() {
            format!("{own}: nobody is on the BBS right now.\n")
        } else {
            format!("{own}: on the BBS now: {}\n", online.join(", "))
        };
    }
    let login = q.split_whitespace().next().unwrap_or_default().to_uppercase();
    let l = login.clone();
    match cx.store.read(move |s| s.user_by_login(&l)).await {
        Ok(Ok(Some(u))) => {
            let last = u
                .last_login_at
                .and_then(|t| jiff::Timestamp::from_second(t).ok())
                .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| "never".into());
            format!(
                "Login: {}\nName: {}\nHome BBS: {}\nLast login here: {last}\n",
                u.login,
                u.name.as_deref().unwrap_or("-"),
                u.home_bbs.as_deref().unwrap_or("-"),
            )
        }
        Ok(Ok(None)) => format!("No user {login} at {own}.\n"),
        _ => "The BBS is busy; try again.\n".into(),
    }
}
