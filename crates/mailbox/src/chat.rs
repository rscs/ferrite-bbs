//! `CONV`: convers chat from the BBS prompt.
//!
//! One channel at a time. Lines are said in the channel; commands start with
//! `/`. Chat traffic is shown as it arrives, between the user's lines.

use std::io;
use std::sync::Arc;

use ferrite_convers::{Account, Event, Hub, Refused, Session, Who};
use ferrite_core::Callsign;
use ferrite_store::User;

use crate::session::{Context, Ended};
use crate::terminal::Terminal;

const HELP: &str = "\
Type to talk in the channel. Commands:
  /j n          join channel n (leaving this one)
  /w  /w *      who's in this channel / everyone
  /l            channels in use
  /m nick text  a private message
  /t [text]     show or set the topic
  /nick name    change your nick
  /links        the convers network link
  /q            back to the BBS
";

fn show(who: &Who) -> String {
    if who.nick == who.name { who.nick.clone() } else { format!("{} ({})", who.nick, who.name) }
}

fn render(e: &Event) -> String {
    match e {
        // A notice shows as IRC clients show one.
        Event::Message { channel: Some(_), from, text, notice: true } => {
            format!("-{}- {text}\n", from.nick)
        }
        Event::Message { channel: None, from, text, notice: true } => {
            format!("-*{}*- {text}\n", from.nick)
        }
        Event::Message { channel: Some(_), from, text, .. } => format!("<{}> {text}\n", from.nick),
        Event::Message { channel: None, from, text, .. } => format!("<*{}*> {text}\n", from.nick),
        Event::Join { who, .. } => format!("*** {}@{} joined\n", show(who), who.host),
        Event::Part { who, reason, .. } if reason.is_empty() => format!("*** {} left\n", who.nick),
        Event::Part { who, reason, .. } => format!("*** {} left: {reason}\n", who.nick),
        Event::Topic { by, text, .. } if text.is_empty() => {
            format!("*** {} cleared the topic\n", by.nick)
        }
        Event::Topic { by, text, .. } => format!("*** {} set the topic: {text}\n", by.nick),
        Event::Nick { old, nick } => format!("*** {} is now {nick}\n", old.nick),
        Event::Op { nick, .. } => format!("*** {nick} is a channel operator\n"),
        Event::Notice(text) => format!("*** {text}\n"),
    }
}

fn parse_channel(s: &str) -> Option<u16> {
    let s = s.trim().trim_start_matches('#');
    s.parse::<u16>().ok().filter(|&c| c <= ferrite_convers::proto::MAX_CHANNEL)
}

/// Runs chat until the user goes back (`Ok(None)`) or the connection ends.
pub(crate) async fn run<T: Terminal>(
    t: &mut T,
    cx: &Context,
    hub: &Arc<Hub>,
    user: &User,
    arg: &str,
) -> io::Result<Option<Ended>> {
    let channel = if arg.trim().is_empty() {
        hub.options.default_channel
    } else {
        match parse_channel(arg) {
            Some(c) => c,
            None => {
                t.write_text(&format!("*** {}\n", Refused::NoSuchChannel)).await?;
                return Ok(None);
            }
        }
    };
    let account = Account {
        login: user.login.clone(),
        callsign: user.login.parse::<Callsign>().is_ok(),
        no_send: user.has_role("no-send"),
        text: user.name.clone().unwrap_or_default(),
    };
    let (session, mut rx) = match hub.connect(&account, &user.login.to_ascii_lowercase(), false) {
        Ok(s) => s,
        Err(e) => {
            t.write_text(&format!("*** {e}\n")).await?;
            return Ok(None);
        }
    };
    t.write_text(&format!(
        "*** Convers chat as {}. /h for help, /q to go back to the BBS.\n",
        session.who().nick
    ))
    .await?;
    if let Err(e) = session.may_send() {
        t.write_text(&format!("*** Note: {e}.\n")).await?;
    }
    let mut here = channel;
    join(t, &session, here).await?;

    let mut deadline = tokio::time::Instant::now() + cx.idle_timeout;
    loop {
        tokio::select! {
            line = t.read_line() => {
                let Some(line) = line? else { return Ok(Some(Ended::Disconnected)) };
                deadline = tokio::time::Instant::now() + cx.idle_timeout;
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // The account as it is now, before each line (F125).
                match crate::auth::current(&cx.store, user).await {
                    Ok(Some(fresh)) => session.set_no_send(!crate::access::may_send(&fresh)),
                    Ok(None) => {
                        session.quit("");
                        t.write_text("*** This account is no longer active. 73.\n").await?;
                        return Ok(Some(Ended::Revoked));
                    }
                    Err(_) => {
                        t.write_text("*** Your account can't be checked just now; try again.\n")
                            .await?;
                        continue;
                    }
                }
                if let Some(text) = line.strip_prefix("//") {
                    say(t, &session, here, &format!("/{text}")).await?;
                } else if let Some(cmd) = line.strip_prefix('/') {
                    let (verb, rest) = cmd.split_once(' ').unwrap_or((cmd, ""));
                    let rest = rest.trim();
                    match verb.to_ascii_lowercase().as_str() {
                        "q" | "quit" | "bye" | "exit" | "e" => {
                            session.quit("");
                            t.write_text("*** Back to the BBS.\n").await?;
                            return Ok(None);
                        }
                        "h" | "help" | "?" => t.write_text(HELP).await?,
                        "j" | "join" => match parse_channel(rest) {
                            Some(c) if c == here => {}
                            Some(c) => {
                                let _ = session.part(here, "");
                                here = c;
                                join(t, &session, here).await?;
                            }
                            None => t.write_text(&format!("*** {}\n", Refused::NoSuchChannel)).await?,
                        },
                        "w" | "who" => who(t, &session, here, rest == "*").await?,
                        "l" | "list" => list(t, &session).await?,
                        "m" | "msg" => match rest.split_once(' ') {
                            Some((to, text)) if !text.trim().is_empty() => {
                                match session.private(to, text) {
                                    Ok(w) => t.write_text(&format!("*** to {}: {}\n", w.nick, text.trim())).await?,
                                    Err(e) => t.write_text(&format!("*** {e}\n")).await?,
                                }
                            }
                            _ => t.write_text("*** Usage: /m nick text\n").await?,
                        },
                        "t" | "topic" if rest.is_empty() => {
                            let text = match session.hub().topic(here) {
                                Some(tp) => format!("*** Topic: {} (set by {})\n", tp.text, tp.by),
                                None => "*** No topic.\n".to_string(),
                            };
                            t.write_text(&text).await?;
                        }
                        "t" | "topic" => match session.set_topic(here, rest) {
                            Ok(text) => t.write_text(&format!("*** Topic set: {text}\n")).await?,
                            Err(e) => t.write_text(&format!("*** {e}\n")).await?,
                        },
                        "nick" | "n" if !rest.is_empty() => match session.set_nick(rest) {
                            Ok(()) => t.write_text(&format!("*** You are now {rest}\n")).await?,
                            Err(e) => t.write_text(&format!("*** {e}\n")).await?,
                        },
                        "links" => links(t, &session).await?,
                        other => {
                            t.write_text(&format!("*** Unknown command /{other}. /h for help.\n")).await?
                        }
                    }
                } else {
                    say(t, &session, here, line).await?;
                }
            }
            Some(event) = rx.recv() => t.write_text(&render(&event)).await?,
            () = tokio::time::sleep_until(deadline) => return Ok(Some(Ended::IdleTimeout)),
        }
    }
}

async fn say<T: Terminal>(t: &mut T, s: &Session, channel: u16, text: &str) -> io::Result<()> {
    if let Err(e) = s.say(channel, text) {
        t.write_text(&format!("*** Not sent: {e}.\n")).await?;
    }
    Ok(())
}

async fn join<T: Terminal>(t: &mut T, s: &Session, channel: u16) -> io::Result<()> {
    match s.join(channel) {
        Ok(j) => {
            let mut out = format!("*** Channel {channel}");
            if let Some(tp) = j.topic {
                out.push_str(&format!(": {}", tp.text));
            }
            let me = s.who().nick;
            let others: Vec<String> = j
                .members
                .iter()
                .filter(|m| m.who.nick != me)
                .map(|m| format!("{}{}", if m.op { "@" } else { "" }, m.who.nick))
                .collect();
            if others.is_empty() {
                out.push_str("\n*** No one else is here.\n");
            } else {
                out.push_str(&format!("\n*** Here: {}\n", others.join(" ")));
            }
            t.write_text(&out).await
        }
        Err(e) => t.write_text(&format!("*** {e}\n")).await,
    }
}

async fn who<T: Terminal>(t: &mut T, s: &Session, channel: u16, all: bool) -> io::Result<()> {
    let mut out = String::new();
    if all {
        for u in s.hub().users() {
            let chans: Vec<String> = u.channels.iter().map(u16::to_string).collect();
            out.push_str(&format!(
                "{:<16} {:<12} {:<10} {}\n",
                u.who.nick,
                u.who.host,
                chans.join(","),
                u.text
            ));
        }
    } else {
        for m in s.hub().members(channel) {
            out.push_str(&format!(
                "{}{:<16} {}\n",
                if m.op { "@" } else { " " },
                m.who.nick,
                m.who.host
            ));
        }
    }
    if out.is_empty() {
        out.push_str("*** No one.\n");
    }
    t.write_text(&out).await
}

async fn list<T: Terminal>(t: &mut T, s: &Session) -> io::Result<()> {
    let mut out = String::from("Channel  Users  Topic\n");
    for c in s.hub().channels() {
        out.push_str(&format!(
            "{:>7}  {:>5}  {}\n",
            c.channel,
            c.users,
            c.topic.unwrap_or_default()
        ));
    }
    t.write_text(&out).await
}

async fn links<T: Terminal>(t: &mut T, s: &Session) -> io::Result<()> {
    let hub = s.hub();
    let text = match hub.link_status() {
        Some(l) => {
            let since = jiff::Timestamp::from_second(l.since)
                .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_default();
            format!(
                "*** Linked to {} since {since}: {} nodes, {} remote users.\n",
                l.peer.as_deref().unwrap_or("the hub"),
                l.nodes,
                l.remote_users
            )
        }
        None if hub.options.linked => "*** The convers network link is down.\n".to_string(),
        None => "*** Chat is local to this station.\n".to_string(),
    };
    t.write_text(&text).await
}
