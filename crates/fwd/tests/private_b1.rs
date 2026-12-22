//! Replays a real B1 forwarding capture against ferrite. Private, and ignored
//! by default: run it on purpose, pointed at a capture (which never goes in
//! the repo). Without one it fails rather than passing unseen.
//!
//! ```sh
//! FERRITE_PRIVATE_PCAP='C:\path\axip.pcap' cargo test -p ferrite-fwd --test private_b1 -- --ignored --nocapture
//! ```
//!
//! The capture is raw IP of protocol 93 (tcpdump on the WireGuard interface)
//! holding NET/ROM circuits on which a neighbor calls the local JNOS and
//! forwards with B1. For each session, in order and on one store, the
//! neighbor's bytes are fed to ferrite's answering side. ferrite must answer
//! line for line as JNOS did, and file each message with its text intact.
//! Sessions in which JNOS offered mail of its own are only decoded: ferrite
//! has no such mail, so the neighbor's side of them can't be replayed.

mod support;

use std::collections::BTreeMap;

use ferrite_ax25::{Control, Frame, PID_NETROM};
use ferrite_fwd::{Forwarder, Sid, fbb};
use ferrite_netrom::{Opcode, Packet};
use ferrite_routing::{Routes, Station};
use ferrite_store::{AreaKind, Store, StoreHandle};

/// (time, AX.25 frame bytes with FCS) for each complete protocol-93 record.
fn records(pcap: &[u8]) -> Vec<(f64, Vec<u8>)> {
    assert_eq!(&pcap[..4], &[0xd4, 0xc3, 0xb2, 0xa1], "little-endian microsecond pcap");
    assert_eq!(u32::from_le_bytes(pcap[20..24].try_into().unwrap()), 101, "raw IP");
    let mut out = Vec::new();
    let mut off = 24;
    while off + 16 <= pcap.len() {
        let sec = u32::from_le_bytes(pcap[off..off + 4].try_into().unwrap());
        let usec = u32::from_le_bytes(pcap[off + 4..off + 8].try_into().unwrap());
        let incl = u32::from_le_bytes(pcap[off + 8..off + 12].try_into().unwrap()) as usize;
        let Some(pkt) = pcap.get(off + 16..off + 16 + incl) else { break };
        off += 16 + incl;
        if pkt.first().is_none_or(|b| b >> 4 != 4) || pkt.get(9) != Some(&93) {
            continue;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        out.push((f64::from(sec) + f64::from(usec) / 1e6, pkt[ihl..].to_vec()));
    }
    out
}

/// One NET/ROM session: who called whom, and each side's bytes in order.
struct Session {
    caller: String,
    answerer: String,
    from_caller: Vec<u8>,
    from_answerer: Vec<u8>,
}

fn sessions(recs: &[(f64, Vec<u8>)]) -> Vec<Session> {
    let packets: Vec<(f64, Packet)> = recs
        .iter()
        .filter_map(|(t, b)| {
            let f = Frame::decode_with_fcs(b).ok()?;
            (f.pid == Some(PID_NETROM) && matches!(f.control, Control::I { .. }))
                .then(|| Packet::decode(&f.info))
                .flatten()
                .map(|p| (*t, p))
        })
        .collect();
    // Each Connect Ack names both circuits: the requester's in the index and
    // ID, the acceptor's in the sequence fields.
    let mut out = Vec::new();
    let acks: Vec<&(f64, Packet)> =
        packets.iter().filter(|(_, p)| p.opcode == Opcode::ConnectAck && p.flags == 0).collect();
    for (k, (t0, ack)) in acks.iter().enumerate() {
        let end = acks.get(k + 1).map_or(f64::MAX, |(t, _)| *t);
        let (caller, answerer) = (ack.dest.clone(), ack.origin.clone());
        let by_seq = |from: &ferrite_ax25::Address, idx: u8, id: u8| {
            let mut m: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
            for (t, p) in &packets {
                if *t >= *t0
                    && *t < end
                    && p.opcode == Opcode::Info
                    && p.origin == *from
                    && p.index == idx
                    && p.id == id
                {
                    m.entry(p.tx).or_insert_with(|| p.payload.clone());
                }
            }
            m.into_values().flatten().collect::<Vec<u8>>()
        };
        let from_caller = by_seq(&caller, ack.tx, ack.rx);
        let from_answerer = by_seq(&answerer, ack.index, ack.id);
        if from_caller.is_empty() {
            continue;
        }
        out.push(Session {
            caller: caller.call().to_string(),
            answerer: answerer.call().to_string(),
            from_caller,
            from_answerer,
        });
    }
    out
}

/// Text lines, with binary message blocks decoded and collected.
fn split(b: &[u8]) -> (Vec<String>, Vec<fbb::Received>) {
    let (mut text, mut msgs) = (Vec::new(), Vec::new());
    let mut line = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x01 && line.is_empty() {
            let n = usize::from(b[i + 1]);
            let header = &b[i + 2..i + 2 + n];
            let title = String::from_utf8_lossy(header.split(|&c| c == 0).next().unwrap());
            i += 2 + n;
            let mut data = Vec::new();
            while i < b.len() && b[i] == 0x02 {
                let n = match b[i + 1] {
                    0 => 256,
                    n => usize::from(n),
                };
                data.extend_from_slice(&b[i + 2..(i + 2 + n).min(b.len())]);
                i += 2 + n;
            }
            if i + 1 < b.len() && b[i] == 0x04 {
                i += 2;
                msgs.push(fbb::Received {
                    title: title.into_owned(),
                    text: fbb::decode_data(&data).expect("captured message decodes"),
                });
            }
            continue;
        }
        if b[i] == b'\r' || b[i] == b'\n' {
            if !line.is_empty() {
                text.push(String::from_utf8_lossy(&line).into_owned());
            }
            line.clear();
        } else {
            line.push(b[i]);
        }
        i += 1;
    }
    if !line.is_empty() {
        text.push(String::from_utf8_lossy(&line).into_owned());
    }
    (text, msgs)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a private capture: set FERRITE_PRIVATE_PCAP and pass --ignored"]
async fn ferrite_answers_a_real_b1_partner_as_jnos_did() {
    let path = std::env::var("FERRITE_PRIVATE_PCAP")
        .expect("FERRITE_PRIVATE_PCAP: the capture to replay (this test only runs on purpose)");
    let sessions = sessions(&records(&std::fs::read(&path).unwrap()));
    assert!(!sessions.is_empty(), "no NET/ROM sessions with data");
    println!("replaying {} B1 sessions from the capture", sessions.len());

    // One station for the whole replay, so BIDs accepted early are known
    // later, as they were to JNOS. Areas for everything proposed.
    let local = sessions[0].answerer.clone();
    let mut store = Store::open_in_memory().unwrap();
    for s in &sessions {
        for l in split(&s.from_caller).0 {
            if let Some(p) = fbb::FbbProposal::parse(&l) {
                let area = p.to.to_ascii_lowercase();
                store
                    .transaction(|tx| {
                        tx.ensure_area(&area, None, AreaKind::Public, true).map(|_| ())
                    })
                    .unwrap();
            }
        }
    }
    let fwd = Forwarder {
        store: StoreHandle::spawn(store),
        routes: ferrite_core::Live::new(Routes::default()),
        station: Station { callsign: local.parse().unwrap(), hosts: vec![] },
        hierarchy: local.clone(),
        hold_older_than: ferrite_core::Live::new(None),
        sessions: Default::default(),
    };

    let (mut replayed, mut messages, mut decoded_only) = (Vec::new(), 0, 0);
    for (n, s) in sessions.iter().enumerate() {
        let (caller_text, caller_msgs) = split(&s.from_caller);
        let (jnos_text, jnos_msgs) = split(&s.from_answerer);
        assert!(caller_text.first().is_some_and(|l| Sid::parse(l).is_some_and(|x| x.b1())));
        // JNOS's side starts with its SID and prompt; ferrite's mailbox sends
        // those before the forwarder runs.
        let jnos_replies: Vec<&String> = jnos_text.iter().skip(2).collect();
        if s.answerer != local || jnos_replies.iter().any(|l| l.starts_with("FA ")) {
            decoded_only += 1;
            eprintln!(
                "session {n}: {} -> {}: decoded only ({} and {} messages)",
                s.caller,
                s.answerer,
                caller_msgs.len(),
                jnos_msgs.len()
            );
            continue;
        }
        // Everything after the caller's SID line.
        let sid_end = s.from_caller.iter().position(|&b| b == b'\r').unwrap() + 1;
        let mut t = support::Script::new(&s.from_caller[sid_end..]);
        let sid = Sid::parse(&caller_text[0]).unwrap();
        let summary = fwd.answer(&mut t, &s.caller, &sid).await;
        let (ours, _) = split(&t.written);
        eprintln!(
            "session {n}: {} -> {}: JNOS {:?}, ferrite {:?} ({summary:?})",
            s.caller, s.answerer, jnos_replies, ours
        );
        assert_eq!(
            ours.iter().collect::<Vec<_>>(),
            jnos_replies,
            "session {n}: ferrite answers as JNOS did"
        );
        replayed.push(n);
        messages += caller_msgs.len();
    }

    // Every message JNOS accepted is stored here with its text intact: in an
    // area, or (White Pages updates, which are read rather than filed) in no
    // area at all, so every stored message counts, not just filed ones.
    let stored: Vec<Vec<u8>> = fwd
        .store
        .call(|s| -> ferrite_store::Result<Vec<Vec<u8>>> {
            let mut out = Vec::new();
            for id in 1..s.sent_next_uid()? {
                out.extend(s.message_raw(id)?);
            }
            Ok(out)
        })
        .await
        .unwrap()
        .unwrap();
    for &n in &replayed {
        for m in split(&sessions[n].from_caller).1 {
            let body = &m.text[m.text.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0)..];
            assert!(
                stored.iter().any(|raw| raw.windows(body.len()).any(|w| w == body)),
                "{:?} filed with its text",
                m.title
            );
        }
    }
    eprintln!(
        "{} sessions replayed ({messages} messages), {decoded_only} decoded only; {} stored",
        replayed.len(),
        stored.len()
    );
    assert!(!replayed.is_empty());
}
