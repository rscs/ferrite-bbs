//! Runs a real AXIP capture through the AX.25 and NET/ROM parsers. Private,
//! and ignored by default: run it on purpose, pointed at a capture (which
//! never goes in the repo). Without one it fails rather than passing unseen.
//!
//! ```sh
//! FERRITE_PRIVATE_PCAP='C:\path\axip.pcap' cargo test -p ferrite-netrom --test private_capture -- --ignored --nocapture
//! ```
//!
//! The capture must be raw IP (tcpdump `-i wg0`, linktype 101) of IP protocol
//! 93. A record cut short at the end of the file is ignored.

use std::collections::BTreeMap;
use std::time::Instant;

use ferrite_ax25::{Address, Control, Frame, PID_NETROM, Unnumbered};
use ferrite_netrom::{Node, Nodes, Packet, Params};

/// (source IP, AX.25 frame bytes with FCS) for each complete record.
fn records(pcap: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    assert_eq!(&pcap[..4], &[0xd4, 0xc3, 0xb2, 0xa1], "little-endian microsecond pcap");
    let linktype = u32::from_le_bytes(pcap[20..24].try_into().unwrap());
    assert_eq!(linktype, 101, "raw IP (capture on wg0, not -i any)");
    let mut out = Vec::new();
    let mut off = 24;
    while off + 16 <= pcap.len() {
        let incl = u32::from_le_bytes(pcap[off + 8..off + 12].try_into().unwrap()) as usize;
        let Some(pkt) = pcap.get(off + 16..off + 16 + incl) else { break };
        off += 16 + incl;
        if pkt.first().is_none_or(|b| b >> 4 != 4) || pkt.get(9) != Some(&93) {
            continue;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        out.push((pkt[12..16].try_into().unwrap(), pkt[ihl..].to_vec()));
    }
    out
}

#[test]
#[ignore = "needs a private capture: set FERRITE_PRIVATE_PCAP and pass --ignored"]
fn real_capture_decodes_and_reencodes_exactly() {
    let path = std::env::var("FERRITE_PRIVATE_PCAP")
        .expect("FERRITE_PRIVATE_PCAP: the capture to check (this test only runs on purpose)");
    let pcap = std::fs::read(&path).unwrap();
    let recs = records(&pcap);
    assert!(!recs.is_empty(), "no protocol-93 records");
    println!("checking {} frames from the capture", recs.len());

    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut nodes_by_sender: BTreeMap<String, Vec<Nodes>> = BTreeMap::new();
    for (i, (_src, bytes)) in recs.iter().enumerate() {
        let frame = Frame::decode_with_fcs(bytes).unwrap_or_else(|e| panic!("record {i}: {e}"));
        // The strongest check: our encoder reproduces the frame byte for byte,
        // including the C bits, the SSID octets, and the FCS.
        assert_eq!(&frame.encode_with_fcs(), bytes, "record {i} doesn't re-encode identically");
        let kind = match frame.control {
            Control::I { .. } => "I".to_string(),
            Control::S { kind, .. } => format!("{kind:?}"),
            Control::U { kind, .. } => format!("{kind:?}"),
        };
        *kinds.entry(format!("{kind} pid={:?}", frame.pid)).or_default() += 1;

        let is_nodes = frame.dest.call() == "NODES"
            && frame.pid == Some(PID_NETROM)
            && matches!(frame.control, Control::U { kind: Unnumbered::Ui, .. });
        if is_nodes && let Some(alias) = ferrite_netrom::nodes_poll(&frame.info) {
            assert_eq!(frame.info.len(), 7, "record {i}: a poll is the signature and alias only");
            assert_eq!(ferrite_netrom::encode_nodes_poll(&alias), frame.info, "record {i}: poll");
            *kinds.entry(format!("NODES polls from {}", frame.source)).or_default() += 1;
        } else if is_nodes {
            let n = Nodes::decode(&frame.info)
                .unwrap_or_else(|| panic!("record {i}: NODES didn't parse"));
            // Semantically lossless always. Byte-exact only when the sender
            // encodes SSID octets as we do: some nodes set the extension bit,
            // or leave out the reserved bits, inside NODES entries. Those bits
            // carry no meaning there, and the decoder ignores them.
            assert_eq!(Nodes::decode(&n.encode()), Some(n.clone()), "record {i}: NODES round trip");
            let key = if n.encode() == frame.info {
                format!("NODES frames byte-exact from {}", frame.source)
            } else {
                format!("NODES frames with other SSID-octet bits from {}", frame.source)
            };
            *kinds.entry(key).or_default() += 1;
            nodes_by_sender.entry(frame.source.to_string()).or_default().push(n);
        } else if frame.pid == Some(PID_NETROM) && matches!(frame.control, Control::I { .. }) {
            let p = Packet::decode(&frame.info)
                .unwrap_or_else(|| panic!("record {i}: NET/ROM packet didn't parse"));
            assert_eq!(
                p.encode(),
                frame.info,
                "record {i}: NET/ROM packet doesn't re-encode identically"
            );
            *kinds.entry(format!("NET/ROM {:?}", p.opcode)).or_default() += 1;
        }
    }
    eprintln!("{} frames: {kinds:?}", recs.len());

    // Feed each sender's broadcast to a node that has it as a neighbor, with the
    // station's settings (port quality 203, minimum quality 160).
    for (sender, broadcasts) in &nodes_by_sender {
        let neighbor = Address::parse(sender).unwrap();
        let mut node = Node::new(Address::parse("Q9ZZZ-7").unwrap(), "TEST", Params::default());
        let advertised: usize = broadcasts.iter().map(|b| b.entries.len()).sum();
        for b in broadcasts {
            node.receive_nodes(&neighbor, b);
        }
        let kept = node.table().len();
        eprintln!(
            "{sender} (alias {}): {} frames, {advertised} entries advertised, {kept} destinations kept at minimum quality 160",
            broadcasts[0].alias,
            broadcasts.len()
        );
        assert!(kept >= 1, "at least the neighbor itself");
        let _ = Instant::now();
    }
}

/// (seconds since the first record, AX.25 frame bytes) for each complete
/// protocol-93 record.
fn timed_records(pcap: &[u8]) -> Vec<(f64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 24;
    let mut first = None;
    while off + 16 <= pcap.len() {
        let sec = u32::from_le_bytes(pcap[off..off + 4].try_into().unwrap());
        let usec = u32::from_le_bytes(pcap[off + 4..off + 8].try_into().unwrap());
        let incl = u32::from_le_bytes(pcap[off + 8..off + 12].try_into().unwrap()) as usize;
        let Some(pkt) = pcap.get(off + 16..off + 16 + incl) else { break };
        off += 16 + incl;
        if pkt.first().is_none_or(|b| b >> 4 != 4) || pkt.get(9) != Some(&93) {
            continue;
        }
        let t = f64::from(sec) + f64::from(usec) / 1e6;
        let t0 = *first.get_or_insert(t);
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        out.push((t - t0, pkt[ihl..].to_vec()));
    }
    out
}

/// Feeds everything the neighbor sent, at its real times, to ferrite's link
/// receiver standing in for the local station. Compares the REJs ferrite would
/// send with the ones the local JNOS sent, and checks that every NET/ROM
/// packet the neighbor sent reaches ferrite's NET/ROM layer.
#[test]
#[ignore = "needs a private capture: set FERRITE_PRIVATE_PCAP and pass --ignored"]
fn ferrite_receives_the_reordered_link_without_rej_storms() {
    use ferrite_ax25::{Event, Link, Supervisory};
    use std::collections::BTreeSet;
    use std::time::Duration;

    let path = std::env::var("FERRITE_PRIVATE_PCAP")
        .expect("FERRITE_PRIVATE_PCAP: the capture to replay (this test only runs on purpose)");
    let recs = timed_records(&std::fs::read(&path).unwrap());
    println!("replaying {} frames from the capture", recs.len());
    let frames: Vec<(f64, Frame)> = recs
        .iter()
        .map(|(t, b)| (*t, Frame::decode_with_fcs(b).unwrap()))
        .filter(|(_, f)| f.dest.call() != "NODES")
        .collect();
    // The link is between the station that answers SABM and the one that
    // sends it. A capture that started with the link already up has none,
    // and the link can't be joined part way (its sequence numbers would be
    // guesses), so this replay needs one that includes the link coming up.
    // It fails rather than pass without having run (F107).
    let Some((_, sabm)) =
        frames.iter().find(|(_, f)| matches!(f.control, Control::U { kind: Unnumbered::Sabm, .. }))
    else {
        let i_frames =
            frames.iter().filter(|(_, f)| matches!(f.control, Control::I { .. })).count();
        panic!(
            "this capture has no SABM: the link was already up when it began ({i_frames} I \
             frames seen), so the reorder replay can't run on it. Capture from before the \
             link connects (restart the link, or start the capture first). The other capture \
             checks are separate tests and ran."
        );
    };
    let (us, them) = (sabm.dest.clone(), sabm.source.clone());
    let jnos_rejs = frames
        .iter()
        .filter(|(_, f)| {
            f.source == us && matches!(f.control, Control::S { kind: Supervisory::Rej, .. })
        })
        .count();

    let base = Instant::now();
    let at = |t: f64| base + Duration::from_secs_f64(t);
    let mut link = Link::new(us.clone(), them.clone(), ferrite_ax25::Params::default());
    let (mut rejs, mut rrs, mut delivered) = (0, 0, Vec::new());
    let mut count = |evs: Vec<Event>, delivered: &mut Vec<Vec<u8>>| {
        for e in evs {
            match e {
                Event::Transmit(f) => match f.control {
                    Control::S { kind: Supervisory::Rej, .. } => rejs += 1,
                    Control::S { kind: Supervisory::Rr, .. } => rrs += 1,
                    _ => {}
                },
                Event::Data { data, .. } => delivered.push(data),
                _ => {}
            }
        }
    };
    // The neighbor's frames go to ferrite. The local station's own choices
    // to bring the link up or take it down (a JNOS idle timer, a call it
    // made) are made the same way at the same moment, so a capture spanning
    // several link sessions replays as it happened. Its other frames are its
    // answers, which ferrite makes for itself.
    let (mut calls, mut hangups) = (0, 0);
    for (t, f) in frames.iter() {
        let from_them = f.source == them && f.dest == us;
        let from_us = f.source == us && f.dest == them;
        if !from_them && !from_us {
            continue;
        }
        while let Some(d) = link.next_deadline().filter(|d| *d <= at(*t)) {
            count(link.tick(d), &mut delivered);
        }
        if from_them {
            count(link.receive(f, at(*t)), &mut delivered);
        } else if let Control::U { kind, .. } = f.control {
            match kind {
                Unnumbered::Sabm => {
                    calls += 1;
                    count(link.connect(at(*t)), &mut delivered);
                }
                Unnumbered::Disc => {
                    hangups += 1;
                    count(link.disconnect(at(*t)), &mut delivered);
                }
                _ => {}
            }
        }
    }
    eprintln!("the local station called {calls} times and disconnected {hangups} times");

    // Every NET/ROM packet the neighbor sent got through, and none twice at
    // the link layer.
    let sent: BTreeSet<Vec<u8>> = frames
        .iter()
        .filter(|(_, f)| f.source == them && f.dest == us && matches!(f.control, Control::I { .. }))
        .map(|(_, f)| f.info.clone())
        .collect();
    let got: BTreeSet<Vec<u8>> = delivered.iter().cloned().collect();
    let missing = sent.difference(&got).count();
    // New frames, as opposed to link-layer resends: a resend repeats both the
    // N(S) and the info of the last frame with that N(S). (The same info under
    // a new N(S) is NET/ROM resending, which the link must deliver.)
    let mut last: [Option<Vec<u8>>; 8] = Default::default();
    let mut new = 0;
    for (_, f) in frames
        .iter()
        .filter(|(_, f)| (f.source == them && f.dest == us) || (f.source == us && f.dest == them))
    {
        // A new link session, whichever side set it up, starts N(S) again.
        if matches!(f.control, Control::U { kind: Unnumbered::Sabm, .. }) {
            last = Default::default();
        }
        if f.source != them {
            continue;
        }
        if let Control::I { ns, .. } = f.control
            && last[usize::from(ns)].as_ref() != Some(&f.info)
        {
            last[usize::from(ns)] = Some(f.info.clone());
            new += 1;
        }
    }
    eprintln!(
        "neighbor's I frames: {new} new, {} distinct payloads; ferrite delivered {} ({missing} payloads missing); REJs: JNOS sent {jnos_rejs}, ferrite would send {rejs} (and {rrs} RRs)",
        sent.len(),
        delivered.len()
    );
    assert_eq!(missing, 0, "every packet delivered");
    // In order for NET/ROM: on each circuit, the data packets ferrite passes
    // up come in sequence, apart from repeats NET/ROM discards. (A few frames
    // arrive twice: the neighbor was answering JNOS, not ferrite, so it resent
    // frames ferrite had already acknowledged, some after ferrite's sequence
    // numbers had gone all the way round. Live, ferrite's RRs would have
    // stopped those resends.)
    let mut next: BTreeMap<(u8, u8), u8> = BTreeMap::new();
    let mut repeats = 0;
    for d in &delivered {
        let p = Packet::decode(d).expect("NET/ROM inside");
        if p.opcode != ferrite_netrom::Opcode::Info {
            continue;
        }
        let want = next.entry((p.index, p.id)).or_insert(0);
        if p.tx == *want {
            *want = want.wrapping_add(1);
        } else if want.wrapping_sub(p.tx) < 128 {
            repeats += 1;
        } else {
            panic!("circuit {}/{}: packet {} arrived before {}", p.index, p.id, p.tx, want);
        }
    }
    eprintln!("NET/ROM data in order on every circuit; {repeats} repeats ({new} new link frames)");
    assert!(rejs < jnos_rejs / 4, "far fewer REJs than JNOS: {rejs} vs {jnos_rejs}");
    let _ = Packet::decode(&delivered[0]).expect("NET/ROM inside");
}
