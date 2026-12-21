//! Runs a real AXIP capture through the AX.25 and NET/ROM parsers. Private:
//! it runs only when pointed at a capture, which never goes in the repo.
//!
//! ```sh
//! FERRITE_PRIVATE_PCAP='C:\path\axip.pcap' cargo test -p ferrite-netrom --test private_capture -- --nocapture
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
fn real_capture_decodes_and_reencodes_exactly() {
    let Ok(path) = std::env::var("FERRITE_PRIVATE_PCAP") else {
        eprintln!("skipped: set FERRITE_PRIVATE_PCAP to run");
        return;
    };
    let pcap = std::fs::read(&path).unwrap();
    let recs = records(&pcap);
    assert!(!recs.is_empty(), "no protocol-93 records");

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
