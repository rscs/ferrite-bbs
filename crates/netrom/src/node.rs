//! A NET/ROM node as a sans-IO state machine: the node table (from NODES
//! broadcasts) and L4 circuits that end here. Routing other stations' circuits
//! through this node is out of scope until Phase III; packets for other nodes
//! are dropped.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use ferrite_ax25::Address;

use crate::wire::{self, CHOKE, NAK, Nodes, NodesEntry, Opcode, Packet};

#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// Initial time-to-live on packets we originate.
    pub ttl: u8,
    /// L4 window we offer and accept at most.
    pub window: u8,
    /// Quality given to neighbors on this port (JNOS `netrom interface ... quality`).
    pub port_quality: u8,
    /// Routes below this quality are ignored (JNOS `netrom minquality`).
    pub min_quality: u8,
    /// Broadcasts a route survives without being heard again.
    pub obsolescence: u8,
    /// L4 retransmission timeout.
    pub timeout: Duration,
    pub retries: u32,
    /// Largest L4 payload.
    pub max_info: usize,
    /// Routes whose obsolescence count is below this aren't advertised.
    pub min_obsolescence_broadcast: u8,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            ttl: 16,
            window: 4,
            port_quality: 203,
            min_quality: 160,
            obsolescence: 6,
            timeout: Duration::from_secs(30),
            retries: 5,
            max_info: 236,
            min_obsolescence_broadcast: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub neighbor: Address,
    pub quality: u8,
    pub obsolescence: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Destination {
    pub alias: String,
    /// Best first; at most three.
    pub routes: Vec<Route>,
}

/// The four circuit/sequence bytes of the transport header.
#[derive(Debug, Clone, Copy)]
struct Hdr(u8, u8, u8, u8);

/// A circuit handle: our circuit index.
pub type Circuit = u8;

/// What the node wants done, or reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Send a NET/ROM packet to a neighbor (in an AX.25 frame, PID CF).
    Send {
        neighbor: Address,
        packet: Vec<u8>,
    },
    /// A remote user connected to us.
    Incoming {
        circuit: Circuit,
        user: Address,
        node: Address,
    },
    /// Our connect request was accepted.
    Connected {
        circuit: Circuit,
    },
    Data {
        circuit: Circuit,
        data: Vec<u8>,
    },
    Closed {
        circuit: Circuit,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CState {
    Connecting,
    Connected,
    /// Closed by us: sending what's queued, then disconnecting (F20).
    Closing,
    Disconnecting,
}

#[derive(Debug)]
struct Circ {
    id: u8,
    their_index: u8,
    their_id: u8,
    remote: Address,
    neighbor: Address,
    user: Address,
    state: CState,
    window: u8,
    vs: u8,
    vr: u8,
    va: u8,
    unacked: VecDeque<(u8, Vec<u8>)>,
    pending: VecDeque<Vec<u8>>,
    deadline: Option<Instant>,
    retries: u32,
    peer_choked: bool,
}

/// A circuit the peer disconnected lately: kept a while so a repeated
/// disconnect request, after our acknowledgement was lost, is answered with
/// the peer's own circuit numbers, not ours (F69).
#[derive(Debug)]
struct Gone {
    remote: Address,
    index: u8,
    id: u8,
    their_index: u8,
    their_id: u8,
    neighbor: Address,
    until: Instant,
}

#[derive(Debug)]
pub struct Node {
    pub call: Address,
    pub alias: String,
    params: Params,
    table: BTreeMap<Address, Destination>,
    circuits: HashMap<u8, Circ>,
    next_id: u8,
    gone: Vec<Gone>,
}

impl Node {
    pub fn new(call: Address, alias: &str, params: Params) -> Self {
        Self {
            call,
            alias: alias.to_ascii_uppercase(),
            params,
            table: BTreeMap::new(),
            circuits: HashMap::new(),
            next_id: 1,
            gone: Vec::new(),
        }
    }

    pub fn table(&self) -> &BTreeMap<Address, Destination> {
        &self.table
    }

    /// Adds a neighbor as a destination with the port quality, so circuits to it
    /// work before its first broadcast arrives.
    pub fn add_neighbor(&mut self, neighbor: &Address, alias: &str) {
        let q = self.params.port_quality;
        let obs = self.params.obsolescence;
        self.update(neighbor.clone(), alias, neighbor.clone(), q, obs);
    }

    fn update(
        &mut self,
        dest: Address,
        alias: &str,
        neighbor: Address,
        quality: u8,
        obsolescence: u8,
    ) {
        let d = self.table.entry(dest).or_default();
        if !alias.is_empty() {
            d.alias = alias.to_string();
        }
        match d.routes.iter_mut().find(|r| r.neighbor == neighbor) {
            Some(r) => {
                r.quality = quality;
                r.obsolescence = obsolescence;
            }
            None => d.routes.push(Route { neighbor, quality, obsolescence }),
        }
        d.routes.sort_by_key(|r| std::cmp::Reverse(r.quality));
        d.routes.truncate(3);
    }

    /// Learns routes from a neighbor's NODES broadcast.
    pub fn receive_nodes(&mut self, neighbor: &Address, nodes: &Nodes) {
        let (pq, minq, obs) = (
            u32::from(self.params.port_quality),
            self.params.min_quality,
            self.params.obsolescence,
        );
        self.update(neighbor.clone(), &nodes.alias, neighbor.clone(), pq as u8, obs);
        for e in &nodes.entries {
            // Not ourselves, and not routes the neighbor learned through us.
            if e.dest == self.call || e.neighbor == self.call || e.dest == *neighbor {
                continue;
            }
            let q = ((u32::from(e.quality) * pq + 128) / 256) as u8;
            if q < minq {
                // Advertised, but too poor to use: this neighbor's route to
                // it goes now, rather than staying best until it ages out
                // (F71). A destination the broadcast leaves out keeps its
                // route until then.
                if let Some(d) = self.table.get_mut(&e.dest) {
                    d.routes.retain(|r| r.neighbor != *neighbor);
                }
                continue;
            }
            self.update(e.dest.clone(), &e.alias, neighbor.clone(), q, obs);
        }
        self.table.retain(|_, d| !d.routes.is_empty());
    }

    /// Ages every route by one broadcast interval, dropping those not heard.
    pub fn obsolesce(&mut self) {
        for d in self.table.values_mut() {
            for r in &mut d.routes {
                r.obsolescence = r.obsolescence.saturating_sub(1);
            }
            d.routes.retain(|r| r.obsolescence > 0);
        }
        self.table.retain(|_, d| !d.routes.is_empty());
    }

    /// Our NODES broadcast(s): every destination's best route, at most 11
    /// entries per frame.
    pub fn nodes_broadcast(&self) -> Vec<Vec<u8>> {
        let entries: Vec<NodesEntry> = self
            .table
            .iter()
            .filter_map(|(dest, d)| {
                let best = d.routes.first()?;
                if best.obsolescence < self.params.min_obsolescence_broadcast {
                    return None;
                }
                Some(NodesEntry {
                    dest: dest.clone(),
                    alias: d.alias.clone(),
                    neighbor: best.neighbor.clone(),
                    quality: best.quality,
                })
            })
            .collect();
        if entries.is_empty() {
            return vec![Nodes { alias: self.alias.clone(), entries: vec![] }.encode()];
        }
        entries
            .chunks(11)
            .map(|c| Nodes { alias: self.alias.clone(), entries: c.to_vec() }.encode())
            .collect()
    }

    /// The neighbor to reach `dest` through.
    pub fn route_to(&self, dest: &Address) -> Option<Address> {
        self.table.get(dest)?.routes.first().map(|r| r.neighbor.clone())
    }

    fn alloc(&mut self) -> Option<(u8, u8)> {
        let index = (0..=255u8).find(|i| !self.circuits.contains_key(i))?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        Some((index, id))
    }

    fn packet(
        &self,
        dest: &Address,
        h: Hdr,
        opcode: Opcode,
        flags: u8,
        payload: Vec<u8>,
    ) -> Vec<u8> {
        let Hdr(index, id, tx, rx) = h;
        Packet {
            origin: self.call.clone(),
            dest: dest.clone(),
            ttl: self.params.ttl,
            index,
            id,
            tx,
            rx,
            opcode,
            flags,
            payload,
        }
        .encode()
    }

    /// Opens a circuit for `user` to `dest`.
    pub fn connect(
        &mut self,
        user: &Address,
        dest: &Address,
        now: Instant,
    ) -> Result<(Circuit, Vec<Out>), &'static str> {
        let neighbor = self.route_to(dest).ok_or("no route to that node")?;
        let (index, id) = self.alloc().ok_or("no free circuits")?;
        let payload = wire::connect_request_payload(self.params.window, user, &self.call);
        let p = self.packet(dest, Hdr(index, id, 0, 0), Opcode::ConnectRequest, 0, payload);
        self.circuits.insert(
            index,
            Circ {
                id,
                their_index: 0,
                their_id: 0,
                remote: dest.clone(),
                neighbor: neighbor.clone(),
                user: user.clone(),
                state: CState::Connecting,
                window: self.params.window,
                vs: 0,
                vr: 0,
                va: 0,
                unacked: VecDeque::new(),
                pending: VecDeque::new(),
                deadline: Some(now + self.params.timeout),
                retries: 0,
                peer_choked: false,
            },
        );
        Ok((index, vec![Out::Send { neighbor, packet: p }]))
    }

    /// Queues data on a circuit and sends what the window allows.
    pub fn send(&mut self, circuit: Circuit, data: &[u8], now: Instant) -> Vec<Out> {
        let max = self.params.max_info.max(1);
        if let Some(c) = self.circuits.get_mut(&circuit) {
            for chunk in data.chunks(max) {
                c.pending.push_back(chunk.to_vec());
            }
        }
        self.pump(circuit, now)
    }

    /// Bytes queued or unacknowledged on a circuit.
    pub fn backlog(&self, circuit: Circuit) -> usize {
        self.circuits.get(&circuit).map_or(0, |c| {
            c.unacked.iter().map(|(_, d)| d.len()).sum::<usize>()
                + c.pending.iter().map(Vec::len).sum::<usize>()
        })
    }

    fn pump(&mut self, circuit: Circuit, now: Instant) -> Vec<Out> {
        let timeout = self.params.timeout;
        let Some(c) = self.circuits.get_mut(&circuit) else { return vec![] };
        // A close whose data is all acknowledged disconnects now, even if the
        // last acknowledgement choked us: choke stops data, not the
        // disconnect (F26).
        if c.state == CState::Closing && c.pending.is_empty() && c.unacked.is_empty() {
            return self.abort(circuit, now);
        }
        if !matches!(c.state, CState::Connected | CState::Closing) {
            return vec![];
        }
        if c.peer_choked {
            // Waiting for the peer to unchoke. With data waiting (or a close),
            // a timer runs, so a lost unchoke can't stall it forever: when it
            // fires, one frame goes as a probe, and the usual retries end the
            // circuit if the peer never takes any (F26, F70).
            if c.state == CState::Closing || !c.pending.is_empty() {
                c.deadline.get_or_insert(now + timeout);
            }
            return vec![];
        }
        let mut sends = Vec::new();
        let (remote, ti, tid) = (c.remote.clone(), c.their_index, c.their_id);
        loop {
            let c = self.circuits.get_mut(&circuit).expect("present");
            if c.vs.wrapping_sub(c.va) >= c.window {
                break;
            }
            let Some(data) = c.pending.pop_front() else { break };
            let (vs, vr) = (c.vs, c.vr);
            c.unacked.push_back((vs, data.clone()));
            c.vs = c.vs.wrapping_add(1);
            c.deadline.get_or_insert(now + timeout);
            let neighbor = c.neighbor.clone();
            let p = self.packet(&remote, Hdr(ti, tid, vs, vr), Opcode::Info, 0, data);
            sends.push(Out::Send { neighbor, packet: p });
        }
        let drained = self.circuits.get(&circuit).is_some_and(|c| {
            c.state == CState::Closing && c.pending.is_empty() && c.unacked.is_empty()
        });
        if drained {
            sends.extend(self.abort(circuit, now));
        }
        sends
    }

    /// Closes a circuit gracefully: what's queued is still sent and
    /// acknowledged (bounded by the usual retries), then it disconnects.
    pub fn close(&mut self, circuit: Circuit, now: Instant) -> Vec<Out> {
        let Some(c) = self.circuits.get_mut(&circuit) else { return vec![] };
        match c.state {
            CState::Connected => {
                c.state = CState::Closing;
                self.pump(circuit, now)
            }
            CState::Closing | CState::Disconnecting => vec![],
            CState::Connecting => self.abort(circuit, now),
        }
    }

    /// Disconnects a circuit at once, dropping anything not yet sent.
    pub fn abort(&mut self, circuit: Circuit, now: Instant) -> Vec<Out> {
        let timeout = self.params.timeout;
        let Some(c) = self.circuits.get_mut(&circuit) else { return vec![] };
        c.state = CState::Disconnecting;
        c.pending.clear();
        c.unacked.clear();
        c.deadline = Some(now + timeout);
        c.retries = 0;
        let (remote, ti, tid, neighbor) =
            (c.remote.clone(), c.their_index, c.their_id, c.neighbor.clone());
        vec![Out::Send {
            neighbor,
            packet: self.packet(&remote, Hdr(ti, tid, 0, 0), Opcode::DisconnectRequest, 0, vec![]),
        }]
    }

    /// Handles a NET/ROM packet from a neighbor.
    /// Whether `p`, which came over the link to `neighbor`, is from the far
    /// end of the open circuit its numbers name. Normally that's its origin.
    /// But a LinBPQ node answers a circuit opened to one of its application
    /// calls (a BBS) from the node itself: the Connect Ack comes from the
    /// call we asked for, everything after it from the node (seen with
    /// LinBPQ 6.0.26.1). So once a circuit is open, a packet with its numbers,
    /// over its own neighbor link, from the node hosting that call is taken
    /// as from the far end, and becomes the circuit's remote. The hosting
    /// node is the neighbor itself, or a call with the same base (Q3DEF-7 for
    /// Q3DEF). Any other node behind that neighbor still isn't (F69).
    fn claim(&mut self, p: &Packet, neighbor: &Address) -> bool {
        let Some(c) = self.circuits.get_mut(&p.index) else { return false };
        if c.id != p.id {
            return false;
        }
        if c.remote == p.origin {
            return true;
        }
        let hosting = p.origin == *neighbor || p.origin.call() == c.remote.call();
        if c.state != CState::Connecting && c.neighbor == *neighbor && hosting {
            c.remote = p.origin.clone();
            return true;
        }
        false
    }

    pub fn receive(&mut self, neighbor: &Address, bytes: &[u8], now: Instant) -> Vec<Out> {
        let Some(p) = Packet::decode(bytes) else { return vec![] };
        if p.dest != self.call {
            return vec![]; // transit routing: Phase III
        }
        if matches!(
            p.opcode,
            Opcode::Info | Opcode::InfoAck | Opcode::DisconnectRequest | Opcode::DisconnectAck
        ) {
            // Takes the remote's node in place of its application call.
            self.claim(&p, neighbor);
        }
        let mut out = Vec::new();
        match p.opcode {
            Opcode::ConnectRequest => {
                let Some((window, user, node)) = wire::parse_connect_request(&p.payload) else {
                    return out;
                };
                // A repeated request for a circuit we already accepted: ack again.
                let existing = self
                    .circuits
                    .iter()
                    .find(|(_, c)| {
                        c.remote == p.origin && c.their_index == p.index && c.their_id == p.id
                    })
                    .map(|(i, c)| (*i, c.id, c.window));
                let (index, id, w, fresh) = match existing {
                    Some((i, id, w)) => (i, id, w, false),
                    None => {
                        let Some((i, id)) = self.alloc() else {
                            let refuse = self.packet(
                                &p.origin,
                                Hdr(p.index, p.id, 0, 0),
                                Opcode::ConnectAck,
                                CHOKE,
                                vec![0],
                            );
                            return vec![Out::Send { neighbor: neighbor.clone(), packet: refuse }];
                        };
                        (i, id, window.min(self.params.window).max(1), true)
                    }
                };
                if fresh {
                    self.circuits.insert(
                        index,
                        Circ {
                            id,
                            their_index: p.index,
                            their_id: p.id,
                            remote: p.origin.clone(),
                            neighbor: neighbor.clone(),
                            user: user.clone(),
                            state: CState::Connected,
                            window: w,
                            vs: 0,
                            vr: 0,
                            va: 0,
                            unacked: VecDeque::new(),
                            pending: VecDeque::new(),
                            deadline: None,
                            retries: 0,
                            peer_choked: false,
                        },
                    );
                }
                let ack = self.packet(
                    &p.origin,
                    Hdr(p.index, p.id, index, id),
                    Opcode::ConnectAck,
                    0,
                    vec![w],
                );
                out.push(Out::Send { neighbor: neighbor.clone(), packet: ack });
                if fresh {
                    out.push(Out::Incoming { circuit: index, user, node });
                }
            }
            Opcode::ConnectAck => {
                let Some(c) = self
                    .circuits
                    .get_mut(&p.index)
                    .filter(|c| c.id == p.id && c.state == CState::Connecting)
                else {
                    return out;
                };
                if p.flags & CHOKE != 0 {
                    self.circuits.remove(&p.index);
                    out.push(Out::Closed { circuit: p.index, reason: "refused" });
                    return out;
                }
                c.their_index = p.tx;
                c.their_id = p.rx;
                c.window = p.payload.first().copied().unwrap_or(1).clamp(1, c.window);
                c.state = CState::Connected;
                c.deadline = None;
                c.retries = 0;
                out.push(Out::Connected { circuit: p.index });
                out.extend(self.pump(p.index, now));
            }
            Opcode::Info | Opcode::InfoAck => {
                let timeout = self.params.timeout;
                let Some(c) = self.circuits.get_mut(&p.index).filter(|c| {
                    c.id == p.id && c.remote == p.origin && c.state != CState::Connecting
                }) else {
                    return out;
                };
                // Acknowledge what the peer has received.
                let outstanding = c.vs.wrapping_sub(c.va);
                if p.rx.wrapping_sub(c.va) <= outstanding && p.rx != c.va {
                    while c.va != p.rx {
                        c.unacked.pop_front();
                        c.va = c.va.wrapping_add(1);
                        c.retries = 0;
                    }
                    // Progress restarts the data timer; an unchanged N(R)
                    // doesn't (F22). While disconnecting the disconnect owns
                    // the timer (F21).
                    if c.state != CState::Disconnecting {
                        c.deadline = if c.unacked.is_empty() { None } else { Some(now + timeout) };
                    }
                }
                c.peer_choked = p.flags & CHOKE != 0;
                let mut resend = Vec::new();
                if p.opcode == Opcode::InfoAck && p.flags & NAK != 0 {
                    resend = c.unacked.iter().cloned().collect::<Vec<_>>();
                }
                let (remote, ti, tid, nb) =
                    (c.remote.clone(), c.their_index, c.their_id, c.neighbor.clone());
                if p.opcode == Opcode::Info {
                    let gap = p.tx != c.vr;
                    if !gap {
                        c.vr = c.vr.wrapping_add(1);
                        out.push(Out::Data { circuit: p.index, data: p.payload.clone() });
                    }
                    let vr = c.vr;
                    let flags = if gap && p.tx.wrapping_sub(vr) < 128 { NAK } else { 0 };
                    out.push(Out::Send {
                        neighbor: nb.clone(),
                        packet: self.packet(
                            &remote,
                            Hdr(ti, tid, 0, vr),
                            Opcode::InfoAck,
                            flags,
                            vec![],
                        ),
                    });
                }
                let vr = self.circuits.get(&p.index).map_or(0, |c| c.vr);
                for (seq, data) in resend {
                    out.push(Out::Send {
                        neighbor: nb.clone(),
                        packet: self.packet(&remote, Hdr(ti, tid, seq, vr), Opcode::Info, 0, data),
                    });
                }
                out.extend(self.pump(p.index, now));
            }
            Opcode::DisconnectRequest => {
                self.gone.retain(|g| g.until > now);
                let linger = self.params.timeout * (self.params.retries + 1);
                if let Some(c) =
                    self.circuits.get(&p.index).filter(|c| c.id == p.id && c.remote == p.origin)
                {
                    let ack = self.packet(
                        &c.remote,
                        Hdr(c.their_index, c.their_id, 0, 0),
                        Opcode::DisconnectAck,
                        0,
                        vec![],
                    );
                    out.push(Out::Send { neighbor: c.neighbor.clone(), packet: ack });
                    self.gone.push(Gone {
                        remote: c.remote.clone(),
                        index: p.index,
                        id: p.id,
                        their_index: c.their_index,
                        their_id: c.their_id,
                        neighbor: c.neighbor.clone(),
                        until: now + linger,
                    });
                    self.circuits.remove(&p.index);
                    out.push(Out::Closed { circuit: p.index, reason: "disconnected by peer" });
                } else if let Some(g) = self
                    .gone
                    .iter()
                    .find(|g| g.remote == p.origin && g.index == p.index && g.id == p.id)
                {
                    // A repeat: our acknowledgement was lost. Answer with the
                    // peer's numbers, as the first time.
                    let ack = self.packet(
                        &g.remote,
                        Hdr(g.their_index, g.their_id, 0, 0),
                        Opcode::DisconnectAck,
                        0,
                        vec![],
                    );
                    out.push(Out::Send { neighbor: g.neighbor.clone(), packet: ack });
                } else {
                    // Unknown circuit: ack anyway so the peer can let go.
                    let ack = self.packet(
                        &p.origin,
                        Hdr(p.index, p.id, 0, 0),
                        Opcode::DisconnectAck,
                        0,
                        vec![],
                    );
                    out.push(Out::Send { neighbor: neighbor.clone(), packet: ack });
                }
            }
            Opcode::DisconnectAck => {
                // Only for a circuit we're disconnecting, from its remote: an
                // acknowledgement with stray numbers mustn't close another
                // circuit (F69).
                if self.circuits.get(&p.index).is_some_and(|c| {
                    c.id == p.id && c.remote == p.origin && c.state == CState::Disconnecting
                }) {
                    self.circuits.remove(&p.index);
                    out.push(Out::Closed { circuit: p.index, reason: "disconnected" });
                }
            }
        }
        out
    }

    /// The earliest timer, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.circuits.values().filter_map(|c| c.deadline).min()
    }

    /// Runs timers: retransmits, or gives up after `retries`.
    pub fn tick(&mut self, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        let mut probe = Vec::new();
        let due: Vec<u8> = self
            .circuits
            .iter()
            .filter(|(_, c)| c.deadline.is_some_and(|d| now >= d))
            .map(|(i, _)| *i)
            .collect();
        for index in due {
            let (retries_max, timeout, window) =
                (self.params.retries, self.params.timeout, self.params.window);
            let Some(c) = self.circuits.get_mut(&index) else { continue };
            c.retries += 1;
            if c.retries > retries_max {
                self.circuits.remove(&index);
                out.push(Out::Closed { circuit: index, reason: "timed out" });
                continue;
            }
            c.deadline = Some(now + timeout);
            let (remote, nb, ti, tid, id, user, state, vr) = (
                c.remote.clone(),
                c.neighbor.clone(),
                c.their_index,
                c.their_id,
                c.id,
                c.user.clone(),
                c.state,
                c.vr,
            );
            let unacked: Vec<(u8, Vec<u8>)> = c.unacked.iter().cloned().collect();
            // Choked with data waiting and nothing out: the unchoke may have
            // been lost, so try one frame (F70).
            if matches!(state, CState::Connected | CState::Closing)
                && c.peer_choked
                && c.unacked.is_empty()
                && !c.pending.is_empty()
            {
                c.peer_choked = false;
                probe.push(index);
            }
            match state {
                CState::Connecting => {
                    let payload = wire::connect_request_payload(window, &user, &self.call);
                    out.push(Out::Send {
                        neighbor: nb,
                        packet: self.packet(
                            &remote,
                            Hdr(index, id, 0, 0),
                            Opcode::ConnectRequest,
                            0,
                            payload,
                        ),
                    });
                }
                CState::Disconnecting => {
                    out.push(Out::Send {
                        neighbor: nb,
                        packet: self.packet(
                            &remote,
                            Hdr(ti, tid, 0, 0),
                            Opcode::DisconnectRequest,
                            0,
                            vec![],
                        ),
                    });
                }
                CState::Connected | CState::Closing => {
                    for (seq, data) in unacked {
                        out.push(Out::Send {
                            neighbor: nb.clone(),
                            packet: self.packet(
                                &remote,
                                Hdr(ti, tid, seq, vr),
                                Opcode::Info,
                                0,
                                data,
                            ),
                        });
                    }
                }
            }
        }
        for index in probe {
            out.extend(self.pump_one(index, now));
        }
        out
    }

    /// Sends one waiting frame on a circuit, whatever its window: the probe
    /// after a choke that lasted a timeout.
    fn pump_one(&mut self, circuit: Circuit, now: Instant) -> Vec<Out> {
        let timeout = self.params.timeout;
        let Some(c) = self.circuits.get_mut(&circuit) else { return vec![] };
        let Some(data) = c.pending.pop_front() else { return vec![] };
        let (vs, vr) = (c.vs, c.vr);
        c.unacked.push_back((vs, data.clone()));
        c.vs = c.vs.wrapping_add(1);
        c.deadline = Some(now + timeout);
        let (remote, ti, tid, neighbor) =
            (c.remote.clone(), c.their_index, c.their_id, c.neighbor.clone());
        let p = self.packet(&remote, Hdr(ti, tid, vs, vr), Opcode::Info, 0, data);
        vec![Out::Send { neighbor, packet: p }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    fn pair() -> (Node, Node) {
        let p = Params { max_info: 8, window: 2, ..Default::default() };
        let mut x = Node::new(a("Q1ABC-7"), "QABC", p);
        let mut y = Node::new(a("Q2XYZ-7"), "QXYZ", p);
        x.add_neighbor(&y.call.clone(), "QXYZ");
        y.add_neighbor(&x.call.clone(), "QABC");
        (x, y)
    }

    /// Shuttles packets until quiet; returns (data at x, data at y, other events).
    fn run(
        x: &mut Node,
        y: &mut Node,
        first: Vec<Out>,
        from_x: bool,
        now: Instant,
        drop: &mut dyn FnMut(&[u8]) -> bool,
    ) -> (Vec<u8>, Vec<u8>, Vec<Out>) {
        let mut q: VecDeque<(bool, Vec<u8>)> = VecDeque::new();
        let (mut dx, mut dy, mut ev) = (Vec::new(), Vec::new(), Vec::new());
        let mut absorb = |outs: Vec<Out>, at_x: bool, q: &mut VecDeque<(bool, Vec<u8>)>| {
            for o in outs {
                match o {
                    Out::Send { packet, .. } => q.push_back((at_x, packet)),
                    Out::Data { data, .. } => {
                        if at_x {
                            dx.extend(data)
                        } else {
                            dy.extend(data)
                        }
                    }
                    other => ev.push(other),
                }
            }
        };
        absorb(first, from_x, &mut q);
        let mut n = 0;
        while let Some((sent_by_x, pkt)) = q.pop_front() {
            n += 1;
            assert!(n < 1000);
            if drop(&pkt) {
                continue;
            }
            if sent_by_x {
                let from = x.call.clone();
                let outs = y.receive(&from, &pkt, now);
                absorb(outs, false, &mut q);
            } else {
                let from = y.call.clone();
                let outs = x.receive(&from, &pkt, now);
                absorb(outs, true, &mut q);
            }
        }
        (dx, dy, ev)
    }

    #[test]
    fn circuit_connect_transfer_close() {
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        let (_, _, ev) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        assert!(ev.contains(&Out::Connected { circuit: c }));
        let incoming = ev.iter().find_map(|e| match e {
            Out::Incoming { circuit, user, node } => Some((*circuit, user.clone(), node.clone())),
            _ => None,
        });
        let (yc, user, node) = incoming.expect("incoming at y");
        assert_eq!((user, node), (a("Q3DEF"), a("Q1ABC-7")));

        let outs = x.send(c, b"a long line that needs several packets\r", now);
        let (_, at_y, _) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        assert_eq!(at_y, b"a long line that needs several packets\r");
        let outs = y.send(yc, b"reply\r", now);
        let (at_x, _, _) = run(&mut x, &mut y, outs, false, now, &mut |_| false);
        assert_eq!(at_x, b"reply\r");
        assert_eq!(x.backlog(c), 0);

        let outs = x.close(c, now);
        let (_, _, ev) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        assert!(ev.iter().any(|e| matches!(e, Out::Closed { circuit, .. } if *circuit == c)));
        assert!(ev.iter().any(|e| matches!(e, Out::Closed { circuit, .. } if *circuit == yc)));
    }

    #[test]
    fn lost_info_is_retransmitted() {
        let (mut x, mut y) = pair();
        let mut now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        run(&mut x, &mut y, outs, true, now, &mut |_| false);
        // Drop the first Info packet once.
        let mut dropped = false;
        let outs = x.send(c, b"0123456789abcdef", now);
        let (_, at_y, _) = run(&mut x, &mut y, outs, true, now, &mut |p| {
            let info = Packet::decode(p).is_some_and(|p| p.opcode == Opcode::Info && p.tx == 0);
            let hit = info && !dropped;
            dropped |= hit;
            hit
        });
        // The second packet arrived out of order and was NAKed; whatever got
        // through is in order.
        assert!(b"0123456789abcdef".starts_with(&at_y));
        now += Duration::from_secs(31);
        let outs = x.tick(now);
        let (_, rest, _) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let mut all = at_y;
        all.extend(rest);
        assert_eq!(all, b"0123456789abcdef");
        assert_eq!(x.backlog(c), 0);
    }

    #[test]
    fn node_table_quality_and_obsolescence() {
        let mut x = Node::new(a("Q1ABC-7"), "QABC", Params::default());
        let nodes = Nodes {
            alias: "QXYZ".into(),
            entries: vec![
                NodesEntry {
                    dest: a("Q3DEF-7"),
                    alias: "QDEF".into(),
                    neighbor: a("Q2XYZ-7"),
                    quality: 255,
                },
                // Too weak after scaling: 192 * 203 / 256 = 152 < 160.
                NodesEntry {
                    dest: a("Q4GHI-7"),
                    alias: "QGHI".into(),
                    neighbor: a("Q2XYZ-7"),
                    quality: 192,
                },
                // Learned through us: ignored.
                NodesEntry {
                    dest: a("Q5JKL-7"),
                    alias: "QJKL".into(),
                    neighbor: a("Q1ABC-7"),
                    quality: 255,
                },
            ],
        };
        x.receive_nodes(&a("Q2XYZ-7"), &nodes);
        let t = x.table();
        assert_eq!(t[&a("Q2XYZ-7")].routes[0].quality, 203, "the neighbor at port quality");
        assert_eq!(t[&a("Q3DEF-7")].routes[0].quality, ((255 * 203 + 128) / 256) as u8);
        assert!(!t.contains_key(&a("Q4GHI-7")), "below minimum quality");
        assert!(!t.contains_key(&a("Q5JKL-7")), "split horizon");
        assert_eq!(x.route_to(&a("Q3DEF-7")), Some(a("Q2XYZ-7")));
        let b = x.nodes_broadcast();
        assert_eq!(Nodes::decode(&b[0]).unwrap().entries.len(), 2);
        for _ in 0..6 {
            x.obsolesce();
        }
        assert!(x.table().is_empty(), "unrefreshed routes age out");
    }

    #[test]
    fn connect_times_out_without_an_answer() {
        let (mut x, _) = pair();
        let mut now = Instant::now();
        let (c, _) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        let mut last = Vec::new();
        for _ in 0..6 {
            now += Duration::from_secs(31);
            last = x.tick(now);
        }
        assert_eq!(last, vec![Out::Closed { circuit: c, reason: "timed out" }]);
        assert!(x.connect(&a("Q3DEF"), &a("Q9ZZZ-7"), now).is_err(), "no route");
    }

    #[test]
    fn review_ack_during_close() {
        // F21. Adapted: with a graceful close, the disconnect request goes out
        // once the last data is acknowledged, not from close() itself. Every
        // disconnect request is lost here; the late data acknowledgement must
        // not cancel the retry timer, and the slot must be reclaimed at last.
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let mut first = x.send(c, b"last", now);
        first.extend(x.close(c, now));
        let mut lose_disc =
            |b: &[u8]| Packet::decode(b).is_some_and(|p| p.opcode == Opcode::DisconnectRequest);
        run(&mut x, &mut y, first, true, now, &mut lose_disc);
        assert!(x.next_deadline().is_some(), "lost disconnect has no retry timer");
        let mut closed = false;
        while let Some(d) = x.next_deadline() {
            closed |= x.tick(d).iter().any(|o| matches!(o, Out::Closed { .. }));
        }
        assert!(closed && x.backlog(c) == 0, "the slot is reclaimed after the retries");
    }

    #[test]
    fn review_ack_progress() {
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        let (_, _, ev) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let d = ev
            .iter()
            .find_map(|e| if let Out::Incoming { circuit, .. } = e { Some(*circuit) } else { None })
            .unwrap();
        let _lost = x.send(c, b"lost", now);
        let later = now + Duration::from_secs(20);
        let opposite = y.send(d, b"hi", later);
        run(&mut x, &mut y, opposite, false, later, &mut |_| false);
        assert!(!x.tick(now + Duration::from_secs(31)).is_empty(), "no retransmit at 31s");
    }

    /// F26: the last acknowledgement of a closing circuit carries CHOKE. The
    /// circuit must still disconnect, not wait for an unchoke that may never
    /// come.
    #[test]
    fn a_choked_final_ack_still_closes() {
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let sent = x.send(c, b"last", now);
        x.close(c, now);
        // Deliver the data, then answer for y with a choked acknowledgement.
        let Out::Send { packet, .. } = &sent[0] else { panic!("{sent:?}") };
        let info = Packet::decode(packet).unwrap();
        let ack = Packet {
            origin: info.dest.clone(),
            dest: info.origin.clone(),
            ttl: 7,
            index: info.index,
            id: info.id,
            tx: 0,
            rx: info.tx.wrapping_add(1),
            opcode: Opcode::InfoAck,
            flags: CHOKE,
            payload: vec![],
        };
        // The index/id the ack must carry are x's own circuit numbers.
        let ack = Packet { index: c, id: x.circuits[&c].id, ..ack };
        let outs = x.receive(&a("Q2XYZ-7"), &ack.encode(), now);
        let disc = outs.iter().any(|o| {
            matches!(o, Out::Send { packet, .. }
            if Packet::decode(packet).is_some_and(|p| p.opcode == Opcode::DisconnectRequest))
        });
        assert!(disc, "disconnects despite the choke: {outs:?}");
        assert!(x.next_deadline().is_some(), "and retries it");
        let _ = &mut y;
    }

    /// F22 across the sequence wrap: sequence numbers near 255 wrap to 0, and
    /// an unchanged N(R) still doesn't postpone retransmission; data delivered
    /// across the wrap arrives whole and in order.
    #[test]
    fn sequence_numbers_wrap() {
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        let (_, _, ev) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let d = ev
            .iter()
            .find_map(|e| if let Out::Incoming { circuit, .. } = e { Some(*circuit) } else { None })
            .unwrap();
        // Both ends just before the wrap.
        let xc = x.circuits.get_mut(&c).unwrap();
        (xc.vs, xc.va) = (254, 254);
        y.circuits.get_mut(&d).unwrap().vr = 254;
        let payload: Vec<u8> = (0..40u8).collect();
        let outs = x.send(c, &payload, now);
        let (_, got, _) = run(&mut x, &mut y, outs, true, now, &mut |_| false);
        assert_eq!(got, payload, "whole and in order across the wrap");
        assert!(x.circuits[&c].vs < 254, "it wrapped");

        // Lose one packet; reverse traffic with the old N(R) keeps arriving.
        let lost = x.send(c, b"lost", now);
        assert!(!lost.is_empty());
        for s in [10u64, 20, 25] {
            let t = now + Duration::from_secs(s);
            let reverse = y.send(d, b"hi", t);
            run(&mut x, &mut y, reverse, false, t, &mut |_| false);
        }
        assert!(!x.tick(now + Duration::from_secs(31)).is_empty(), "retransmitted on time");
    }

    /// Connects `x` to `to` (`y` answers), returning x's circuit number.
    fn open(x: &mut Node, y: &mut Node, user: &str, now: Instant) -> Circuit {
        let (c, outs) = x.connect(&a(user), &y.call.clone(), now).unwrap();
        run(x, y, outs, true, now, &mut |_| false);
        assert!(x.circuits[&c].state == CState::Connected);
        c
    }

    /// A circuit to a BBS application call on a LinBPQ node (seen with
    /// LinBPQ 6.0.26.1): the Connect Ack comes from the application call we
    /// asked for (Q3DEF), everything after it from the node (Q3DEF-7). Same
    /// circuit numbers, same neighbor: it's the same circuit.
    #[test]
    fn a_circuit_answered_from_the_node_behind_an_application_call() {
        let now = Instant::now();
        let mut x = Node::new(a("Q1ABC-7"), "QABC", Params::default());
        let node = a("Q3DEF-7");
        x.add_neighbor(&node, "QDEF");
        let entry = |dest: &str, alias: &str| NodesEntry {
            dest: a(dest),
            alias: alias.into(),
            neighbor: a("Q3DEF-7"),
            quality: 255,
        };
        x.receive_nodes(
            &node,
            &Nodes { alias: "QDEF".into(), entries: vec![entry("Q3DEF", "QDEFBB")] },
        );
        let (c, outs) = x.connect(&a("Q1ABC"), &a("Q3DEF"), now).unwrap();
        let req = first_packet(&outs);
        let from = |origin: &str, op, tx, rx, payload: &[u8]| {
            Packet {
                origin: a(origin),
                dest: a("Q1ABC-7"),
                ttl: 25,
                index: req.index,
                id: req.id,
                tx,
                rx,
                opcode: op,
                flags: 0,
                payload: payload.to_vec(),
            }
            .encode()
        };
        let outs = x.receive(&node, &from("Q3DEF", Opcode::ConnectAck, 0, 11, &[4]), now);
        assert!(outs.contains(&Out::Connected { circuit: c }));
        let outs = x.receive(
            &node,
            &from("Q3DEF-7", Opcode::Info, 0, 0, b"[BPQ-6.0.26.1-B2FWIHJM$]\r"),
            now,
        );
        assert!(
            outs.contains(&Out::Data { circuit: c, data: b"[BPQ-6.0.26.1-B2FWIHJM$]\r".to_vec() }),
            "the node's data reaches the circuit: {outs:?}"
        );
        // Our answers go to the node now, and its disconnect closes the circuit.
        let ack = first_packet(&outs);
        assert_eq!((ack.dest, ack.index, ack.id), (node.clone(), 0, 11));
        let outs = x.receive(&node, &from("Q3DEF-7", Opcode::DisconnectRequest, 0, 0, &[]), now);
        assert!(outs.iter().any(|o| matches!(o, Out::Closed { circuit, .. } if *circuit == c)));
        // Another node's packet with the same numbers, from elsewhere, isn't ours.
        let (c2, outs) = x.connect(&a("Q1ABC"), &a("Q3DEF"), now).unwrap();
        let req = first_packet(&outs);
        x.receive(
            &node,
            &Packet {
                index: req.index,
                id: req.id,
                ..Packet::decode(&from("Q3DEF", Opcode::ConnectAck, 0, 12, &[4])).unwrap()
            }
            .encode(),
            now,
        );
        let stranger = a("Q5JKL-7");
        let outs = x.receive(
            &stranger,
            &Packet {
                index: req.index,
                id: req.id,
                ..Packet::decode(&from("Q5JKL-7", Opcode::Info, 0, 0, b"x")).unwrap()
            }
            .encode(),
            now,
        );
        assert!(!outs.iter().any(|o| matches!(o, Out::Data { circuit, .. } if *circuit == c2)));
    }

    /// The packet in `outs` (the first Send).
    fn first_packet(outs: &[Out]) -> Packet {
        outs.iter()
            .find_map(
                |o| {
                    if let Out::Send { packet, .. } = o { Packet::decode(packet) } else { None }
                },
            )
            .unwrap()
    }

    /// F69: a lost disconnect acknowledgement and the retry. Y answers the
    /// repeat with X's numbers, X closes the right circuit, and another
    /// circuit with the same numbers at Y (to Z) is untouched.
    #[test]
    fn a_retried_disconnect_closes_only_its_circuit() {
        let now = Instant::now();
        let mut x = Node::new(a("Q1ABC-7"), "A", Params::default());
        let mut y = Node::new(a("Q2XYZ-7"), "B", Params::default());
        let mut z = Node::new(a("Q5JKL-7"), "C", Params::default());
        let (xc, yc) = (x.call.clone(), y.call.clone());
        x.add_neighbor(&yc, "B");
        y.add_neighbor(&xc, "A");
        x.add_neighbor(&z.call, "C");
        z.add_neighbor(&x.call, "A");
        let to_z = open(&mut x, &mut z, "Q3DEF", now);
        let to_y = open(&mut x, &mut y, "Q4GHI", now);
        assert_ne!(to_z, to_y);
        let disc = x.close(to_y, now);
        let first = y.receive(&x.call, &first_packet(&disc).encode(), now);
        assert!(first.iter().any(|o| matches!(o, Out::Closed { .. })));
        // That acknowledgement is lost; X tries again.
        let retry = x.tick(x.next_deadline().unwrap());
        let again = y.receive(&x.call, &first_packet(&retry).encode(), now);
        let ack = first_packet(&again);
        assert_eq!((ack.index, ack.id), (to_y, x.circuits[&to_y].id), "X's numbers, not Y's");
        let got = x.receive(&y.call, &ack.encode(), now);
        assert!(
            got.iter().any(|o| matches!(o, Out::Closed { circuit, .. } if *circuit == to_y)),
            "{got:?}"
        );
        assert!(x.circuits.contains_key(&to_z), "the circuit to Z is still open");
        // And it still carries data.
        let outs = x.send(to_z, b"still here", now);
        let (_, got, _) = run(&mut x, &mut z, outs, true, now, &mut |_| false);
        assert_eq!(got, b"still here");
    }

    /// F69: a disconnect acknowledgement from the wrong node, or for a
    /// circuit that isn't disconnecting, changes nothing.
    #[test]
    fn a_stray_disconnect_ack_is_ignored() {
        let now = Instant::now();
        let (mut x, mut y) = pair();
        let c = open(&mut x, &mut y, "Q3DEF", now);
        let id = x.circuits[&c].id;
        let xcall = x.call.clone();
        let stray = |origin: &str| Packet {
            origin: a(origin),
            dest: xcall.clone(),
            ttl: 7,
            index: c,
            id,
            tx: 0,
            rx: 0,
            opcode: Opcode::DisconnectAck,
            flags: 0,
            payload: vec![],
        };
        assert!(
            x.receive(&y.call, &stray("Q2XYZ-7").encode(), now).is_empty(),
            "not disconnecting"
        );
        x.close(c, now);
        assert!(x.receive(&y.call, &stray("Q5JKL-7").encode(), now).is_empty(), "not its remote");
        assert!(x.circuits.contains_key(&c));
    }

    /// F70: choked with data waiting, a circuit keeps a timer. When it fires
    /// one frame goes as a probe; if the peer takes it, the rest follows; if
    /// the peer never answers, the retries end the circuit.
    #[test]
    fn a_lost_unchoke_doesnt_stall_forever() {
        let now = Instant::now();
        let (mut x, mut y) = pair();
        let c = open(&mut x, &mut y, "Q3DEF", now);
        let sent = x.send(c, b"first", now);
        let info = first_packet(&sent);
        let mut ack = first_packet(&y.receive(&x.call, &info.encode(), now));
        ack.flags |= CHOKE;
        x.receive(&y.call, &ack.encode(), now);
        assert!(x.send(c, b"more", now).is_empty(), "choked: nothing sent");
        let due = x.next_deadline().expect("a timer while data waits");
        let probe = x.tick(due);
        assert_eq!(first_packet(&probe).payload, b"more", "one frame as a probe");
        let (_, got, _) = run(&mut x, &mut y, probe, true, due, &mut |_| false);
        assert_eq!(got, b"more", "the peer took it");
        assert_eq!(x.backlog(c), 0);

        // Choked again, and the peer is gone for good.
        let sent = x.send(c, b"x", due);
        let mut ack = first_packet(&y.receive(&x.call, &first_packet(&sent).encode(), due));
        ack.flags |= CHOKE;
        x.receive(&y.call, &ack.encode(), due);
        x.send(c, b"never", due);
        let mut t = due;
        let mut closed = false;
        for _ in 0..20 {
            let Some(d) = x.next_deadline() else { break };
            t = d.max(t);
            if x.tick(t).iter().any(|o| matches!(o, Out::Closed { reason: "timed out", .. })) {
                closed = true;
                break;
            }
        }
        assert!(closed, "the retries end it");
    }

    /// F71: a neighbor's advertisement below the minimum quality drops its
    /// route, and the backup becomes the route and the one advertised.
    #[test]
    fn a_route_below_minimum_quality_gives_way() {
        let mut x = Node::new(a("Q1ABC-7"), "A", Params::default());
        let (d, primary, backup) = (a("Q3DEF-7"), a("Q2XYZ-7"), a("Q4GHI-7"));
        let advertise = |x: &mut Node, via: &Address, quality: u8| {
            x.receive_nodes(
                via,
                &Nodes {
                    alias: "VIA".into(),
                    entries: vec![NodesEntry {
                        dest: d.clone(),
                        alias: "DEST".into(),
                        neighbor: d.clone(),
                        quality,
                    }],
                },
            )
        };
        advertise(&mut x, &primary, 255);
        advertise(&mut x, &backup, 240);
        assert_eq!(x.route_to(&d), Some(primary.clone()));
        advertise(&mut x, &primary, 100);
        assert_eq!(x.route_to(&d), Some(backup.clone()));
        let ours = Nodes::decode(&x.nodes_broadcast()[0]).unwrap();
        let entry = ours.entries.iter().find(|e| e.dest == d).unwrap();
        assert_eq!(entry.neighbor, backup, "the backup is advertised");
        // A broadcast that leaves the destination out doesn't drop the route.
        x.receive_nodes(&backup, &Nodes { alias: "VIA".into(), entries: vec![] });
        assert_eq!(x.route_to(&d), Some(backup));
    }

    #[test]
    fn review_drain_on_close() {
        let (mut x, mut y) = pair();
        let now = Instant::now();
        let (c, outs) = x.connect(&a("Q3DEF"), &a("Q2XYZ-7"), now).unwrap();
        run(&mut x, &mut y, outs, true, now, &mut |_| false);
        let payload = b"0123456789abcdef-last";
        let mut events = x.send(c, payload, now);
        events.extend(x.close(c, now));
        let (_, received, _) = run(&mut x, &mut y, events, true, now, &mut |_| false);
        assert_eq!(received, payload);
    }
}
