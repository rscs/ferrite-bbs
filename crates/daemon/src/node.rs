//! The NET/ROM node: AXIP/AXUDP ports, an AX.25 link per neighbor, and the
//! NET/ROM state machine, driven by one task.
//!
//! Incoming circuits become mailbox sessions identified by their link-layer
//! callsign. A partner that then sends its SID is handed to the forwarder,
//! exactly as over telnet. Outgoing circuits (`connect = "netrom CALL-n"` in
//! routes.toml) are opened by the forwarding scheduler through [`NodeHandle`].

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ferrite_ax25::{
    Address, Control, Event, Frame, Link, PID_NETROM, Params as LinkParams, State, Unnumbered,
};
use ferrite_axip::{Received, Transport};
use ferrite_config::{Axip, AxipKind, NetRom};
use ferrite_fwd::Forwarder;
use ferrite_mailbox::{Context, Ended, Identity, Terminal};
use ferrite_netrom::{Node, Nodes, Out, Params as NodeParams};
use tokio::sync::{mpsc, oneshot, watch};

enum Cmd {
    Connect {
        user: Address,
        dest: Address,
        reply: oneshot::Sender<Result<CircuitTerminal, String>>,
    },
    /// From a terminal: `epoch` says which use of the circuit slot it belongs
    /// to, so a late command from an ended session can't reach a new circuit
    /// that has the same number (F76).
    Send {
        circuit: u8,
        epoch: u64,
        data: Vec<u8>,
    },
    Close {
        circuit: u8,
        epoch: u64,
    },
}

/// A handle for opening circuits.
#[derive(Debug, Clone)]
pub struct NodeHandle {
    cmd: mpsc::Sender<Cmd>,
    pub call: Address,
}

impl NodeHandle {
    /// Opens a circuit from `user` to the node `dest`, waiting up to two
    /// minutes for it to connect.
    pub async fn connect(&self, user: Address, dest: Address) -> io::Result<CircuitTerminal> {
        let (reply, wait) = oneshot::channel();
        self.cmd
            .send(Cmd::Connect { user, dest, reply })
            .await
            .map_err(|_| io::Error::other("node stopped"))?;
        match tokio::time::timeout(Duration::from_secs(120), wait).await {
            Ok(Ok(Ok(t))) => Ok(t),
            Ok(Ok(Err(e))) => Err(io::Error::other(e)),
            _ => Err(io::Error::new(io::ErrorKind::TimedOut, "circuit didn't connect")),
        }
    }
}

/// A NET/ROM circuit as a mailbox terminal. Packet radio text uses CR line
/// endings; CR, LF, and CR LF all end a line on input.
#[derive(Debug)]
pub struct CircuitTerminal {
    circuit: u8,
    /// Which use of the circuit slot this is.
    epoch: u64,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cmd: mpsc::Sender<Cmd>,
    buf: Vec<u8>,
    /// The last line ended in a CR at the end of what had arrived: an LF
    /// that starts the next packet belongs to it (F72).
    after_cr: bool,
    peer: String,
    /// Bytes received for all circuits and not yet read: shared with the
    /// driver, which sets the links busy when it grows too large.
    queued: Arc<AtomicUsize>,
}

impl CircuitTerminal {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let data = self.rx.recv().await?;
        self.queued.fetch_sub(data.len(), Ordering::Relaxed);
        Some(data)
    }
}

impl CircuitTerminal {
    async fn send(&self, data: Vec<u8>) -> io::Result<()> {
        self.cmd
            .send(Cmd::Send { circuit: self.circuit, epoch: self.epoch, data })
            .await
            .map_err(|_| io::Error::other("node stopped"))
    }
}

impl Drop for CircuitTerminal {
    fn drop(&mut self) {
        while let Ok(data) = self.rx.try_recv() {
            self.queued.fetch_sub(data.len(), Ordering::Relaxed);
        }
        // The close goes behind this terminal's last writes, even when the
        // queue is full: it waits its turn rather than being dropped (F73).
        // (The driver also closes a circuit whose terminal has gone.)
        let close = Cmd::Close { circuit: self.circuit, epoch: self.epoch };
        match self.cmd.try_send(close) {
            Err(mpsc::error::TrySendError::Full(close)) => {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let cmd = self.cmd.clone();
                    rt.spawn(async move {
                        let _ = cmd.send(close).await;
                    });
                }
            }
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

impl Terminal for CircuitTerminal {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|b| match String::from_utf8(b) {
            Ok(s) => s,
            Err(e) => e.into_bytes().iter().map(|&c| char::from(c)).collect(),
        }))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            // The LF of a CR LF split across packets ends nothing.
            if self.after_cr && !self.buf.is_empty() {
                self.after_cr = false;
                if self.buf[0] == b'\n' {
                    self.buf.remove(0);
                }
            }
            if let Some(i) = self.buf.iter().position(|&b| b == b'\r' || b == b'\n') {
                let line = self.buf[..i].to_vec();
                let mut end = i + 1;
                if self.buf[i] == b'\r' {
                    match self.buf.get(end) {
                        Some(b'\n') => end += 1,
                        // A CR that ends what has arrived: answer now (a bare
                        // CR ends a line), and drop an LF if one comes next.
                        None => self.after_cr = true,
                        Some(_) => {}
                    }
                }
                self.buf.drain(..end);
                return Ok(Some(line));
            }
            match self.recv().await {
                Some(data) => self.buf.extend(data),
                None => return Ok((!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf))),
            }
        }
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.send(text.replace('\n', "\r").into_bytes()).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                out.push(b'\r');
                i += 2;
            } else {
                out.push(if bytes[i] == b'\n' { b'\r' } else { bytes[i] });
                i += 1;
            }
        }
        self.send(out).await
    }

    fn binary(&self) -> bool {
        true
    }

    /// No paging by default over the air: each pause costs a round trip.
    fn default_page_lines(&self) -> u16 {
        0
    }

    async fn read_bytes(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        // Binary data is taken exactly, an LF after the last line included.
        self.after_cr = false;
        while self.buf.len() < n {
            match self.recv().await {
                Some(data) => self.buf.extend(data),
                None => return Ok(None),
            }
        }
        Ok(Some(self.buf.drain(..n).collect()))
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send(bytes.to_vec()).await
    }

    fn peer(&self) -> String {
        self.peer.clone()
    }
}

struct Driver {
    node: Node,
    neighbors: Vec<(Address, String)>,
    /// Each port: its socket (shared by the ports on one local address) and
    /// its peer.
    ports: Vec<(Arc<Transport>, SocketAddr)>,
    /// Which port reaches each neighbor.
    port_of: HashMap<Address, usize>,
    links: HashMap<Address, Link>,
    link_params: HashMap<Address, LinkParams>,
    /// Each circuit with a terminal: where its data goes, and the generation
    /// of that terminal (F76).
    circuits: HashMap<u8, (mpsc::UnboundedSender<Vec<u8>>, u64)>,
    next_epoch: u64,
    connecting: HashMap<u8, (oneshot::Sender<Result<CircuitTerminal, String>>, CircuitTerminal)>,
    cmd_tx: mpsc::Sender<Cmd>,
    mailbox: Arc<Context>,
    fwd: Arc<Forwarder>,
    registry: Arc<crate::registry::Registry>,
    port_names: Vec<String>,
    /// When a NODES poll was last answered, to answer at most once a minute.
    poll_answered: Option<tokio::time::Instant>,
    /// Bytes delivered to circuits and not yet read by their sessions.
    queued: Arc<AtomicUsize>,
    /// The links are set busy (RNR) because `queued` passed [`BUSY_HIGH`].
    busy: bool,
}

/// A backstop, not routine flow control (NET/ROM chokes per circuit): when
/// sessions fall this far behind, the links say RNR until they catch up to
/// [`BUSY_LOW`]. RNR stops every circuit on a link at once.
const BUSY_HIGH: usize = 256 * 1024;
const BUSY_LOW: usize = 64 * 1024;

/// Starts the node if `[netrom] call` and at least one `[[axip]]` port are set.
pub async fn start(
    nr: &NetRom,
    ports: &[Axip],
    mailbox: Arc<Context>,
    fwd: Arc<Forwarder>,
    registry: Arc<crate::registry::Registry>,
    stop: watch::Receiver<bool>,
) -> Option<NodeHandle> {
    let call = Address::parse(nr.call.as_deref()?)?;
    if ports.is_empty() {
        tracing::warn!("netrom: a node call is set but there are no [[axip]] ports");
        return None;
    }
    let params = NodeParams {
        port_quality: nr.port_quality,
        min_quality: nr.min_quality,
        window: nr.window.clamp(1, 127),
        ttl: nr.ttl.max(1),
        obsolescence: nr.obsolescence.max(1),
        min_obsolescence_broadcast: nr.min_obsolescence_broadcast,
        timeout: Duration::from_secs(nr.timeout_seconds.max(1)),
        retries: nr.retries.max(1),
        ..Default::default()
    };
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let (frame_tx, frame_rx) = mpsc::channel::<(usize, Frame)>(256);
    let mut driver = Driver {
        node: Node::new(call.clone(), &nr.alias, params),
        neighbors: Vec::new(),
        ports: Vec::new(),
        port_of: HashMap::new(),
        links: HashMap::new(),
        link_params: HashMap::new(),
        circuits: HashMap::new(),
        next_epoch: 1,
        connecting: HashMap::new(),
        cmd_tx: cmd_tx.clone(),
        mailbox,
        fwd,
        registry: registry.clone(),
        port_names: Vec::new(),
        poll_answered: None,
        queued: Arc::new(AtomicUsize::new(0)),
        busy: false,
    };
    // Each port's neighbor, peer, and the local address its socket is on.
    let mut wanted: Vec<(&Axip, Address, Shared, SocketAddr)> = Vec::new();
    for p in ports {
        let Some(neighbor) = Address::parse(&p.neighbor) else {
            tracing::error!(port = %p.name, neighbor = %p.neighbor, "axip: bad neighbor callsign; port skipped");
            continue;
        };
        let (shared, peer) = match where_from(p).await {
            Ok(w) => w,
            Err(e) => {
                tracing::error!(port = %p.name, error = %e, "axip: port failed to open");
                continue;
            }
        };
        // Two ports to one peer on one socket: its frames couldn't be told
        // apart.
        if let Some((other, ..)) = wanted.iter().find(|(_, _, s, q)| *s == shared && *q == peer) {
            tracing::error!(port = %p.name, other = %other.name, %peer, "axip: another port has this peer; port skipped");
            continue;
        }
        wanted.push((p, neighbor, shared, peer));
    }
    // One socket per local address, with all its ports' peers.
    let mut sockets: Vec<(Shared, Arc<Transport>, HashMap<SocketAddr, usize>)> = Vec::new();
    for (_, _, shared, _) in &wanted {
        if sockets.iter().any(|(s, ..)| s == shared) {
            continue;
        }
        let peers: Vec<SocketAddr> =
            wanted.iter().filter(|(_, _, s, _)| s == shared).map(|(.., q)| *q).collect();
        match shared.open(peers).await {
            Ok(t) => sockets.push((shared.clone(), Arc::new(t), HashMap::new())),
            Err(e) => {
                for (p, ..) in wanted.iter().filter(|(_, _, s, _)| s == shared) {
                    tracing::error!(port = %p.name, error = %e, "axip: port failed to open");
                }
            }
        }
    }
    for (p, neighbor, shared, peer) in wanted {
        let Some((_, transport, by_peer)) = sockets.iter_mut().find(|(s, ..)| *s == shared) else {
            continue;
        };
        tracing::info!(port = %p.name, kind = ?p.kind, peer = %p.peer, %neighbor, "axip port open");
        let idx = driver.ports.len();
        by_peer.insert(peer, idx);
        driver.ports.push((transport.clone(), peer));
        driver.port_names.push(p.name.clone());
        driver.port_of.insert(neighbor.clone(), idx);
        driver.link_params.insert(
            neighbor.clone(),
            LinkParams {
                window: p.maxframe.clamp(1, 7),
                paclen: p.paclen.max(32),
                t1: Duration::from_millis(p.t1_ms.max(100)),
                n2: p.retries.max(1),
                t2: Duration::from_millis(p.t2_ms),
                t3: Duration::from_secs(p.t3_s.max(10)),
            },
        );
        let alias = p.neighbor_alias.clone().unwrap_or_default();
        driver.node.add_neighbor(&neighbor, &alias);
        driver.neighbors.push((neighbor, alias));
    }
    // One reader per socket: each frame once, to the port of the peer that
    // sent it.
    for (shared, transport, by_peer) in sockets {
        if by_peer.is_empty() {
            continue;
        }
        let tx = frame_tx.clone();
        tokio::spawn(async move {
            loop {
                match transport.recv().await {
                    Ok(Received::Frame { frame, from }) => {
                        let Some(&idx) = by_peer.get(&shared.peer_key(from)) else { continue };
                        if tx.send((idx, frame)).await.is_err() {
                            return;
                        }
                    }
                    Ok(Received::Dropped { from, why }) => {
                        tracing::debug!(socket = %shared, %from, why, "axip: dropped")
                    }
                    Err(e) => {
                        tracing::warn!(socket = %shared, error = %e, "axip: receive failed");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        });
    }
    if driver.ports.is_empty() {
        return None;
    }
    let every = Duration::from_secs(nr.broadcast_minutes.max(1) * 60);
    let (bc_tx, bc_rx) = mpsc::channel(4);
    registry.set_broadcast(bc_tx);
    tokio::spawn(driver.run(cmd_rx, frame_rx, bc_rx, every, stop));
    Some(NodeHandle { cmd: cmd_tx, call })
}

/// Resolves once `stop` turns true; the borrow guard stays inside, so the
/// driver future stays `Send`.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// The local end of a socket that ports share: raw IP on a source address
/// (or none), or UDP on a bound address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shared {
    Raw(Option<std::net::IpAddr>),
    Udp(SocketAddr),
}

impl Shared {
    async fn open(&self, peers: Vec<SocketAddr>) -> io::Result<Transport> {
        match self {
            Self::Raw(source) => Transport::raw_ip(peers.iter().map(|p| p.ip()).collect(), *source),
            Self::Udp(bind) => Transport::udp(*bind, peers).await,
        }
    }

    /// A sender as the ports are keyed: raw IP has no port numbers.
    fn peer_key(&self, from: SocketAddr) -> SocketAddr {
        match self {
            Self::Raw(_) => SocketAddr::new(from.ip(), 0),
            Self::Udp(_) => from,
        }
    }
}

impl std::fmt::Display for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Raw(Some(ip)) => write!(f, "ip {ip}"),
            Self::Raw(None) => f.write_str("ip (any address)"),
            Self::Udp(bind) => write!(f, "udp {bind}"),
        }
    }
}

/// A port's socket and peer.
async fn where_from(p: &Axip) -> io::Result<(Shared, SocketAddr)> {
    match p.kind {
        AxipKind::Ip => {
            let ip: std::net::IpAddr = p
                .peer
                .parse()
                .map_err(|_| io::Error::other(format!("bad peer address {}", p.peer)))?;
            Ok((Shared::Raw(p.source), SocketAddr::new(ip, 0)))
        }
        AxipKind::Udp => {
            let peer = tokio::net::lookup_host(&p.peer)
                .await?
                .next()
                .ok_or_else(|| io::Error::other("peer didn't resolve"))?;
            let bind = p.bind.unwrap_or_else(|| "0.0.0.0:10093".parse().expect("literal"));
            Ok((Shared::Udp(bind), peer))
        }
    }
}

impl Driver {
    async fn run(
        mut self,
        mut cmds: mpsc::Receiver<Cmd>,
        mut frames: mpsc::Receiver<(usize, Frame)>,
        mut broadcasts: mpsc::Receiver<()>,
        every: Duration,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut broadcast = tokio::time::interval(every);
        loop {
            self.close_abandoned().await;
            self.check_busy().await;
            self.publish_links();
            let deadline = self
                .links
                .values()
                .filter_map(Link::next_deadline)
                .chain(self.node.next_deadline())
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            let deadline = if self.busy {
                deadline.min(Instant::now() + Duration::from_millis(250))
            } else {
                deadline
            };
            tokio::select! {
                Some((port, frame)) = frames.recv() => self.on_frame(port, frame).await,
                Some(cmd) = cmds.recv() => self.on_cmd(cmd).await,
                () = tokio::time::sleep_until(deadline.into()) => {
                    let now = Instant::now();
                    let neighbors: Vec<Address> = self.links.keys().cloned().collect();
                    for n in neighbors {
                        let evs = self.links.get_mut(&n).map(|l| l.tick(now)).unwrap_or_default();
                        self.on_link_events(&n, evs).await;
                    }
                    let outs = self.node.tick(now);
                    self.on_node(outs).await;
                }
                _ = broadcast.tick() => self.broadcast().await,
                Some(()) = broadcasts.recv() => self.broadcast().await,
                () = stopped(&mut stop) => return,
            }
        }
    }

    async fn transmit(&self, neighbor: &Address, frame: &Frame) {
        let Some(&idx) = self.port_of.get(neighbor) else { return };
        let (transport, peer) = &self.ports[idx];
        if let Err(e) = transport.send_to(frame, *peer).await {
            tracing::warn!(%neighbor, error = %e, "axip: send failed");
        }
    }

    /// Reports each link's state for `status`.
    fn publish_links(&self) {
        let links = self
            .neighbors
            .iter()
            .map(|(n, _)| {
                let link = self.links.get(n);
                crate::registry::LinkInfo {
                    port: self
                        .port_of
                        .get(n)
                        .and_then(|i| self.port_names.get(*i))
                        .cloned()
                        .unwrap_or_default(),
                    neighbor: n.to_string(),
                    state: link.map_or("disconnected".into(), |l| {
                        format!("{:?}", l.state()).to_ascii_lowercase()
                    }),
                    backlog: link.map_or(0, Link::backlog),
                    circuits: self.circuits.len(),
                }
            })
            .collect();
        self.registry.set_links(links);
    }

    /// Shows the current table to mailbox users (`NODES`).
    fn publish(&self) {
        let snapshot = self
            .node
            .table()
            .iter()
            .map(|(call, d)| ferrite_mailbox::NodeInfo {
                alias: d.alias.clone(),
                call: call.to_string(),
                routes: d
                    .routes
                    .iter()
                    .map(|r| (r.neighbor.to_string(), r.quality, r.obsolescence))
                    .collect(),
            })
            .collect();
        *self.mailbox.nodes.lock().unwrap_or_else(|e| e.into_inner()) = snapshot;
    }

    async fn broadcast(&mut self) {
        // Keep configured neighbors in the table, then age the rest.
        self.node.obsolesce();
        for (n, alias) in self.neighbors.clone() {
            self.node.add_neighbor(&n, &alias);
        }
        self.publish();
        self.send_nodes().await;
    }

    /// Sends the NODES broadcast to every neighbor, without aging the table.
    async fn send_nodes(&mut self) {
        for info in self.node.nodes_broadcast() {
            let frame = Frame {
                dest: Address::parse("NODES").expect("literal"),
                source: self.node.call.clone(),
                digis: vec![],
                command: true,
                control: Control::U { kind: Unnumbered::Ui, pf: false },
                pid: Some(PID_NETROM),
                info,
            };
            for (n, _) in &self.neighbors {
                self.transmit(n, &frame).await;
            }
        }
    }

    async fn on_frame(&mut self, port: usize, f: Frame) {
        if f.dest.call() == "NODES"
            && f.pid == Some(PID_NETROM)
            && matches!(f.control, Control::U { kind: Unnumbered::Ui, .. })
        {
            if let Some(alias) = ferrite_netrom::nodes_poll(&f.info) {
                // A neighbor asks for our routes now (JNOS does this). Answer
                // only neighbors we're configured for, and at most once a
                // minute, so a misbehaving peer can't make us flood the link.
                let known = self.neighbors.iter().any(|(n, _)| *n == f.source);
                let recent =
                    self.poll_answered.is_some_and(|t| t.elapsed() < Duration::from_secs(60));
                tracing::debug!(from = %f.source, %alias, known, recent, "netrom: NODES poll");
                if known && !recent {
                    self.poll_answered = Some(tokio::time::Instant::now());
                    self.send_nodes().await;
                }
                return;
            }
            if let Some(nodes) = Nodes::decode(&f.info) {
                tracing::debug!(from = %f.source, entries = nodes.entries.len(), "netrom: NODES received");
                self.port_of.entry(f.source.clone()).or_insert(port);
                self.node.receive_nodes(&f.source, &nodes);
                self.publish();
            }
            return;
        }
        if f.dest != self.node.call {
            return;
        }
        let neighbor = f.source.clone();
        self.port_of.entry(neighbor.clone()).or_insert(port);
        let params = self.link_params.get(&neighbor).copied().unwrap_or_default();
        let call = self.node.call.clone();
        let link = self
            .links
            .entry(neighbor.clone())
            .or_insert_with(|| Link::new(call, neighbor.clone(), params));
        let evs = link.receive(&f, Instant::now());
        self.on_link_events(&neighbor, evs).await;
    }

    /// Sets the links busy when sessions fall behind, and clears them when
    /// they catch up.
    async fn check_busy(&mut self) {
        let queued = self.queued.load(Ordering::Relaxed);
        let busy = if self.busy { queued > BUSY_LOW } else { queued > BUSY_HIGH };
        if busy == self.busy {
            return;
        }
        self.busy = busy;
        tracing::info!(queued, busy, "ax25: receiver busy changed");
        let now = Instant::now();
        let neighbors: Vec<Address> = self.links.keys().cloned().collect();
        for n in neighbors {
            let evs = self.links.get_mut(&n).map(|l| l.set_busy(busy, now)).unwrap_or_default();
            self.on_link_events(&n, evs).await;
        }
    }

    /// Handles a link's events in order, except that NET/ROM data is passed
    /// up only once this batch's frames are on the wire. The link numbered
    /// those already; whatever NET/ROM sends in answer is numbered after them
    /// and goes out at once, so passing the data up first would send it ahead
    /// of them, out of sequence (seen against JNOS: N(S) 1 before 0, then REJ
    /// and resends).
    async fn on_link_events(&mut self, neighbor: &Address, evs: Vec<Event>) {
        let mut received = Vec::new();
        for e in evs {
            match e {
                Event::Transmit(f) => self.transmit(neighbor, &f).await,
                Event::Data { pid: PID_NETROM, data } => received.push(data),
                Event::Data { pid, .. } => {
                    tracing::debug!(%neighbor, pid, "ax25: data that isn't NET/ROM; ignored")
                }
                Event::Connected => tracing::info!(%neighbor, "ax25: link up"),
                Event::Disconnected(why) => tracing::info!(%neighbor, why, "ax25: link down"),
            }
        }
        for data in received {
            let outs = self.node.receive(neighbor, &data, Instant::now());
            Box::pin(self.on_node(outs)).await;
        }
    }

    async fn on_node(&mut self, outs: Vec<Out>) {
        let now = Instant::now();
        for o in outs {
            match o {
                Out::Send { neighbor, packet } => {
                    let params = self.link_params.get(&neighbor).copied().unwrap_or_default();
                    let call = self.node.call.clone();
                    let link = self
                        .links
                        .entry(neighbor.clone())
                        .or_insert_with(|| Link::new(call, neighbor.clone(), params));
                    let mut evs = Vec::new();
                    if link.state() == State::Disconnected {
                        evs = link.connect(now);
                    }
                    evs.extend(link.send(PID_NETROM, &packet, now));
                    Box::pin(self.on_link_events(&neighbor, evs)).await;
                }
                Out::Incoming { circuit, user, node } => {
                    tracing::info!(circuit, %user, %node, "netrom: incoming circuit");
                    let t = self.terminal(circuit, format!("netrom {user} via {node}"));
                    self.spawn_session(t, user);
                }
                Out::Connected { circuit } => {
                    if let Some((reply, t)) = self.connecting.remove(&circuit) {
                        let _ = reply.send(Ok(t));
                    }
                }
                Out::Data { circuit, data } => {
                    if let Some((tx, _)) = self.circuits.get(&circuit) {
                        let n = data.len();
                        self.queued.fetch_add(n, Ordering::Relaxed);
                        if tx.send(data).is_err() {
                            // Its session has gone: close it (once).
                            self.queued.fetch_sub(n, Ordering::Relaxed);
                            self.circuits.remove(&circuit);
                            let outs = self.node.close(circuit, now);
                            Box::pin(self.on_node(outs)).await;
                        }
                    }
                }
                Out::Closed { circuit, reason } => {
                    tracing::info!(circuit, reason, "netrom: circuit closed");
                    self.circuits.remove(&circuit);
                    if let Some((reply, _)) = self.connecting.remove(&circuit) {
                        let _ = reply.send(Err(reason.to_string()));
                    }
                }
            }
        }
    }

    fn terminal(&mut self, circuit: u8, peer: String) -> CircuitTerminal {
        let (tx, rx) = mpsc::unbounded_channel();
        let epoch = self.next_epoch;
        self.next_epoch += 1;
        self.circuits.insert(circuit, (tx, epoch));
        CircuitTerminal {
            circuit,
            epoch,
            rx,
            cmd: self.cmd_tx.clone(),
            buf: Vec::new(),
            after_cr: false,
            peer,
            queued: self.queued.clone(),
        }
    }

    /// Whether `epoch` is the terminal now on `circuit`.
    fn current(&self, circuit: u8, epoch: u64) -> bool {
        self.circuits.get(&circuit).is_some_and(|(_, g)| *g == epoch)
    }

    /// Closes circuits whose terminal has gone without saying so (F73).
    async fn close_abandoned(&mut self) {
        let gone: Vec<u8> = self
            .circuits
            .iter()
            .filter(|(c, (tx, _))| tx.is_closed() && !self.connecting.contains_key(c))
            .map(|(c, _)| *c)
            .collect();
        for circuit in gone {
            self.circuits.remove(&circuit);
            let outs = self.node.close(circuit, Instant::now());
            self.on_node(outs).await;
        }
    }

    fn spawn_session(&self, mut t: CircuitTerminal, user: Address) {
        let (cx, fwd) = (self.mailbox.clone(), self.fwd.clone());
        tokio::spawn(async move {
            let Ok(call) = user.to_string().parse::<ferrite_core::Callsign>() else {
                let _ = t.write_text("Not a callsign.\n").await;
                return;
            };
            match ferrite_mailbox::run(&mut t, &cx, Identity::Callsign(call)).await {
                Ok(Ended::Forwarding { login, sid }) => {
                    crate::forward::answer(&mut t, &fwd, &login, &sid).await
                }
                Ok(ended) => tracing::info!(%user, ?ended, "netrom session ended"),
                Err(e) => tracing::debug!(%user, error = %e, "netrom session ended with an error"),
            }
        });
    }

    async fn on_cmd(&mut self, cmd: Cmd) {
        let now = Instant::now();
        match cmd {
            Cmd::Connect { user, dest, reply } => match self.node.connect(&user, &dest, now) {
                Ok((circuit, outs)) => {
                    let t = self.terminal(circuit, format!("netrom {dest}"));
                    self.connecting.insert(circuit, (reply, t));
                    self.on_node(outs).await;
                }
                Err(e) => {
                    let _ = reply.send(Err(e.to_string()));
                }
            },
            Cmd::Send { circuit, epoch, data } => {
                if !self.current(circuit, epoch) {
                    tracing::debug!(circuit, "netrom: data from an ended session; dropped");
                    return;
                }
                let outs = self.node.send(circuit, &data, now);
                self.on_node(outs).await;
            }
            Cmd::Close { circuit, epoch } => {
                // Once, and only by the terminal that has the circuit now.
                if self.current(circuit, epoch) {
                    self.circuits.remove(&circuit);
                    let outs = self.node.close(circuit, now);
                    self.on_node(outs).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A terminal for circuit 7 (generation 1) with `parts` already
    /// received, and the command queue (of `slots`) it writes to.
    fn terminal(parts: &[&[u8]], slots: usize) -> (CircuitTerminal, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (cmd, commands) = mpsc::channel(slots);
        let mut n = 0;
        for part in parts {
            n += part.len();
            tx.send(part.to_vec()).unwrap();
        }
        let t = CircuitTerminal {
            circuit: 7,
            epoch: 1,
            rx,
            cmd,
            buf: Vec::new(),
            after_cr: false,
            peer: "test".into(),
            queued: Arc::new(AtomicUsize::new(n)),
        };
        (t, commands)
    }

    async fn lines(parts: &[&[u8]]) -> Vec<String> {
        let (mut t, _rx) = terminal(parts, 4);
        let mut out = Vec::new();
        while let Some(l) = t.read_line().await.unwrap() {
            out.push(l);
        }
        out
    }

    /// F72: the same input split at every point reads as the same lines; a
    /// bare CR still ends a line at once.
    #[tokio::test]
    async fn line_endings_across_packets() {
        let input = b"one\r\ntwo\rthree\nfour\r\n";
        let whole = lines(&[input]).await;
        assert_eq!(whole, ["one", "two", "three", "four"]);
        for i in 1..input.len() {
            let (a, b) = input.split_at(i);
            assert_eq!(lines(&[a, b]).await, whole, "split at {i}");
        }
        assert_eq!(lines(&[b"one\r", b"\ntwo\r"]).await, ["one", "two"]);
        assert_eq!(lines(&[b"one\r", b"\r"]).await, ["one", ""], "CR CR is an empty line");
    }

    /// A line read, then binary: an LF after the CR is data, kept.
    #[tokio::test]
    async fn binary_after_a_line_keeps_every_byte() {
        let (mut t, _rx) = terminal(&[b"SID\r", b"\n\x01\x02"], 4);
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("SID"));
        assert_eq!(t.read_bytes(3).await.unwrap().unwrap(), b"\n\x01\x02");
    }

    /// F73: with the command queue full, dropping the terminal still closes
    /// its circuit, after its last write.
    #[tokio::test]
    async fn the_close_survives_a_full_queue() {
        let (mut t, mut rx) = terminal(&[], 1);
        t.write_bytes(b"last").await.unwrap();
        drop(t);
        assert!(matches!(rx.recv().await, Some(Cmd::Send { circuit: 7, .. })));
        let close = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await;
        assert!(matches!(close, Ok(Some(Cmd::Close { circuit: 7, epoch: 1 }))), "close lost");
    }

    /// A driver with no ports, and the command queue its terminals write to.
    fn driver() -> (Driver, mpsc::Receiver<Cmd>) {
        let store =
            ferrite_store::StoreHandle::spawn(ferrite_store::Store::open_in_memory().unwrap());
        let station =
            ferrite_routing::Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
        let routes = ferrite_routing::Routes::default();
        let mailbox = Arc::new(Context::new(
            store.clone(),
            Arc::new(routes.clone()),
            station.clone(),
            None,
            Default::default(),
        ));
        let fwd = Arc::new(Forwarder {
            store,
            routes: ferrite_core::Live::new(routes),
            station,
            hierarchy: "Q1ABC".into(),
            hold_older_than: ferrite_core::Live::new(None),
            sessions: Default::default(),
        });
        let config: ferrite_config::Config =
            toml::from_str("[station]\ncallsign = 'Q1ABC'").unwrap();
        let registry = Arc::new(crate::registry::Registry::new("test".into(), &config));
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let d = Driver {
            node: Node::new(Address::parse("Q1ABC-7").unwrap(), "QNODE", NodeParams::default()),
            neighbors: Vec::new(),
            ports: Vec::new(),
            port_of: HashMap::new(),
            links: HashMap::new(),
            link_params: HashMap::new(),
            circuits: HashMap::new(),
            next_epoch: 1,
            connecting: HashMap::new(),
            cmd_tx,
            mailbox,
            fwd,
            registry,
            port_names: Vec::new(),
            poll_answered: None,
            queued: Arc::new(AtomicUsize::new(0)),
            busy: false,
        };
        (d, cmd_rx)
    }

    /// F76: a session that outlives its circuit (closed by the peer) can't
    /// write to or close the next circuit given the same number.
    #[tokio::test]
    async fn an_old_terminal_cant_touch_a_reused_circuit() {
        let (mut d, mut cmds) = driver();
        let mut first = d.terminal(5, "first".into());
        // The peer closes circuit 5; the first session hasn't noticed yet.
        d.on_node(vec![Out::Closed { circuit: 5, reason: "disconnected by peer" }]).await;
        let second = d.terminal(5, "second".into());
        assert_ne!(first.epoch, second.epoch);
        // The first session writes, then ends.
        first.write_bytes(b"late").await.unwrap();
        drop(first);
        for _ in 0..2 {
            let cmd = cmds.recv().await.unwrap();
            d.on_cmd(cmd).await;
        }
        assert!(d.current(5, second.epoch), "the second still has circuit 5");
        // The second's own close does close it.
        drop(second);
        let cmd = cmds.recv().await.unwrap();
        d.on_cmd(cmd).await;
        assert!(!d.circuits.contains_key(&5));
    }

    /// An I frame that both opens the window (freeing a waiting frame) and
    /// carries data NET/ROM answers at once: the waiting frame goes out
    /// first. Against JNOS it went second, N(S) 1 before 0, and JNOS
    /// answered with REJ and resends.
    #[tokio::test]
    async fn a_waiting_frame_goes_out_before_the_answer_to_new_data() {
        use ferrite_netrom::{Opcode, Packet, wire::connect_request_payload};
        let (mut d, _cmds) = driver();
        let me = Address::parse("Q1ABC-7").unwrap();
        let neighbor = Address::parse("Q2XYZ-7").unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = Transport::udp("127.0.0.1:0".parse().unwrap(), vec![peer.local_addr().unwrap()])
            .await
            .unwrap();
        d.ports.push((Arc::new(port), peer.local_addr().unwrap()));
        d.port_of.insert(neighbor.clone(), 0);
        d.node.add_neighbor(&neighbor, "QXYZ");
        let params = LinkParams { window: 2, ..Default::default() };
        d.link_params.insert(neighbor.clone(), params);

        // A link that's up, with N(S) 0 and 1 outstanding and a third waiting.
        let now = Instant::now();
        let mut link = Link::new(me.clone(), neighbor.clone(), params);
        link.connect(now);
        let ua = Frame {
            dest: me.clone(),
            source: neighbor.clone(),
            digis: vec![],
            command: false,
            control: Control::U { kind: Unnumbered::Ua, pf: true },
            pid: None,
            info: vec![],
        };
        link.receive(&ua, now);
        for data in [&b"one"[..], b"two", b"three"] {
            link.send(PID_NETROM, data, now);
        }
        d.links.insert(neighbor.clone(), link);

        // The neighbor acknowledges both, and in the same frame asks for a
        // circuit, which the node answers at once with a Connect Ack.
        let request = Packet {
            origin: neighbor.clone(),
            dest: me.clone(),
            ttl: 10,
            index: 1,
            id: 1,
            tx: 0,
            rx: 0,
            opcode: Opcode::ConnectRequest,
            flags: 0,
            payload: connect_request_payload(4, &Address::parse("Q2XYZ").unwrap(), &neighbor),
        };
        let i = Frame {
            dest: me,
            source: neighbor,
            digis: vec![],
            command: true,
            control: Control::I { ns: 0, nr: 2, poll: false },
            pid: Some(PID_NETROM),
            info: request.encode(),
        };
        d.on_frame(0, i).await;

        // The I frames' N(S), in the order they reached the wire. AXUDP
        // carries the frame as is: two addresses, then the control byte.
        let mut sent = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(300), peer.recv_from(&mut buf)).await
        {
            if n > 14 && buf[14] & 1 == 0 {
                sent.push((buf[14] >> 1) & 7);
            }
        }
        assert_eq!(sent, [2, 3], "the waiting frame, then the Connect Ack");
    }

    /// F73: a circuit whose terminal went away is closed by the driver, once,
    /// even if no close command arrived.
    #[tokio::test]
    async fn a_vanished_terminal_is_closed() {
        let (mut d, _cmds) = driver();
        let mut t = d.terminal(9, "gone".into());
        // Its session is gone, and its Close never arrived.
        t.rx.close();
        std::mem::forget(t);
        d.close_abandoned().await;
        assert!(!d.circuits.contains_key(&9));
    }
}
