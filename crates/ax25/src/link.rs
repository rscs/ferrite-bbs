//! The AX.25 connected-mode data link, modulo 8 (AX.25 v2.0 behavior, as JNOS
//! runs it by default), as a sans-IO state machine.
//!
//! Feed it received frames and the time; it returns what to transmit and what
//! happened. The caller owns all I/O and timers, so the logic (sequence numbers,
//! acknowledgements, retransmission, window) can be tested deterministically.
//!
//! Follows the SDL of the AX.25 v2.2 specification (TAPR, July 1998, Appendix
//! C4) for states 0 to 4: disconnected, awaiting connection, awaiting release,
//! connected, and timer recovery. When T1 runs out, the link asks (RR, P set)
//! and resends from the N(R) of the answer; after N2 tries it sends DM.
//!
//! Left out, on purpose or for now: modulo 128, SABME (refused with DM), XID,
//! SREJ, and segmenting (v2.2 only, and JNOS runs v2.0); T2 delayed
//! acknowledgement (each in-sequence frame gets an RR at once); T3 idle polling;
//! an adaptive T1 (fixed); our own busy condition (RNR). Where the SDL
//! re-establishes the link (FRMR, DM, an unexpected UA, an N(R) out of range),
//! this link disconnects, or ignores the frame, and leaves recovery to the layer
//! above. Over AXIP, a stale or reordered frame is the likely cause.
//!
//! Receiving is more forgiving than v2.0 asks, because AXIP over the internet
//! reorders: a capture of the live link showed frames arriving in the same
//! burst out of order, and JNOS answering each with REJ, which made the peer
//! resend its whole window, which arrived reordered again. So:
//! - a frame ahead of sequence is held, not dropped, and REJ waits
//!   [`REJ_HOLD`] for the missing one. If it comes, everything held is
//!   delivered and one RR acknowledges it all (a cumulative N(R) is always
//!   valid). If not, one REJ asks for it. This is what the SDL does with SREJ,
//!   without needing the peer to support it.
//! - a duplicate (a copy of any of the last [`HISTORY`] frames delivered) is
//!   dropped and answered with RR, never REJ. A frame is held only if it isn't
//!   such a copy: when in doubt, it's discarded, as v2.0 does, and the peer
//!   resends it. Modulo 8 can't tell a stale copy from a new frame by number.
//!
//! The peer sees only standard frames; nothing here needs it to cooperate.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::frame::{Address, Control, Frame, Supervisory, Unnumbered};

/// How long a gap may stay open before REJ asks for the missing frame. Long
/// enough for a frame that's only late within a burst, well under a round trip.
pub const REJ_HOLD: Duration = Duration::from_millis(100);

/// Link parameters.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// Window: unacknowledged I frames allowed (JNOS `maxframe`), 1 to 7.
    pub window: u8,
    /// Largest info field per I frame (`paclen`).
    pub paclen: usize,
    /// Retransmission timer.
    pub t1: Duration,
    /// Retries before giving up.
    pub n2: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self { window: 4, paclen: 256, t1: Duration::from_secs(4), n2: 10 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Disconnected,
    AwaitingConnection,
    Connected,
    /// T1 ran out: an enquiry (RR, P set) is out, and nothing new is sent
    /// until the peer answers it (SDL state 4).
    TimerRecovery,
    AwaitingRelease,
}

/// What the link wants done, or reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Transmit(Frame),
    /// Data received in sequence, with its PID.
    Data {
        pid: u8,
        data: Vec<u8>,
    },
    Connected,
    /// The link is down: the reason.
    Disconnected(&'static str),
}

/// One link between a local and a remote address.
#[derive(Debug)]
pub struct Link {
    pub local: Address,
    pub remote: Address,
    params: Params,
    state: State,
    vs: u8,
    vr: u8,
    va: u8,
    /// Sent but unacknowledged: (sequence, pid, data).
    unacked: VecDeque<(u8, u8, Vec<u8>)>,
    /// Waiting for window space: (pid, data).
    pending: VecDeque<(u8, Vec<u8>)>,
    t1_deadline: Option<Instant>,
    /// T1 expiries in a row: the SDL's RC.
    retries: u32,
    /// A REJ is outstanding (the reject exception).
    rej_sent: bool,
    /// When to send REJ if a gap is still open.
    rej_deadline: Option<Instant>,
    /// Frames received ahead of sequence, by N(S): (pid, info).
    held: [Option<(u8, Vec<u8>)>; 8],
    /// The info of the last [`HISTORY`] frames delivered, newest last, to
    /// recognize a resent or stale copy.
    recent: VecDeque<Vec<u8>>,
    /// An RR already answers the current run of duplicates.
    dup_answered: bool,
    peer_busy: bool,
}

/// How many delivered frames are remembered. A copy of any of them that
/// turns up out of sequence is a duplicate, however late it is.
pub const HISTORY: usize = 32;

impl Link {
    pub fn new(local: Address, remote: Address, params: Params) -> Self {
        Self {
            local,
            remote,
            params,
            state: State::Disconnected,
            vs: 0,
            vr: 0,
            va: 0,
            unacked: VecDeque::new(),
            pending: VecDeque::new(),
            t1_deadline: None,
            retries: 0,
            rej_sent: false,
            rej_deadline: None,
            held: Default::default(),
            recent: VecDeque::new(),
            dup_answered: false,
            peer_busy: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// When `tick` next needs calling, if a timer is running.
    pub fn next_deadline(&self) -> Option<Instant> {
        match (self.t1_deadline, self.rej_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn frame(&self, command: bool, control: Control, pid: Option<u8>, info: Vec<u8>) -> Frame {
        Frame {
            dest: self.remote.clone(),
            source: self.local.clone(),
            digis: Vec::new(),
            command,
            control,
            pid,
            info,
        }
    }

    fn u(&self, command: bool, kind: Unnumbered, pf: bool) -> Event {
        Event::Transmit(self.frame(command, Control::U { kind, pf }, None, vec![]))
    }

    fn s(&self, command: bool, kind: Supervisory, pf: bool) -> Event {
        Event::Transmit(self.frame(command, Control::S { kind, nr: self.vr, pf }, None, vec![]))
    }

    fn rr(&self, pf: bool) -> Event {
        self.s(false, Supervisory::Rr, pf)
    }

    fn reset(&mut self) {
        self.vs = 0;
        self.vr = 0;
        self.va = 0;
        self.unacked.clear();
        self.retries = 0;
        self.rej_sent = false;
        self.rej_deadline = None;
        self.held = Default::default();
        self.recent.clear();
        self.dup_answered = false;
        self.peer_busy = false;
        self.t1_deadline = None;
    }

    /// The link is gone: queued data goes with it (the SDL discards the I
    /// frame queue), and the layer above is told.
    fn down(&mut self, why: &'static str, out: &mut Vec<Event>) {
        self.state = State::Disconnected;
        self.t1_deadline = None;
        self.rej_deadline = None;
        self.pending.clear();
        self.unacked.clear();
        out.push(Event::Disconnected(why));
    }

    /// Delivers the in-sequence frame and any held ones that follow it.
    fn deliver(&mut self, pid: u8, data: Vec<u8>, out: &mut Vec<Event>) {
        let (mut pid, mut data) = (pid, data);
        loop {
            self.held[usize::from(self.vr)] = None;
            if self.recent.len() == HISTORY {
                self.recent.pop_front();
            }
            self.recent.push_back(data.clone());
            out.push(Event::Data { pid, data });
            self.vr = (self.vr + 1) & 7;
            self.dup_answered = false;
            match self.held[usize::from(self.vr)].take() {
                Some((p, d)) => (pid, data) = (p, d),
                None => break,
            }
        }
    }

    /// Starts a connection.
    pub fn connect(&mut self, now: Instant) -> Vec<Event> {
        self.reset();
        self.state = State::AwaitingConnection;
        self.t1_deadline = Some(now + self.params.t1);
        vec![self.u(true, Unnumbered::Sabm, true)]
    }

    /// Starts an orderly disconnect.
    pub fn disconnect(&mut self, now: Instant) -> Vec<Event> {
        if self.state == State::Disconnected {
            return vec![];
        }
        self.state = State::AwaitingRelease;
        self.retries = 0;
        self.rej_deadline = None;
        self.t1_deadline = Some(now + self.params.t1);
        vec![self.u(true, Unnumbered::Disc, true)]
    }

    /// Queues data, split at `paclen`, and sends what the window allows.
    pub fn send(&mut self, pid: u8, data: &[u8], now: Instant) -> Vec<Event> {
        for chunk in data.chunks(self.params.paclen.max(1)) {
            self.pending.push_back((pid, chunk.to_vec()));
        }
        self.pump(now)
    }

    /// Bytes not yet acknowledged or still waiting to go.
    pub fn backlog(&self) -> usize {
        self.unacked.iter().map(|(_, _, d)| d.len()).sum::<usize>()
            + self.pending.iter().map(|(_, d)| d.len()).sum::<usize>()
    }

    fn outstanding(&self) -> u8 {
        self.vs.wrapping_sub(self.va) & 7
    }

    /// Sends new I frames while the window allows. Not in timer recovery:
    /// the SDL holds new frames until the peer has answered the enquiry.
    fn pump(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        if self.state != State::Connected || self.peer_busy {
            return out;
        }
        while self.outstanding() < self.params.window
            && let Some((pid, data)) = self.pending.pop_front()
        {
            let ns = self.vs;
            out.push(Event::Transmit(self.frame(
                true,
                Control::I { ns, nr: self.vr, poll: false },
                Some(pid),
                data.clone(),
            )));
            self.unacked.push_back((ns, pid, data));
            self.vs = (self.vs + 1) & 7;
            if self.t1_deadline.is_none() {
                self.t1_deadline = Some(now + self.params.t1);
            }
        }
        out
    }

    /// Acknowledges everything before `nr`. An N(R) outside V(A)..V(S) is
    /// ignored: the SDL re-establishes the link, but over AXIP a reordered,
    /// stale RR is the likely cause, and ignoring it is safe.
    fn ack(&mut self, nr: u8, now: Instant) {
        let valid = (nr.wrapping_sub(self.va) & 7) <= self.outstanding();
        if !valid || nr == self.va {
            return;
        }
        while self.va != nr {
            self.unacked.pop_front();
            self.va = (self.va + 1) & 7;
        }
        // In timer recovery T1 times the enquiry; only its answer stops it.
        if self.state == State::Connected {
            self.retries = 0;
            // While the peer is busy, T1 keeps running so it gets polled.
            self.t1_deadline = if self.unacked.is_empty() && !self.peer_busy {
                None
            } else {
                Some(now + self.params.t1)
            };
        }
    }

    /// Handles a received frame addressed to this link.
    pub fn receive(&mut self, f: &Frame, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        let up = matches!(self.state, State::Connected | State::TimerRecovery);
        match (self.state, f.control) {
            // While releasing, a new connection waits (SDL C4.3).
            (State::AwaitingRelease, Control::U { kind: Unnumbered::Sabm, pf }) => {
                out.push(self.u(false, Unnumbered::Dm, pf));
            }
            // Modulo 128 isn't offered: refuse it, as the SDL says (C4.1).
            (_, Control::U { kind: Unnumbered::Sabme, pf }) => {
                out.push(self.u(false, Unnumbered::Dm, pf));
            }
            (_, Control::U { kind: Unnumbered::Sabm, pf }) => {
                // A new connection, a collision with our own SABM, or the peer
                // resetting the link.
                self.reset();
                self.state = State::Connected;
                out.push(self.u(false, Unnumbered::Ua, pf));
                if !up {
                    out.push(Event::Connected);
                }
                out.extend(self.pump(now));
            }
            (State::AwaitingConnection, Control::U { kind: Unnumbered::Ua, pf: true }) => {
                self.state = State::Connected;
                self.t1_deadline = None;
                self.retries = 0;
                out.push(Event::Connected);
                out.extend(self.pump(now));
            }
            (State::AwaitingConnection, Control::U { kind: Unnumbered::Dm, pf: true }) => {
                self.down("connection refused", &mut out);
            }
            // DISC while connecting: refuse it and keep trying (SDL C4.2).
            (State::AwaitingConnection, Control::U { kind: Unnumbered::Disc, pf }) => {
                out.push(self.u(false, Unnumbered::Dm, pf));
            }
            (
                State::AwaitingRelease,
                Control::U { kind: Unnumbered::Ua | Unnumbered::Dm, pf: true },
            ) => {
                self.down("disconnected", &mut out);
            }
            // DISC while releasing: both want it; answer and keep waiting for
            // our own answer (SDL C4.3).
            (State::AwaitingRelease, Control::U { kind: Unnumbered::Disc, pf }) => {
                out.push(self.u(false, Unnumbered::Ua, pf));
            }
            (State::Disconnected, Control::U { kind: Unnumbered::Disc, pf }) => {
                out.push(self.u(false, Unnumbered::Dm, pf));
            }
            (_, Control::U { kind: Unnumbered::Disc, pf }) if up => {
                out.push(self.u(false, Unnumbered::Ua, pf));
                self.down("disconnected by peer", &mut out);
            }
            // The SDL re-establishes the link after FRMR, and on DM; this
            // station leaves that to the layer above.
            (_, Control::U { kind: Unnumbered::Dm | Unnumbered::Frmr, .. }) if up => {
                self.down("link reset by peer", &mut out);
            }
            (_, Control::I { ns, nr, poll }) if up => {
                if !f.command {
                    // An I frame must be a command (SDL error S): ignore it.
                    return out;
                }
                self.ack(nr, now);
                self.receive_i(f, ns, poll, now, &mut out);
                out.extend(self.pump(now));
            }
            (_, Control::S { kind, nr, pf }) if up => {
                let answer_poll = f.command && pf;
                let enquiry_answered = self.state == State::TimerRecovery && !f.command && pf;
                self.ack(nr, now);
                self.peer_busy = kind == Supervisory::Rnr;
                // A poll is answered before anything is resent (6.4.7).
                if answer_poll {
                    out.push(self.rr(true));
                }
                if enquiry_answered {
                    // The answer to our enquiry says where the peer is: resend
                    // from there, and carry on (SDL C4.5).
                    self.state = State::Connected;
                    self.retries = 0;
                    self.t1_deadline = None;
                    if !self.peer_busy {
                        out.extend(self.retransmit(now));
                    }
                    if self.t1_deadline.is_none() && self.peer_busy {
                        self.t1_deadline = Some(now + self.params.t1);
                    }
                } else if kind == Supervisory::Rej {
                    out.extend(self.retransmit(now));
                }
                out.extend(self.pump(now));
            }
            // A command on a link that isn't up: DM, its F bit copied from P
            // (SDL C4.1). In awaiting release, only a poll gets one (C4.3).
            (State::Disconnected, Control::I { poll: pf, .. } | Control::S { pf, .. })
                if f.command =>
            {
                out.push(self.u(false, Unnumbered::Dm, pf));
            }
            (
                State::AwaitingRelease,
                Control::I { poll: true, .. } | Control::S { pf: true, .. },
            ) if f.command => {
                out.push(self.u(false, Unnumbered::Dm, true));
            }
            _ => {}
        }
        out
    }

    fn receive_i(&mut self, f: &Frame, ns: u8, poll: bool, now: Instant, out: &mut Vec<Event>) {
        let pid = f.pid.unwrap_or(crate::frame::PID_NONE);
        if ns == self.vr {
            self.deliver(pid, f.info.clone(), out);
            // The reject exception clears with each frame in sequence; if a
            // further gap is already known, it gets its own hold and REJ.
            self.rej_sent = false;
            self.rej_deadline = (!self.held.iter().all(Option::is_none)).then(|| now + REJ_HOLD);
            out.push(self.rr(poll));
        } else if self.recent.iter().any(|r| *r == f.info) {
            // Sent again, or a stale copy: we have it. One RR per run of these
            // tells the peer where we are; REJ would make it resend again.
            if poll || !self.dup_answered {
                self.dup_answered = true;
                out.push(self.rr(poll));
            }
        } else {
            // Ahead of sequence: keep it, in case the missing one is only
            // late. (A frame identical to one delivered recently is never
            // held: when in doubt, it's discarded, as v2.0 does, and the peer
            // resends it.)
            self.held[usize::from(ns)] = Some((pid, f.info.clone()));
            if poll {
                // A poll wants an answer now: REJ, F set (SDL C4.4).
                self.rej_sent = true;
                self.rej_deadline = None;
                out.push(self.s(false, Supervisory::Rej, true));
            } else if !self.rej_sent && self.rej_deadline.is_none() {
                self.rej_deadline = Some(now + REJ_HOLD);
            }
        }
    }

    /// Resends every unacknowledged frame.
    fn retransmit(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        for (ns, pid, data) in &self.unacked {
            let control = Control::I { ns: *ns, nr: self.vr, poll: false };
            out.push(Event::Transmit(self.frame(true, control, Some(*pid), data.clone())));
        }
        if !self.unacked.is_empty() {
            self.t1_deadline = Some(now + self.params.t1);
        }
        out
    }

    /// Runs timers. Call when `next_deadline` has passed.
    pub fn tick(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        if self.rej_deadline.is_some_and(|d| now >= d) {
            self.rej_deadline = None;
            let up = matches!(self.state, State::Connected | State::TimerRecovery);
            if up && !self.rej_sent && self.held.iter().any(Option::is_some) {
                self.rej_sent = true;
                out.push(self.s(false, Supervisory::Rej, false));
            }
        }
        match self.t1_deadline {
            Some(d) if now >= d => {}
            _ => return out,
        }
        out.extend(self.t1_expired(now));
        out
    }

    fn t1_expired(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        self.retries += 1;
        if self.retries > self.params.n2 {
            match self.state {
                State::AwaitingConnection => self.down("no answer", &mut out),
                State::AwaitingRelease => self.down("disconnected (no answer)", &mut out),
                _ => {
                    // The SDL sends DM, not DISC, after N2 (C4.5).
                    out.push(self.u(false, Unnumbered::Dm, false));
                    self.down("link failed: too many retries", &mut out);
                }
            }
            return out;
        }
        self.t1_deadline = Some(now + self.params.t1);
        match self.state {
            State::AwaitingConnection => out.push(self.u(true, Unnumbered::Sabm, true)),
            State::AwaitingRelease => out.push(self.u(true, Unnumbered::Disc, true)),
            State::Connected | State::TimerRecovery
                if !self.unacked.is_empty() || self.peer_busy =>
            {
                // Ask where the peer is before resending anything (6.4.11).
                self.state = State::TimerRecovery;
                out.push(self.s(true, Supervisory::Rr, true));
            }
            _ => self.t1_deadline = None,
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::PID_NONE;

    fn pair() -> (Link, Link) {
        let a = Address::parse("Q1ABC").unwrap();
        let b = Address::parse("Q2XYZ-7").unwrap();
        let p = Params { window: 3, paclen: 4, t1: Duration::from_secs(2), n2: 3 };
        (Link::new(a.clone(), b.clone(), p), Link::new(b, a, p))
    }

    /// Delivers transmitted frames back and forth until quiet, dropping any
    /// frame for which `drop` says so. Returns everything delivered as data to
    /// each side, and the events seen.
    fn run(
        a: &mut Link,
        b: &mut Link,
        mut first: Vec<Event>,
        now: Instant,
        drop: &mut dyn FnMut(&Frame) -> bool,
    ) -> (Vec<u8>, Vec<u8>, Vec<Event>) {
        let (mut got_a, mut got_b, mut seen) = (Vec::new(), Vec::new(), Vec::new());
        // (to_b, frame)
        let mut wire: VecDeque<(bool, Frame)> = VecDeque::new();
        let absorb = |evs: Vec<Event>,
                      from_a: bool,
                      wire: &mut VecDeque<(bool, Frame)>,
                      got: &mut Vec<u8>,
                      seen: &mut Vec<Event>| {
            for e in evs {
                match e {
                    Event::Transmit(f) => wire.push_back((from_a, f)),
                    Event::Data { data, .. } => got.extend(data),
                    other => seen.push(other),
                }
            }
        };
        absorb(std::mem::take(&mut first), true, &mut wire, &mut got_a, &mut seen);
        let mut steps = 0;
        while let Some((to_b, f)) = wire.pop_front() {
            steps += 1;
            assert!(steps < 500, "no convergence");
            if drop(&f) {
                continue;
            }
            if to_b {
                let evs = b.receive(&f, now);
                absorb(evs, false, &mut wire, &mut got_b, &mut seen);
            } else {
                let evs = a.receive(&f, now);
                absorb(evs, true, &mut wire, &mut got_a, &mut seen);
            }
        }
        (got_a, got_b, seen)
    }

    #[test]
    fn connect_send_disconnect() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        let (_, _, seen) = run(&mut a, &mut b, evs, now, &mut |_| false);
        assert!(seen.contains(&Event::Connected));
        assert_eq!((a.state(), b.state()), (State::Connected, State::Connected));

        // More than a window's worth, split at paclen 4.
        let evs = a.send(PID_NONE, b"Hello, world! This spans frames.", now);
        let (_, got_b, _) = run(&mut a, &mut b, evs, now, &mut |_| false);
        assert_eq!(got_b, b"Hello, world! This spans frames.");
        assert_eq!(a.backlog(), 0);
        assert!(a.next_deadline().is_none(), "all acknowledged");

        let evs = a.disconnect(now);
        let (_, _, seen) = run(&mut a, &mut b, evs, now, &mut |_| false);
        assert!(seen.iter().any(|e| matches!(e, Event::Disconnected(_))));
        assert_eq!((a.state(), b.state()), (State::Disconnected, State::Disconnected));
    }

    #[test]
    fn lost_frames_are_recovered() {
        let (mut a, mut b) = pair();
        let mut now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);

        // Drop the second I frame once: B holds the third, then after the REJ
        // hold sends REJ, and A resends.
        let mut dropped = false;
        let evs = a.send(PID_NONE, b"abcdefghijkl", now);
        let (_, mut got_b, _) = run(&mut a, &mut b, evs, now, &mut |f| {
            let hit = !dropped && matches!(f.control, Control::I { ns: 1, .. });
            dropped |= hit;
            hit
        });
        assert_eq!(got_b, b"abcd", "only what's in sequence");
        now += REJ_HOLD;
        let evs = b.tick(now);
        assert!(
            matches!(&evs[..], [Event::Transmit(f)] if matches!(f.control, Control::S { kind: Supervisory::Rej, nr: 1, .. }))
        );
        let (got_a, more, _) = {
            // B's REJ goes to A; run from A's side.
            let mut evs_a = Vec::new();
            for e in evs {
                if let Event::Transmit(f) = e {
                    evs_a.extend(a.receive(&f, now));
                }
            }
            run(&mut a, &mut b, evs_a, now, &mut |_| false)
        };
        assert!(got_a.is_empty());
        got_b.extend(more);
        assert_eq!(got_b, b"abcdefghijkl");

        // Drop every acknowledgement once: T1 expiry resends, B re-acks.
        let mut acks_dropped = 0;
        let evs = a.send(PID_NONE, b"XYZ", now);
        let (_, got_b, _) = run(&mut a, &mut b, evs, now, &mut |f| {
            let hit = acks_dropped == 0 && matches!(f.control, Control::S { .. });
            acks_dropped += usize::from(hit);
            hit
        });
        assert_eq!(got_b, b"XYZ");
        assert!(a.next_deadline().is_some(), "unacked: T1 running");
        now += Duration::from_secs(3);
        let evs = a.tick(now);
        let (_, got_b, _) = run(&mut a, &mut b, evs, now, &mut |_| false);
        assert!(got_b.is_empty(), "the duplicate isn't delivered twice");
        assert_eq!(a.backlog(), 0);
    }

    fn i_frame(link: &Link, ns: u8, data: &[u8]) -> Frame {
        Frame {
            dest: link.local.clone(),
            source: link.remote.clone(),
            digis: vec![],
            command: true,
            control: Control::I { ns, nr: 0, poll: false },
            pid: Some(PID_NONE),
            info: data.to_vec(),
        }
    }

    fn kinds(evs: &[Event]) -> Vec<String> {
        evs.iter()
            .map(|e| match e {
                Event::Data { data, .. } => format!("data {}", String::from_utf8_lossy(data)),
                Event::Transmit(f) => match f.control {
                    Control::S { kind, nr, .. } => format!("{kind:?} {nr}"),
                    c => format!("{c:?}"),
                },
                e => format!("{e:?}"),
            })
            .collect()
    }

    /// The pattern in the capture: a burst arrives 0, 2, 1, 3. Nothing is lost,
    /// so nothing should be asked for again.
    #[test]
    fn a_reordered_burst_is_delivered_without_rej() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);
        let mut seen = Vec::new();
        for (ns, d) in [(0, "a"), (2, "c"), (1, "b"), (3, "d")] {
            seen.extend(kinds(&b.receive(&i_frame(&b, ns, d.as_bytes()), now)));
        }
        assert_eq!(seen, ["data a", "Rr 1", "data b", "data c", "Rr 3", "data d", "Rr 4"]);
        assert_eq!(b.next_deadline(), None, "no REJ pending");
        assert!(kinds(&b.tick(now + REJ_HOLD * 2)).is_empty());
    }

    /// A resent frame we already have gets one RR, not REJ, so the peer
    /// doesn't resend its window yet again.
    #[test]
    fn duplicates_get_rr_not_rej() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);
        for (ns, d) in [(0, "a"), (1, "b")] {
            b.receive(&i_frame(&b, ns, d.as_bytes()), now);
        }
        let mut seen = Vec::new();
        for (ns, d) in [(0, "a"), (1, "b"), (2, "c")] {
            seen.extend(kinds(&b.receive(&i_frame(&b, ns, d.as_bytes()), now)));
        }
        assert_eq!(seen, ["Rr 2", "data c", "Rr 3"]);
    }

    /// A frame that really is missing is asked for once, after the hold.
    #[test]
    fn a_real_gap_gets_one_rej_after_the_hold() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);
        b.receive(&i_frame(&b, 0, b"a"), now);
        assert!(kinds(&b.receive(&i_frame(&b, 2, b"c"), now)).is_empty());
        assert!(kinds(&b.receive(&i_frame(&b, 3, b"d"), now)).is_empty());
        assert_eq!(b.next_deadline(), Some(now + REJ_HOLD));
        assert!(kinds(&b.tick(now + REJ_HOLD / 2)).is_empty());
        assert_eq!(kinds(&b.tick(now + REJ_HOLD)), ["Rej 1"]);
        assert!(kinds(&b.tick(now + REJ_HOLD * 3)).is_empty(), "only once");
        // The resend arrives (go-back-N: 1, 2, 3): 1 releases the held 2 and 3;
        // the resent 2 and 3 are duplicates.
        let mut seen = Vec::new();
        for (ns, d) in [(1, "b"), (2, "c"), (3, "d")] {
            seen.extend(kinds(&b.receive(&i_frame(&b, ns, d.as_bytes()), now)));
        }
        assert_eq!(seen, ["data b", "data c", "data d", "Rr 4", "Rr 4"]);
    }

    /// Connected pair, with `b`'s side driven by hand.
    fn connected() -> (Link, Link, Instant) {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);
        (a, b, now)
    }

    fn frames(evs: &[Event]) -> Vec<Frame> {
        evs.iter()
            .filter_map(|e| match e {
                Event::Transmit(f) => Some(f.clone()),
                _ => None,
            })
            .collect()
    }

    /// A copy of a frame from a full sequence cycle ago turns up late. It
    /// must not be held and later passed up as new data.
    #[test]
    fn a_stale_copy_from_a_cycle_ago_is_never_delivered() {
        let (_, mut b, now) = connected();
        let mut got = Vec::new();
        for (i, d) in ["f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"].iter().enumerate() {
            let evs = b.receive(&i_frame(&b, (i & 7) as u8, d.as_bytes()), now);
            got.extend(kinds(&evs).into_iter().filter(|k| k.starts_with("data")));
        }
        // V(R) is now 1. A late copy of f2 (N(S) 2) arrives: it's stale, not
        // the next frame after the coming N(S) 1.
        let evs = b.receive(&i_frame(&b, 2, b"f2"), now);
        assert!(kinds(&evs).iter().all(|k| !k.starts_with("data")), "{:?}", kinds(&evs));
        // Then the real N(S) 1 and 2.
        for (ns, d) in [(1, "f9"), (2, "f10")] {
            let evs = b.receive(&i_frame(&b, ns, d.as_bytes()), now);
            got.extend(kinds(&evs).into_iter().filter(|k| k.starts_with("data")));
        }
        let want: Vec<String> = (0..=10).map(|i| format!("data f{i}")).collect();
        assert_eq!(got, want);
    }

    /// T1 runs out: the SDL asks (RR, P set) before resending, sends nothing
    /// new meanwhile, and resends only what the answer shows is missing.
    #[test]
    fn t1_expiry_asks_before_resending() {
        let (mut a, _, mut now) = connected();
        let evs = a.send(PID_NONE, b"aaaabbbbcccc", now);
        assert_eq!(frames(&evs).len(), 3);
        now += Duration::from_secs(3);
        let evs = a.tick(now);
        let f = frames(&evs);
        assert_eq!(f.len(), 1);
        assert!(f[0].command);
        assert!(matches!(f[0].control, Control::S { kind: Supervisory::Rr, pf: true, .. }));
        assert_eq!(a.state(), State::TimerRecovery);
        // Nothing new goes out while waiting.
        assert!(frames(&a.send(PID_NONE, b"dddd", now)).is_empty());
        // The answer: the peer has frames 0 and 1.
        let answer = Frame {
            dest: a.local.clone(),
            source: a.remote.clone(),
            digis: vec![],
            command: false,
            control: Control::S { kind: Supervisory::Rr, nr: 2, pf: true },
            pid: None,
            info: vec![],
        };
        let f = frames(&a.receive(&answer, now));
        assert_eq!(a.state(), State::Connected);
        let sent: Vec<(u8, Vec<u8>)> = f
            .iter()
            .filter_map(|f| match f.control {
                Control::I { ns, .. } => Some((ns, f.info.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(sent, [(2, b"cccc".to_vec()), (3, b"dddd".to_vec())], "only 2 again, then 3");
    }

    #[test]
    fn no_answer_to_enquiries_ends_with_dm() {
        let (mut a, _, mut now) = connected();
        a.send(PID_NONE, b"x", now);
        let mut last = Vec::new();
        for _ in 0..4 {
            now += Duration::from_secs(3);
            last = a.tick(now);
        }
        assert!(matches!(
            frames(&last)[..],
            [Frame { control: Control::U { kind: Unnumbered::Dm, .. }, .. }]
        ));
        assert!(last.contains(&Event::Disconnected("link failed: too many retries")));
        assert_eq!(a.backlog(), 0, "the queue goes with the link");
    }

    #[test]
    fn a_polled_rej_is_answered_before_the_resend() {
        let (mut a, _, now) = connected();
        a.send(PID_NONE, b"aaaabbbb", now);
        let rej = Frame {
            dest: a.local.clone(),
            source: a.remote.clone(),
            digis: vec![],
            command: true,
            control: Control::S { kind: Supervisory::Rej, nr: 0, pf: true },
            pid: None,
            info: vec![],
        };
        let f = frames(&a.receive(&rej, now));
        assert!(matches!(f[0].control, Control::S { kind: Supervisory::Rr, pf: true, .. }));
        assert!(!f[0].command);
        assert!(matches!(f[1].control, Control::I { ns: 0, poll: false, .. }));
        assert!(matches!(f[2].control, Control::I { ns: 1, .. }));
    }

    #[test]
    fn a_polled_frame_out_of_sequence_gets_rej_at_once() {
        let (_, mut b, now) = connected();
        let mut f = i_frame(&b, 1, b"b");
        f.control = Control::I { ns: 1, nr: 0, poll: true };
        let evs = b.receive(&f, now);
        assert_eq!(kinds(&evs), ["Rej 0"]);
        assert!(matches!(frames(&evs)[0].control, Control::S { pf: true, .. }));
        // The held frame still comes out once 0 arrives.
        assert_eq!(kinds(&b.receive(&i_frame(&b, 0, b"a"), now)), ["data a", "data b", "Rr 2"]);
    }

    #[test]
    fn dm_copies_the_poll_bit_and_disc_while_connecting_is_refused() {
        let (mut a, b) = pair();
        let now = Instant::now();
        // Disconnected: a command without P gets DM with F clear.
        let mut c = Link::new(b.local.clone(), b.remote.clone(), Params::default());
        let f = frames(&c.receive(&i_frame(&c, 0, b"x"), now));
        assert!(matches!(f[0].control, Control::U { kind: Unnumbered::Dm, pf: false }));
        // Connecting: DISC gets DM, and the SABM keeps going.
        a.connect(now);
        let disc = Frame {
            dest: a.local.clone(),
            source: a.remote.clone(),
            digis: vec![],
            command: true,
            control: Control::U { kind: Unnumbered::Disc, pf: true },
            pid: None,
            info: vec![],
        };
        let f = frames(&a.receive(&disc, now));
        assert!(matches!(f[0].control, Control::U { kind: Unnumbered::Dm, pf: true }));
        assert_eq!(a.state(), State::AwaitingConnection);
    }

    #[test]
    fn no_answer_gives_up_after_n2() {
        let (mut a, _) = pair();
        let mut now = Instant::now();
        a.connect(now);
        let mut last = Vec::new();
        for _ in 0..4 {
            now += Duration::from_secs(3);
            last = a.tick(now);
        }
        assert_eq!(last, vec![Event::Disconnected("no answer")]);
        assert_eq!(a.state(), State::Disconnected);
    }

    #[test]
    fn frames_for_a_dead_link_get_dm() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let evs = a.connect(now);
        run(&mut a, &mut b, evs, now, &mut |_| false);
        let i = Frame {
            dest: a.local.clone(),
            source: a.remote.clone(),
            digis: vec![],
            command: true,
            control: Control::I { ns: 0, nr: 0, poll: false },
            pid: Some(PID_NONE),
            info: b"x".to_vec(),
        };
        let mut c = Link::new(a.local.clone(), a.remote.clone(), Params::default());
        let out = c.receive(&i, now);
        assert!(
            matches!(&out[..], [Event::Transmit(f)] if matches!(f.control, Control::U { kind: Unnumbered::Dm, .. }))
        );
    }
}
