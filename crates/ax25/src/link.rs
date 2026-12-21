//! The AX.25 connected-mode data link, modulo 8 (AX.25 v2.0 behavior, as JNOS
//! runs it by default), as a sans-IO state machine.
//!
//! Feed it received frames and the time; it returns what to transmit and what
//! happened. The caller owns all I/O and timers, so the logic (sequence numbers,
//! acknowledgements, retransmission, window) can be tested deterministically.
//!
//! Simplifications, chosen for interop with a single well-behaved neighbor:
//! every in-sequence I frame is acknowledged at once with RR, and T1 expiry
//! retransmits every unacknowledged frame (go-back-N).
//!
//! Receiving is more forgiving than v2.0 asks, because AXIP over the internet
//! reorders: a capture of the live link showed frames arriving in the same
//! burst out of order, and JNOS answering each with REJ, which made the peer
//! resend its whole window, which arrived reordered again. So:
//! - a frame ahead of sequence is held, not dropped, and REJ waits
//!   [`REJ_HOLD`] for the missing one. If it comes, everything held is
//!   delivered and one RR acknowledges it all (a cumulative N(R) is always
//!   valid). If not, one REJ asks for it.
//! - a duplicate (a frame already delivered, sent again) is dropped and
//!   answered with RR, never REJ.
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
    retries: u32,
    rej_sent: bool,
    /// When to send REJ if a gap is still open.
    rej_deadline: Option<Instant>,
    /// Frames received ahead of sequence, by N(S): (pid, info).
    held: [Option<(u8, Vec<u8>)>; 8],
    /// The info of the last frame delivered with each N(S), to recognize a
    /// resent one.
    delivered: [Option<Vec<u8>>; 8],
    /// An RR already answers the current run of duplicates.
    dup_answered: bool,
    peer_busy: bool,
}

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
            delivered: Default::default(),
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

    fn reset(&mut self) {
        self.vs = 0;
        self.vr = 0;
        self.va = 0;
        self.unacked.clear();
        self.retries = 0;
        self.rej_sent = false;
        self.rej_deadline = None;
        self.held = Default::default();
        self.delivered = Default::default();
        self.dup_answered = false;
        self.peer_busy = false;
        self.t1_deadline = None;
    }

    fn rr(&self, pf: bool) -> Event {
        Event::Transmit(self.frame(
            false,
            Control::S { kind: Supervisory::Rr, nr: self.vr, pf },
            None,
            vec![],
        ))
    }

    /// Delivers the in-sequence frame and any held ones that follow it.
    fn deliver(&mut self, pid: u8, data: Vec<u8>, out: &mut Vec<Event>) {
        let (mut pid, mut data) = (pid, data);
        loop {
            let ns = usize::from(self.vr);
            self.held[ns] = None;
            self.delivered[ns] = Some(data.clone());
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
        vec![Event::Transmit(self.frame(
            true,
            Control::U { kind: Unnumbered::Sabm, pf: true },
            None,
            vec![],
        ))]
    }

    /// Starts an orderly disconnect.
    pub fn disconnect(&mut self, now: Instant) -> Vec<Event> {
        if self.state == State::Disconnected {
            return vec![];
        }
        self.state = State::AwaitingRelease;
        self.retries = 0;
        self.t1_deadline = Some(now + self.params.t1);
        vec![Event::Transmit(self.frame(
            true,
            Control::U { kind: Unnumbered::Disc, pf: true },
            None,
            vec![],
        ))]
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

    /// Acknowledges everything before `nr`.
    fn ack(&mut self, nr: u8, now: Instant) {
        // Only accept N(R) within the outstanding range.
        let valid = (nr.wrapping_sub(self.va) & 7) <= self.outstanding();
        if !valid {
            return;
        }
        while self.va != nr {
            self.unacked.pop_front();
            self.va = (self.va + 1) & 7;
            self.retries = 0;
        }
        self.t1_deadline = if self.unacked.is_empty() { None } else { Some(now + self.params.t1) };
    }

    /// Handles a received frame addressed to this link.
    pub fn receive(&mut self, f: &Frame, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        match (self.state, f.control) {
            (_, Control::U { kind: Unnumbered::Sabm | Unnumbered::Sabme, pf }) => {
                // A new connection, or the peer resetting the link.
                let was_up = self.state == State::Connected;
                self.reset();
                self.state = State::Connected;
                out.push(Event::Transmit(self.frame(
                    false,
                    Control::U { kind: Unnumbered::Ua, pf },
                    None,
                    vec![],
                )));
                if !was_up {
                    out.push(Event::Connected);
                }
                out.extend(self.pump(now));
            }
            (State::AwaitingConnection, Control::U { kind: Unnumbered::Ua, .. }) => {
                self.state = State::Connected;
                self.t1_deadline = None;
                self.retries = 0;
                out.push(Event::Connected);
                out.extend(self.pump(now));
            }
            (State::AwaitingConnection, Control::U { kind: Unnumbered::Dm, .. }) => {
                self.state = State::Disconnected;
                self.t1_deadline = None;
                out.push(Event::Disconnected("connection refused"));
            }
            (State::AwaitingRelease, Control::U { kind: Unnumbered::Ua | Unnumbered::Dm, .. }) => {
                self.state = State::Disconnected;
                self.t1_deadline = None;
                out.push(Event::Disconnected("disconnected"));
            }
            (_, Control::U { kind: Unnumbered::Disc, pf }) => {
                let resp =
                    if self.state == State::Disconnected { Unnumbered::Dm } else { Unnumbered::Ua };
                out.push(Event::Transmit(self.frame(
                    false,
                    Control::U { kind: resp, pf },
                    None,
                    vec![],
                )));
                if self.state != State::Disconnected {
                    self.state = State::Disconnected;
                    self.t1_deadline = None;
                    out.push(Event::Disconnected("disconnected by peer"));
                }
            }
            (State::Connected, Control::U { kind: Unnumbered::Dm | Unnumbered::Frmr, .. }) => {
                self.state = State::Disconnected;
                self.t1_deadline = None;
                out.push(Event::Disconnected("link reset by peer"));
            }
            (State::Connected, Control::I { ns, nr, poll }) => {
                self.ack(nr, now);
                let pid = f.pid.unwrap_or(crate::frame::PID_NONE);
                if ns == self.vr {
                    self.deliver(pid, f.info.clone(), &mut out);
                    if self.held.iter().all(Option::is_none) {
                        // The gap, if there was one, is closed.
                        self.rej_sent = false;
                        self.rej_deadline = None;
                    } else if !self.rej_sent && self.rej_deadline.is_none() {
                        self.rej_deadline = Some(now + REJ_HOLD);
                    }
                    out.push(self.rr(poll));
                } else if self.delivered[usize::from(ns)].as_deref() == Some(&f.info[..]) {
                    // Sent again, but we have it. One RR per run of these tells
                    // the peer where we are; REJ would make it resend again.
                    if poll || !self.dup_answered {
                        self.dup_answered = true;
                        out.push(self.rr(poll));
                    }
                } else {
                    // Ahead of sequence: keep it, in case the missing one is
                    // only late.
                    self.held[usize::from(ns)] = Some((pid, f.info.clone()));
                    if !self.rej_sent && self.rej_deadline.is_none() {
                        self.rej_deadline = Some(now + REJ_HOLD);
                    }
                    if poll {
                        out.push(self.rr(true));
                    }
                }
                out.extend(self.pump(now));
            }
            (State::Connected, Control::S { kind, nr, pf }) => {
                self.ack(nr, now);
                match kind {
                    Supervisory::Rnr => self.peer_busy = true,
                    Supervisory::Rej => {
                        self.peer_busy = false;
                        out.extend(self.retransmit(now));
                    }
                    _ => self.peer_busy = false,
                }
                if f.command && pf {
                    // A poll: answer with our state.
                    out.push(Event::Transmit(self.frame(
                        false,
                        Control::S { kind: Supervisory::Rr, nr: self.vr, pf: true },
                        None,
                        vec![],
                    )));
                }
                out.extend(self.pump(now));
            }
            // I or S frames on a link that isn't up: tell the peer.
            (State::Disconnected, Control::I { .. } | Control::S { .. }) if f.command => {
                out.push(Event::Transmit(self.frame(
                    false,
                    Control::U { kind: Unnumbered::Dm, pf: true },
                    None,
                    vec![],
                )));
            }
            _ => {}
        }
        out
    }

    /// Resends every unacknowledged frame, the first with a poll.
    fn retransmit(&mut self, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        for (i, (ns, pid, data)) in self.unacked.iter().enumerate() {
            let control = Control::I { ns: *ns, nr: self.vr, poll: i == 0 };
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
            if self.state == State::Connected && !self.rej_sent {
                self.rej_sent = true;
                out.push(Event::Transmit(self.frame(
                    false,
                    Control::S { kind: Supervisory::Rej, nr: self.vr, pf: false },
                    None,
                    vec![],
                )));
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
        self.retries += 1;
        if self.retries > self.params.n2 {
            let was = self.state;
            self.state = State::Disconnected;
            self.t1_deadline = None;
            let mut out = Vec::new();
            if was == State::Connected {
                out.push(Event::Transmit(self.frame(
                    true,
                    Control::U { kind: Unnumbered::Disc, pf: true },
                    None,
                    vec![],
                )));
            }
            out.push(Event::Disconnected(match was {
                State::AwaitingConnection => "no answer",
                _ => "link failed: too many retries",
            }));
            return out;
        }
        self.t1_deadline = Some(now + self.params.t1);
        match self.state {
            State::AwaitingConnection => {
                vec![Event::Transmit(self.frame(
                    true,
                    Control::U { kind: Unnumbered::Sabm, pf: true },
                    None,
                    vec![],
                ))]
            }
            State::AwaitingRelease => {
                vec![Event::Transmit(self.frame(
                    true,
                    Control::U { kind: Unnumbered::Disc, pf: true },
                    None,
                    vec![],
                ))]
            }
            State::Connected if !self.unacked.is_empty() => self.retransmit(now),
            _ => {
                self.t1_deadline = None;
                vec![]
            }
        }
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
