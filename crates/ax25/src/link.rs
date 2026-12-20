//! The AX.25 connected-mode data link, modulo 8 (AX.25 v2.0 behavior, as JNOS
//! runs it by default), as a sans-IO state machine.
//!
//! Feed it received frames and the time; it returns what to transmit and what
//! happened. The caller owns all I/O and timers, so the logic (sequence numbers,
//! acknowledgements, retransmission, window) can be tested deterministically.
//!
//! Simplifications, chosen for interop with a single well-behaved neighbor:
//! every in-sequence I frame is acknowledged at once with RR, an out-of-sequence
//! one triggers a single REJ, and T1 expiry retransmits every unacknowledged
//! frame (go-back-N).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::frame::{Address, Control, Frame, Supervisory, Unnumbered};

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
            peer_busy: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// When `tick` next needs calling, if a timer is running.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.t1_deadline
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
        self.peer_busy = false;
        self.t1_deadline = None;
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
                if ns == self.vr {
                    self.vr = (self.vr + 1) & 7;
                    self.rej_sent = false;
                    out.push(Event::Data {
                        pid: f.pid.unwrap_or(crate::frame::PID_NONE),
                        data: f.info.clone(),
                    });
                    out.push(Event::Transmit(self.frame(
                        false,
                        Control::S { kind: Supervisory::Rr, nr: self.vr, pf: poll },
                        None,
                        vec![],
                    )));
                } else if !self.rej_sent {
                    self.rej_sent = true;
                    out.push(Event::Transmit(self.frame(
                        false,
                        Control::S { kind: Supervisory::Rej, nr: self.vr, pf: poll },
                        None,
                        vec![],
                    )));
                } else if poll {
                    out.push(Event::Transmit(self.frame(
                        false,
                        Control::S { kind: Supervisory::Rr, nr: self.vr, pf: true },
                        None,
                        vec![],
                    )));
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
        match self.t1_deadline {
            Some(d) if now >= d => {}
            _ => return vec![],
        }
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

        // Drop the second I frame once: B sends REJ, A resends.
        let mut dropped = false;
        let evs = a.send(PID_NONE, b"abcdefghijkl", now);
        let (_, got_b, _) = run(&mut a, &mut b, evs, now, &mut |f| {
            let hit = !dropped && matches!(f.control, Control::I { ns: 1, .. });
            dropped |= hit;
            hit
        });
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
