//! Keeping track of something that keeps failing, so a background task can
//! say so without flooding the log: warn on the first failure, then at most
//! every so often while it goes on, and say when it's working again.
//!
//! The caller logs; this only decides when. Times are passed in, so it's
//! testable without waiting.

use std::time::{Duration, Instant};

/// What to tell the operator now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Say {
    /// Nothing new.
    Nothing,
    /// It's failing (for the first time, or still, after `every`). `since`
    /// is how long it has been failing; `repeats` how many failures there
    /// have been since the last warning.
    Failing { since: Duration, repeats: u64 },
    /// It's working again after failing for this long.
    Recovered { after: Duration },
}

/// The state of one repeated operation.
#[derive(Debug, Clone)]
pub struct Trouble {
    every: Duration,
    failing_since: Option<Instant>,
    warned_at: Option<Instant>,
    unwarned: u64,
    last_ok: Option<Instant>,
}

impl Trouble {
    /// Warn at most once per `every` while it keeps failing.
    pub fn new(every: Duration) -> Self {
        Self { every, failing_since: None, warned_at: None, unwarned: 0, last_ok: None }
    }

    /// It failed at `now`.
    pub fn failed(&mut self, now: Instant) -> Say {
        let since = *self.failing_since.get_or_insert(now);
        self.unwarned += 1;
        match self.warned_at {
            Some(t) if now.duration_since(t) < self.every => Say::Nothing,
            _ => {
                self.warned_at = Some(now);
                let repeats = std::mem::take(&mut self.unwarned);
                Say::Failing { since: now.duration_since(since), repeats }
            }
        }
    }

    /// It worked at `now`.
    pub fn ok(&mut self, now: Instant) -> Say {
        self.last_ok = Some(now);
        self.warned_at = None;
        self.unwarned = 0;
        match self.failing_since.take() {
            Some(since) => Say::Recovered { after: now.duration_since(since) },
            None => Say::Nothing,
        }
    }

    /// Whether it's failing now.
    pub fn failing(&self) -> bool {
        self.failing_since.is_some()
    }

    /// When it last worked, if it has.
    pub fn last_ok(&self) -> Option<Instant> {
        self.last_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_then_quiets_then_recovers() {
        let t0 = Instant::now();
        let mut t = Trouble::new(Duration::from_secs(600));
        assert_eq!(t.ok(t0), Say::Nothing);
        assert_eq!(t.failed(t0), Say::Failing { since: Duration::ZERO, repeats: 1 });
        assert_eq!(t.failed(t0 + Duration::from_secs(60)), Say::Nothing, "not again so soon");
        assert_eq!(t.failed(t0 + Duration::from_secs(120)), Say::Nothing);
        assert!(t.failing());
        assert_eq!(
            t.failed(t0 + Duration::from_secs(700)),
            Say::Failing { since: Duration::from_secs(700), repeats: 3 },
            "and again after ten minutes, with the count"
        );
        assert_eq!(
            t.ok(t0 + Duration::from_secs(800)),
            Say::Recovered { after: Duration::from_secs(800) }
        );
        assert!(!t.failing());
        assert_eq!(t.last_ok(), Some(t0 + Duration::from_secs(800)));
        assert_eq!(
            t.failed(t0 + Duration::from_secs(801)),
            Say::Failing { since: Duration::ZERO, repeats: 1 }
        );
    }
}
