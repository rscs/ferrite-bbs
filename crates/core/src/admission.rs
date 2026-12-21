//! Places for connections, counted (F124): a limit per service under an
//! overall one. A [`Ticket`] holds a place in an [`Admission`] and in each of
//! its parents, all or none, and gives them back when it's dropped: on a
//! clean close, an error, or a cancelled task alike. Admission never waits:
//! a connection with no place is turned away at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// A counted set of places, possibly inside a larger one.
#[derive(Debug)]
pub struct Admission {
    name: String,
    limit: usize,
    active: AtomicUsize,
    refused: AtomicU64,
    parent: Option<Arc<Admission>>,
}

/// How full an [`Admission`] is.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdmissionStats {
    pub name: String,
    pub limit: usize,
    pub active: usize,
    /// Turned away since startup, here (not counting a parent's refusals).
    pub refused: u64,
}

/// A place held; given back on drop.
#[derive(Debug)]
pub struct Ticket {
    held: Vec<Arc<Admission>>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        for a in &self.held {
            a.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Admission {
    /// Top-level places: `limit` at once (at least one).
    pub fn new(name: impl Into<String>, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            limit: limit.max(1),
            active: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            parent: None,
        })
    }

    /// Places inside this one: a ticket needs room in both.
    pub fn child(self: &Arc<Self>, name: impl Into<String>, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            limit: limit.max(1),
            active: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            parent: Some(self.clone()),
        })
    }

    /// Takes a place here and in every parent, or none: `None` if any is
    /// full, counted as refused where it was.
    pub fn try_admit(self: &Arc<Self>) -> Option<Ticket> {
        let mut held = Vec::new();
        let mut at = Some(self.clone());
        while let Some(a) = at {
            let taken = a
                .active
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < a.limit).then_some(n + 1))
                .is_ok();
            if !taken {
                a.refused.fetch_add(1, Ordering::SeqCst);
                // Dropping what was taken so far gives it back.
                drop(Ticket { held });
                return None;
            }
            at = a.parent.clone();
            held.push(a);
        }
        Some(Ticket { held })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn stats(&self) -> AdmissionStats {
        AdmissionStats {
            name: self.name.clone(),
            limit: self.limit,
            active: self.active.load(Ordering::SeqCst),
            refused: self.refused.load(Ordering::SeqCst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_counted_and_given_back() {
        let all = Admission::new("all", 3);
        let a = all.child("a", 2);
        let b = all.child("b", 2);
        let a1 = a.try_admit().unwrap();
        let a2 = a.try_admit().unwrap();
        assert!(a.try_admit().is_none(), "a is full");
        let b1 = b.try_admit().unwrap();
        assert!(b.try_admit().is_none(), "the overall limit is reached");
        assert_eq!(all.stats().active, 3);
        assert_eq!(b.stats().active, 1, "a refusal above gives back the place below");
        assert_eq!((a.stats().refused, b.stats().refused, all.stats().refused), (1, 0, 1));
        drop(a1);
        let b2 = b.try_admit().unwrap();
        assert_eq!((all.stats().active, a.stats().active, b.stats().active), (3, 1, 2));
        drop((a2, b1, b2));
        assert_eq!(all.stats().active, 0);
    }
}
