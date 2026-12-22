//! Which partners are in a forwarding session now, in either direction.
//!
//! The scheduler doesn't call a partner that's already in a session with us,
//! whether we called it or it called in: a second session would only offer
//! the same messages again (the BID check keeps that safe, but it's wasted).
//! A partner calling in is never turned away for it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// The partners in session, shared by everything that forwards.
#[derive(Debug, Clone, Default)]
pub struct Sessions(Arc<Mutex<BTreeSet<String>>>);

impl Sessions {
    /// Marks `call` in session until the guard is dropped. `None` if it
    /// already is.
    pub fn begin(&self, call: &str) -> Option<InSession> {
        let call = call.to_ascii_uppercase();
        let inserted = self.lock().insert(call.clone());
        inserted.then(|| InSession { sessions: self.clone(), call })
    }

    /// Whether `call` is in session now.
    pub fn contains(&self, call: &str) -> bool {
        self.lock().contains(&call.to_ascii_uppercase())
    }

    /// The partners in session now.
    pub fn list(&self) -> Vec<String> {
        self.lock().iter().cloned().collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A partner's session; dropping it ends it.
#[derive(Debug)]
pub struct InSession {
    sessions: Sessions,
    call: String,
}

impl Drop for InSession {
    fn drop(&mut self) {
        self.sessions.lock().remove(&self.call);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_session_per_partner_until_it_ends() {
        let s = Sessions::default();
        let first = s.begin("q2xyz").expect("free");
        assert!(s.contains("Q2XYZ"));
        assert!(s.begin("Q2XYZ").is_none(), "already in session");
        let other = s.begin("Q3DEF").expect("another partner");
        assert_eq!(s.list(), ["Q2XYZ", "Q3DEF"]);
        drop(first);
        assert!(!s.contains("Q2XYZ"));
        assert!(s.begin("Q2XYZ").is_some());
        drop(other);
    }
}
