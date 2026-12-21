//! [`Live`]: a shared value that can be replaced while it's in use, for
//! configuration that reloads without a restart.
//!
//! Readers take a snapshot with [`Live::get`] and keep using it as long as
//! they like: a reload doesn't change what an operation already in progress
//! sees, only what the next one gets. Clones share the same value.

use std::fmt;
use std::sync::{Arc, RwLock};

pub struct Live<T>(Arc<RwLock<Arc<T>>>);

impl<T> Live<T> {
    pub fn new(value: T) -> Self {
        Self::from_arc(Arc::new(value))
    }

    pub fn from_arc(value: Arc<T>) -> Self {
        Self(Arc::new(RwLock::new(value)))
    }

    /// The current value: a snapshot that a later [`set`](Self::set) won't
    /// change.
    pub fn get(&self) -> Arc<T> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the value for everyone who shares it.
    pub fn set(&self, value: T) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(value);
    }
}

impl<T> Clone for Live<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: fmt::Debug> fmt::Debug for Live<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Live").field(&self.get()).finish()
    }
}

impl<T: Default> Default for Live<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_and_snapshots_stay() {
        let a = Live::new(1);
        let b = a.clone();
        let before = a.get();
        b.set(2);
        assert_eq!((*before, *a.get()), (1, 2));
    }
}
