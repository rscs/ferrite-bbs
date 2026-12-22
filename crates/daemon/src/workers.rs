//! The daemon's background workers, by name (A34.2): forwarding, expiry,
//! outbound SMTP, APRS-IS, the convers link, White Pages, certificate
//! reloading. Each runs until shutdown. One that ends before then, by
//! returning or panicking, has silently stopped a configured feature: the
//! daemon notices while it serves, logs it, and records it in the registry,
//! which then reports the daemon as not ready.

use std::collections::HashMap;
use std::future::Future;

use tokio::task::{Id, JoinSet};

#[derive(Debug, Default)]
pub struct Workers {
    set: JoinSet<()>,
    names: HashMap<Id, &'static str>,
}

impl Workers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts `work` as the worker called `name`.
    pub fn spawn(&mut self, name: &'static str, work: impl Future<Output = ()> + Send + 'static) {
        let handle = self.set.spawn(work);
        self.names.insert(handle.id(), name);
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// The next worker to end, and how ("returned", "panicked: ..."). Waits
    /// forever if there are none, so it can sit in a `select!`.
    pub async fn next_exit(&mut self) -> (&'static str, String) {
        let Some(done) = self.set.join_next_with_id().await else {
            return std::future::pending().await;
        };
        let (id, how) = match done {
            Ok((id, ())) => (id, "returned".to_string()),
            Err(e) => {
                let id = e.id();
                let how = if e.is_panic() {
                    let payload = e.into_panic();
                    let msg = payload
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    if msg.is_empty() { "panicked".to_string() } else { format!("panicked: {msg}") }
                } else {
                    "was cancelled".to_string()
                };
                (id, how)
            }
        };
        (self.names.remove(&id).unwrap_or("a worker"), how)
    }

    /// At shutdown: waits for the workers until `deadline`.
    pub async fn finish_by(&mut self, deadline: tokio::time::Instant) {
        while let Ok(Some(_)) = tokio::time::timeout_at(deadline, self.set.join_next()).await {}
    }

    pub fn abort_all(&mut self) {
        self.set.abort_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A34.2: an early return and a panic are told apart, by name; a worker
    /// that ends when asked (at shutdown) isn't reported by `next_exit`
    /// because the daemon has stopped watching by then.
    #[tokio::test]
    async fn exits_are_named_and_told_apart() {
        let mut w = Workers::new();
        w.spawn("returns", async {});
        assert_eq!(w.next_exit().await, ("returns", "returned".to_string()));

        w.spawn("panics", async { panic!("out of cheese") });
        assert_eq!(w.next_exit().await, ("panics", "panicked: out of cheese".to_string()));

        let (tx, mut rx) = tokio::sync::watch::channel(false);
        w.spawn("waits", async move {
            let _ = rx.wait_for(|s| *s).await;
        });
        let pending = tokio::time::timeout(std::time::Duration::from_millis(50), w.next_exit());
        assert!(pending.await.is_err(), "still running");
        tx.send(true).unwrap();
        w.finish_by(tokio::time::Instant::now() + std::time::Duration::from_secs(1)).await;
        assert!(w.is_empty(), "finished at shutdown");
    }
}
