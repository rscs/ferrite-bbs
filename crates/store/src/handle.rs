//! An async handle to the store for network services.
//!
//! The store lives on one dedicated thread, so SQLite never runs on the async
//! runtime and writes are naturally serialized. Callers send closures to that
//! thread and await the result. Cloning the handle is cheap.

use std::sync::mpsc;

use tokio::sync::oneshot;

use crate::Store;

type Job = Box<dyn FnOnce(&mut Store) + Send>;

enum Msg {
    Job(Job),
    /// Finish what came before, close the database, and end the thread.
    Stop,
}

#[derive(Debug, Clone)]
pub struct StoreHandle {
    jobs: mpsc::Sender<Msg>,
    /// The store thread is running: cleared when it ends, however it ends.
    alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Clears `alive` when the thread ends, by return or by unwinding.
struct Running(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The store thread has stopped (it panicked, or every handle was dropped).
#[derive(Debug, thiserror::Error)]
#[error("the store thread has stopped")]
pub struct StoreGone;

impl StoreHandle {
    /// Moves `store` onto a new thread and returns a handle to it. The thread ends
    /// when the last handle is dropped.
    ///
    /// A job that panics fails alone: its transaction, if any, rolls back as
    /// it unwinds, its caller gets [`StoreGone`], and the jobs after it run
    /// (F85). Nothing is retried.
    pub fn spawn(mut store: Store) -> Self {
        let (tx, rx) = mpsc::channel::<Msg>();
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let running = Running(alive.clone());
        std::thread::Builder::new()
            .name("ferrite-store".into())
            .spawn(move || {
                let _running = running;
                for msg in rx {
                    let Msg::Job(job) = msg else { break };
                    let ran =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut store)));
                    if ran.is_err() {
                        tracing::error!("store: a job panicked; its changes were rolled back");
                    }
                }
            })
            .expect("spawning the store thread");
        Self { jobs: tx, alive }
    }

    /// Whether the store thread is running.
    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Ends the store thread after the jobs already given, closing the
    /// database. Calls after it fail with [`StoreGone`].
    pub fn shutdown(&self) {
        let _ = self.jobs.send(Msg::Stop);
    }

    /// Runs `f` on the store thread and returns its result.
    pub async fn call<R, F>(&self, f: F) -> Result<R, StoreGone>
    where
        R: Send + 'static,
        F: FnOnce(&mut Store) -> R + Send + 'static,
    {
        let (done, result) = oneshot::channel();
        let job: Job = Box::new(move |store| {
            let _ = done.send(f(store));
        });
        self.jobs.send(Msg::Job(job)).map_err(|_| StoreGone)?;
        result.await.map_err(|_| StoreGone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Table;

    #[test]
    fn calls_run_on_the_store_thread() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let handle = StoreHandle::spawn(Store::open_in_memory().unwrap());
        let thread =
            rt.block_on(handle.call(|_| std::thread::current().name().map(String::from))).unwrap();
        assert_eq!(thread.as_deref(), Some("ferrite-store"));
        let n = rt.block_on(handle.call(|s| s.count(Table::Users))).unwrap().unwrap();
        assert_eq!(n, 0);
    }

    /// F85: a job that panics fails alone; its transaction rolls back, and
    /// the store goes on.
    #[test]
    fn a_panicking_job_fails_alone() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let handle = StoreHandle::spawn(Store::open_in_memory().unwrap());
        let failed = rt.block_on(handle.call(|s| {
            let _ = s.transaction(|tx| {
                tx.ensure_area("doomed", None, crate::AreaKind::Public, true)?;
                panic!("a bug");
                #[allow(unreachable_code)]
                Ok(())
            });
        }));
        assert!(failed.is_err(), "its caller is told");
        assert!(handle.is_alive());
        let areas = rt.block_on(handle.call(|s| s.count(Table::Areas))).unwrap().unwrap();
        assert_eq!(areas, 0, "rolled back");
    }

    #[test]
    fn shutdown_ends_the_thread() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let handle = StoreHandle::spawn(Store::open_in_memory().unwrap());
        assert!(rt.block_on(handle.call(|s| s.count(Table::Users))).is_ok());
        handle.shutdown();
        for _ in 0..100 {
            if !handle.is_alive() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!handle.is_alive());
        assert!(rt.block_on(handle.call(|s| s.count(Table::Users))).is_err());
    }
}
