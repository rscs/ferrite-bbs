//! An async handle to the store for network services.
//!
//! The store lives on one dedicated thread, so SQLite never runs on the async
//! runtime and writes are naturally serialized. Callers send closures to that
//! thread and await the result. Cloning the handle is cheap.

use std::sync::mpsc;

use tokio::sync::oneshot;

use crate::Store;

type Job = Box<dyn FnOnce(&mut Store) + Send>;

#[derive(Debug, Clone)]
pub struct StoreHandle {
    jobs: mpsc::Sender<Job>,
}

/// The store thread has stopped (it panicked, or every handle was dropped).
#[derive(Debug, thiserror::Error)]
#[error("the store thread has stopped")]
pub struct StoreGone;

impl StoreHandle {
    /// Moves `store` onto a new thread and returns a handle to it. The thread ends
    /// when the last handle is dropped.
    pub fn spawn(mut store: Store) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("ferrite-store".into())
            .spawn(move || {
                for job in rx {
                    job(&mut store);
                }
            })
            .expect("spawning the store thread");
        Self { jobs: tx }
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
        self.jobs.send(job).map_err(|_| StoreGone)?;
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
}
