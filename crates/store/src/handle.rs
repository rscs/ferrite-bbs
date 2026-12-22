//! An async handle to the store for network services.
//!
//! The store lives on one dedicated thread, so SQLite never runs on the async
//! runtime and writes are naturally serialized. Callers send closures to that
//! thread and await the result. Cloning the handle is cheap.
//!
//! Admission is bounded (F123): a job waits for one of
//! [`DEFAULT_CAPACITY`] places before it's queued, so a flood of callers
//! waits in their own tasks, where giving up costs the worker nothing.
//! Two kinds of job:
//! - [`read`](StoreHandle::read) gets `&Store`, so it can't change anything,
//!   and is skipped if its caller has gone before it starts;
//! - [`call`](StoreHandle::call) may write. Once admitted it runs to the end
//!   whether or not its caller still waits: a caller that goes away doesn't
//!   learn the outcome, but the store doesn't half-do it. What must be known
//!   afterwards is recorded in the database itself (the forward queue's
//!   states, say).
//!
//! [`shutdown`](StoreHandle::shutdown) and the liveness check never wait for
//! a place.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::Store;

/// Jobs queued or running at once, by default.
pub const DEFAULT_CAPACITY: usize = 256;

/// A job runs on the store and returns how to hand its result over, if it
/// has one. The worker does that only after it has finished the job's
/// bookkeeping (no longer running, its place given back), so a caller that
/// has its answer never sees the job still counted.
type Job = Box<dyn FnOnce(&mut Store) -> Option<Reply> + Send>;
type Reply = Box<dyn FnOnce() + Send>;

enum Msg {
    /// A job, when it was queued, and its place (given back when it's done).
    Job(Job, Instant, OwnedSemaphorePermit),
    /// Finish what came before, close the database, and end the thread.
    Stop,
}

#[derive(Debug, Clone)]
pub struct StoreHandle {
    jobs: mpsc::Sender<Msg>,
    /// The store thread is running: cleared when it ends, however it ends.
    alive: Arc<AtomicBool>,
    places: Arc<Semaphore>,
    capacity: usize,
    stats: Arc<Counters>,
}

/// What [`StoreHandle::stats`] reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Places for jobs, queued or running.
    pub capacity: usize,
    /// Jobs queued, not yet started.
    pub queued: usize,
    /// How long the job now running has run, if one is.
    pub running_ms: Option<u64>,
    /// The longest any job waited in the queue before it started.
    pub max_wait_ms: u64,
    /// Reads skipped because their callers had gone.
    pub skipped: u64,
    /// `try_read`s refused because every place was taken.
    pub refused: u64,
}

#[derive(Debug, Default)]
struct Counters {
    queued: AtomicUsize,
    running_since: Mutex<Option<Instant>>,
    max_wait_ms: AtomicU64,
    skipped: AtomicU64,
    refused: AtomicU64,
}

/// Every place was taken, and the caller asked not to wait.
#[derive(Debug, thiserror::Error)]
#[error("the store is busy")]
pub struct StoreBusy;

/// Clears `alive` when the thread ends, by return or by unwinding.
struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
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
    pub fn spawn(store: Store) -> Self {
        Self::spawn_with(store, DEFAULT_CAPACITY)
    }

    /// [`spawn`](Self::spawn), with room for `capacity` jobs at once.
    pub fn spawn_with(mut store: Store, capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel::<Msg>();
        let alive = Arc::new(AtomicBool::new(true));
        let running = Running(alive.clone());
        let stats = Arc::new(Counters::default());
        let worker = stats.clone();
        std::thread::Builder::new()
            .name("ferrite-store".into())
            .spawn(move || {
                let _running = running;
                for msg in rx {
                    let Msg::Job(job, queued_at, place) = msg else { break };
                    worker.queued.fetch_sub(1, Ordering::SeqCst);
                    let waited = queued_at.elapsed().as_millis() as u64;
                    worker.max_wait_ms.fetch_max(waited, Ordering::SeqCst);
                    *worker.running_since.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(Instant::now());
                    let ran =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut store)));
                    *worker.running_since.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    drop(place);
                    match ran {
                        Ok(Some(reply)) => reply(),
                        Ok(None) => {}
                        // Its result sender went with the unwinding, so the
                        // caller hears StoreGone.
                        Err(_) => {
                            tracing::error!("store: a job panicked; its changes were rolled back")
                        }
                    }
                }
            })
            .expect("spawning the store thread");
        let capacity = capacity.max(1);
        Self { jobs: tx, alive, places: Arc::new(Semaphore::new(capacity)), capacity, stats }
    }

    /// Whether the store thread is running.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Ends the store thread after the jobs already given, closing the
    /// database. Calls after it fail with [`StoreGone`]. Never waits for a
    /// place.
    pub fn shutdown(&self) {
        let _ = self.jobs.send(Msg::Stop);
    }

    /// Queue depth, the running job's age, the longest wait, and what was
    /// skipped or refused. Reads counters only; never waits.
    pub fn stats(&self) -> StoreStats {
        let s = &self.stats;
        StoreStats {
            capacity: self.capacity,
            queued: s.queued.load(Ordering::SeqCst),
            running_ms: s
                .running_since
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .map(|t| t.elapsed().as_millis() as u64),
            max_wait_ms: s.max_wait_ms.load(Ordering::SeqCst),
            skipped: s.skipped.load(Ordering::SeqCst),
            refused: s.refused.load(Ordering::SeqCst),
        }
    }

    fn send(&self, job: Job, place: OwnedSemaphorePermit) -> Result<(), StoreGone> {
        self.stats.queued.fetch_add(1, Ordering::SeqCst);
        self.jobs.send(Msg::Job(job, Instant::now(), place)).map_err(|_| {
            self.stats.queued.fetch_sub(1, Ordering::SeqCst);
            StoreGone
        })
    }

    async fn place(&self) -> Result<OwnedSemaphorePermit, StoreGone> {
        if !self.is_alive() {
            return Err(StoreGone);
        }
        self.places.clone().acquire_owned().await.map_err(|_| StoreGone)
    }

    /// Runs `f`, which may write, on the store thread and returns its
    /// result. Waits for a place first. Once it has one, `f` runs to the
    /// end even if this future is dropped: see the module docs.
    pub async fn call<R, F>(&self, f: F) -> Result<R, StoreGone>
    where
        R: Send + 'static,
        F: FnOnce(&mut Store) -> R + Send + 'static,
    {
        let place = self.place().await?;
        let (done, result) = oneshot::channel();
        let job: Job = Box::new(move |store| {
            let r = f(store);
            Some(Box::new(move || {
                let _ = done.send(r);
            }))
        });
        self.send(job, place)?;
        result.await.map_err(|_| StoreGone)
    }

    /// Runs `f`, a read, on the store thread and returns its result. Waits
    /// for a place first. If this future is dropped before `f` starts, `f`
    /// is skipped: nobody wants its answer.
    pub async fn read<R, F>(&self, f: F) -> Result<R, StoreGone>
    where
        R: Send + 'static,
        F: FnOnce(&Store) -> R + Send + 'static,
    {
        let place = self.place().await?;
        self.read_in(place, f).await
    }

    /// [`read`](Self::read), but refused at once with [`StoreBusy`] when
    /// every place is taken, for callers that mustn't queue behind a busy
    /// store (status pages, say).
    pub async fn try_read<R, F>(&self, f: F) -> Result<Result<R, StoreGone>, StoreBusy>
    where
        R: Send + 'static,
        F: FnOnce(&Store) -> R + Send + 'static,
    {
        match self.places.clone().try_acquire_owned() {
            Ok(place) => Ok(self.read_in(place, f).await),
            Err(_) => {
                self.stats.refused.fetch_add(1, Ordering::SeqCst);
                Err(StoreBusy)
            }
        }
    }

    async fn read_in<R, F>(&self, place: OwnedSemaphorePermit, f: F) -> Result<R, StoreGone>
    where
        R: Send + 'static,
        F: FnOnce(&Store) -> R + Send + 'static,
    {
        let (done, result) = oneshot::channel();
        let stats = self.stats.clone();
        let job: Job = Box::new(move |store| {
            if done.is_closed() {
                stats.skipped.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            let r = f(store);
            Some(Box::new(move || {
                let _ = done.send(r);
            }))
        });
        self.send(job, place)?;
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

    /// F123: with a paused worker and a small capacity, reads whose callers
    /// gave up are skipped, a write admitted before them still runs, a
    /// caller beyond capacity waits (and gives up for free), `try_read` is
    /// refused, and everything recovers once the worker goes on.
    #[test]
    fn admission_is_bounded_and_abandoned_reads_are_skipped() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{Context, Waker};
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let handle = StoreHandle::spawn_with(Store::open_in_memory().unwrap(), 4);
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let (ready, started) = std::sync::mpsc::channel::<()>();
        let blocker = handle.clone();
        let blocked = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(blocker.call(move |_| {
                ready.send(()).unwrap();
                gate.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            }))
            .unwrap();
        });
        started.recv().unwrap();

        let ran = Arc::new(AtomicUsize::new(0));
        let cx = &mut Context::from_waker(Waker::noop());
        // Two reads, admitted and then abandoned.
        for _ in 0..2 {
            let r = ran.clone();
            let mut job = Box::pin(handle.read(move |_| {
                r.fetch_add(1, Ordering::SeqCst);
            }));
            assert!(job.as_mut().poll(cx).is_pending());
            drop(job);
        }
        // A write, admitted and then abandoned: it runs anyway.
        let wrote = Arc::new(AtomicUsize::new(0));
        let w = wrote.clone();
        let mut write = Box::pin(handle.call(move |s| {
            s.transaction(|tx| tx.ensure_area("kept", None, crate::AreaKind::Public, true))
                .unwrap();
            w.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(write.as_mut().poll(cx).is_pending());
        drop(write);
        assert_eq!(handle.stats().queued, 3);
        // Every place is taken (the blocker, two reads, the write): a fifth
        // waits without being queued, and try_read is refused.
        let mut waiting = Box::pin(handle.read(|_| ()));
        assert!(waiting.as_mut().poll(cx).is_pending());
        assert_eq!(handle.stats().queued, 3, "waiting for a place, not queued");
        drop(waiting);
        assert!(rt.block_on(handle.try_read(|_| ())).is_err());
        assert!(handle.stats().running_ms.is_some(), "the blocker is running");

        release.send(()).unwrap();
        blocked.join().unwrap();
        let areas = rt.block_on(handle.read(|s| s.count(Table::Areas))).unwrap().unwrap();
        assert_eq!(areas, 1, "the abandoned write ran");
        assert_eq!(wrote.load(Ordering::SeqCst), 1);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "the abandoned reads were skipped");
        let stats = handle.stats();
        assert_eq!((stats.queued, stats.skipped, stats.refused), (0, 2, 1));
        assert_eq!(stats.running_ms, None);
        assert!(rt.block_on(handle.try_read(|_| ())).is_ok(), "recovered");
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
