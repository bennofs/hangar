//! Admission is per public storage request, before any locks or reservations.
//! The blocking pool executes only admitted work. It never schedules waiters.
use anyhow::{Context, Result, ensure};
use std::{env, sync::Arc};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

struct Admission {
    capacity: Arc<Semaphore>,
    active: Arc<Semaphore>,
}

impl Admission {
    async fn enter(&self) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let slot = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("storage busy"))?;
        // Tokio grants these permits in FIFO order. Keep the capacity permit
        // through completion so only workers + waiters requests can enter.
        let active = self.active.clone().acquire_owned().await?;
        Ok((active, slot))
    }
}

pub struct Storage {
    admission: Admission,
    pool: Runtime,
}

impl Storage {
    pub fn from_env() -> Result<Self> {
        fn setting(key: &str, default: usize) -> Result<usize> {
            match env::var(key) {
                Ok(value) => value.parse().with_context(|| format!("invalid {key}")),
                Err(env::VarError::NotPresent) => Ok(default),
                Err(e) => Err(e.into()),
            }
        }
        Self::new(
            setting("PASIV_STORAGE_WORKERS", 1)?,
            setting("PASIV_STORAGE_WAITERS", 4)?,
        )
    }

    pub fn new(workers: usize, waiters: usize) -> Result<Self> {
        let capacity = workers
            .checked_add(waiters)
            .context("storage capacity overflow")?;
        ensure!(
            workers > 0 && capacity <= Semaphore::MAX_PERMITS,
            "invalid storage capacity"
        );
        Ok(Self {
            admission: Admission {
                capacity: Arc::new(Semaphore::new(capacity)),
                active: Arc::new(Semaphore::new(workers)),
            },
            pool: Builder::new_current_thread()
                .max_blocking_threads(workers)
                .thread_name("pasiv-storage")
                .build()?,
        })
    }

    pub async fn run<T: Send + 'static>(
        &self,
        request: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // Only the calling connection waits. The worker owns both permits
        // through publication or rollback, even if the client disconnects.

        let permits = self.admission.enter().await?;
        self.pool
            .spawn_blocking(move || {
                let _permits = permits;
                request()
            })
            .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context as TaskContext, Poll, Waker};
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn bounded_fifo_skips_cancelled_waiters() -> Result<()> {
        let storage = Storage::new(1, 4)?;
        let gate = &storage.admission;
        let active = storage.pool.block_on(gate.enter())?;
        let mut queue: Vec<_> = (0..4).map(|_| Box::pin(gate.enter())).collect();
        let mut cx = TaskContext::from_waker(Waker::noop());
        for waiter in &mut queue {
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
        }
        let busy = storage
            .pool
            .block_on(storage.run(|| -> Result<()> { panic!("ran without admission") }))
            .unwrap_err();
        assert_eq!(busy.to_string(), "storage busy");
        drop(queue.remove(1));
        let mut last = Box::pin(gate.enter());
        assert!(last.as_mut().poll(&mut cx).is_pending());
        queue.push(last);
        drop(active);
        while !queue.is_empty() {
            for later in &mut queue[1..] {
                assert!(later.as_mut().poll(&mut cx).is_pending());
            }
            assert!(matches!(
                queue.remove(0).as_mut().poll(&mut cx),
                Poll::Ready(Ok(_))
            ));
        }
        assert_eq!(gate.capacity.available_permits(), 5);
        Ok(())
    }

    #[test]
    fn parallel_workers_release_capacity_after_failure() -> Result<()> {
        assert!(Storage::new(0, 4).is_err());
        let storage = Arc::new(Storage::new(2, 0)?);
        let (entered, ready) = mpsc::channel();
        let mut workers = Vec::new();
        for _ in 0..2 {
            let storage = storage.clone();
            let entered = entered.clone();
            let (release, wait) = mpsc::channel();
            workers.push((
                release,
                thread::spawn(move || {
                    storage.pool.block_on(storage.run(move || -> Result<()> {
                        entered.send(())?;
                        wait.recv()?;
                        anyhow::bail!("operation failed")
                    }))
                }),
            ));
        }
        for _ in 0..2 {
            ready.recv_timeout(Duration::from_secs(5))?;
        }
        assert_eq!(
            storage
                .pool
                .block_on(storage.run(|| Ok(())))
                .unwrap_err()
                .to_string(),
            "storage busy"
        );
        for (release, worker) in workers {
            release.send(())?;
            assert_eq!(
                worker.join().unwrap().unwrap_err().to_string(),
                "operation failed"
            );
        }
        storage.pool.block_on(storage.run(|| Ok(())))
    }
}
