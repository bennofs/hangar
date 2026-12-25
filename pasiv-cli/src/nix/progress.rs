//! One clock for the whole setup, even when individual RPCs are quick.
use std::{
    io::{self, Write},
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(crate) struct Progress {
    tx: Sender<Option<String>>,
    worker: Option<JoinHandle<()>>,
}

impl Progress {
    pub(crate) fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let start = Instant::now();
            let trace = std::env::var_os("PASIV_NIX_TIMINGS").is_some();
            let delay = Duration::from_secs(1);
            let mut next = start + delay;
            let mut stage = String::from("Connecting to Pasiv");
            loop {
                match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                    Ok(Some(message)) => {
                        stage = message;
                        if trace && !stage.is_empty() {
                            eprintln!("pasiv: {:.3}s {stage}", start.elapsed().as_secs_f64());
                        }
                        // A new stage can bring a reminder forward, never postpone it.
                        next = next.min(Instant::now() + delay);
                    }
                    Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                        if trace {
                            eprintln!("pasiv: {:.3}s Done", start.elapsed().as_secs_f64());
                        }
                        return;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let elapsed = start.elapsed().as_secs();
                        if !stage.is_empty() {
                            let _ = writeln!(io::stderr(), "pasiv: {stage} ({elapsed}s elapsed)");
                        }
                        next = Instant::now() + Duration::from_secs(10);
                    }
                }
            }
        });
        Self {
            tx,
            worker: Some(worker),
        }
    }

    pub(crate) fn stage(&self, message: impl Into<String>) {
        let _ = self.tx.send(Some(message.into()));
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let _ = self.tx.send(None);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
