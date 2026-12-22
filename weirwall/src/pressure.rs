use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{env, fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use tokio::io::{Interest, unix::AsyncFd};

// systemd MemoryPressureWatch=yes supplies the service cgroup's PSI file and
// the base64-encoded trigger. Each trigger needs its own open file description.
pub fn watch(app: &crate::App) -> Result<()> {
    let Some(path) = env::var_os("MEMORY_PRESSURE_WATCH") else {
        return Ok(());
    };
    if Path::new(&path) == Path::new("/dev/null") {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if let Some(trigger) = env::var_os("MEMORY_PRESSURE_WRITE") {
        file.write_all(
            &STANDARD
                .decode(trigger.as_encoded_bytes())
                .context("invalid PSI trigger")?,
        )?;
    }
    // SAFETY: AsyncFd exclusively owns the File until deregistration.
    let fd = unsafe { AsyncFd::register_with_interest(file, Interest::PRIORITY)? };
    let weak = std::sync::Arc::downgrade(app);
    tokio::spawn(async move {
        while let Ok(mut ready) = fd.ready(Interest::PRIORITY).await {
            ready.clear_ready();
            let Some(app) = weak.upgrade() else { break };
            let runtimes = app.store.lock().await.runtimes();
            let _ = tokio::task::spawn_blocking(move || {
                // Keep hot policies resident. Sustained pressure generates
                // further notifications. Never wait for a busy sandbox.
                let oldest = runtimes
                    .iter()
                    .filter_map(|runtime| Some((runtime.idle_since()?, runtime)))
                    .min_by_key(|(time, _)| *time);
                if oldest.is_some_and(|(_, runtime)| runtime.evict()) {
                    eprintln!("memory pressure: evicted idle sandbox");
                }
            })
            .await;
        }
    });
    Ok(())
}
