mod cache;
use crate::fair::{Branch, Scheduler};
use anyhow::{Result, ensure};
use cache::Cache;
use hyperlight_wasm::{LoadedWasmSandbox, SandboxBuilder, Snapshot};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, oneshot},
    task::spawn_blocking,
};
use weirwall_weir::{Action, Event, INITIAL_IMAGE, MAX_ACTIONS, MAX_ENV, MAX_EVENT};

pub const LIMIT: usize = 4 << 20;
#[derive(Debug)]
pub struct Module {
    pub bytes: Vec<u8>,
    pub compact: bool,
}

pub use crate::compiler::compile;
pub use weirwall_weir::MAX_MEMORY;

pub struct User {
    pub sub: String,
    pub refresh: Mutex<()>,
    claims: std::sync::RwLock<Option<crate::oauth::Claims>>,
}

impl User {
    pub fn new(sub: String) -> Self {
        Self {
            sub,
            refresh: Mutex::new(()),
            claims: Default::default(),
        }
    }

    pub fn update(&self, claims: Option<crate::oauth::Claims>) {
        *self.claims.write().unwrap() = claims;
    }

    pub fn fresh(&self) -> bool {
        self.claims
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.until > crate::oauth::now())
    }
}

impl Serialize for User {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct View<'a> {
            sub: &'a str,
            claims: &'a serde_bytes::ByteBuf,
        }
        let current = self.claims.read().unwrap();
        let claims = current
            .as_ref()
            .filter(|c| c.until > crate::oauth::now())
            .ok_or_else(|| serde::ser::Error::custom("claims unavailable"))?;
        View {
            sub: &self.sub,
            claims: &claims.data,
        }
        .serialize(serializer)
    }
}

pub use weirwall_weir::State as StateSnapshot;

#[derive(Default)]
pub struct WeirState {
    pub id: i64,
    pub current: std::sync::RwLock<Arc<StateSnapshot>>,
}

#[derive(Serialize, Clone, Default)]
pub struct Env {
    pub user: Option<Arc<User>>,
    pub configuration: Option<serde_cbor::Value>,
    pub secrets: Option<serde_cbor::Value>,
    #[serde(skip)]
    pub shared: Arc<WeirState>,
}

impl Env {
    pub fn encode(&self, snapshot: &StateSnapshot) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Invocation<'a> {
            #[serde(flatten)]
            env: &'a Env,
            state: &'a StateSnapshot,
        }
        let bytes = serde_cbor::to_vec(&Invocation {
            env: self,
            state: snapshot,
        })?;
        ensure!(bytes.len() <= MAX_ENV, "weir environment too large");
        Ok(bytes)
    }

    pub fn delegated<'a>(mut parents: impl Iterator<Item = &'a Self>) -> Self {
        // Every root for a subject points to the same live claims record.
        let user = parents
            .next()
            .and_then(|env| env.user.as_ref())
            .filter(|first| {
                parents.all(|env| env.user.as_ref().is_some_and(|user| user.sub == first.sub))
            });
        Self {
            user: user.cloned(),
            ..Self::default()
        }
    }
}

struct Sandbox {
    guest: LoadedWasmSandbox,
    baseline: Snapshot<LoadedWasmSandbox>,
    // Hyperlight maps the OCI blobs. Drop their directory last.
    _layout: Option<tempfile::TempDir>,
}

pub enum Runtime {
    Connect,
    UnixSocket(std::path::PathBuf),
    Wasm(WasmRuntime),
}

pub struct WasmRuntime {
    scheduler: Scheduler,
    sandbox: Arc<Mutex<Cache>>,
    size: AtomicUsize,
}

pub struct Instance {
    pub branch: Arc<Branch>,
    pub runtime: Arc<Runtime>,
    pub upstreams: BTreeMap<String, Arc<Instance>>,
    pub env: Env,
    pub subjects: Vec<Arc<User>>,
}

// One image per connection at each level of delegation. Never expose it
// to the client or pass it between instances.
pub struct Connection {
    path: Vec<i64>,
    runtime: Arc<Runtime>,
    state: Arc<Vec<u8>>,
}

fn cpu_time(clock: libc::clockid_t) -> Result<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(clock, &mut time) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

fn timed<T>(
    guest: &mut LoadedWasmSandbox,
    caller: oneshot::Sender<()>,
    call: impl FnOnce(&mut LoadedWasmSandbox) -> hyperlight_wasm::Result<T>,
) -> Result<T> {
    let interrupt = guest.interrupt_handle()?;
    // CLOCK_THREAD_CPUTIME_ID in the watchdog would measure the watchdog itself.
    let mut clock = 0;
    let err = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut clock) };
    if err != 0 {
        return Err(std::io::Error::from_raw_os_error(err).into());
    }
    let deadline = cpu_time(clock)? + Duration::from_secs(2);
    // Keep the worker thread and sandbox exclusively ours until the watchdog
    // has stopped, even on unwind or when Tokio drops the awaiting future.
    std::thread::scope(|scope| {
        let (done, stop) = std::sync::mpsc::channel::<()>();
        std::thread::Builder::new().spawn_scoped(scope, move || {
            while stop.recv_timeout(Duration::from_millis(20))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                if caller.is_closed() || !cpu_time(clock).is_ok_and(|t| t < deadline) {
                    // Hyperlight can clear cancellation on entry. Retry if we
                    // caught the call before the vCPU actually started.
                    interrupt.kill();
                }
            }
        })?;
        let result = call(guest);
        drop(done);
        ensure!(cpu_time(clock)? < deadline, "weir CPU limit exceeded");
        Ok(result?)
    })
}

fn boot_sandbox(module: &Module, size: usize) -> Result<Sandbox> {
    let (caller, _guard) = oneshot::channel();
    // Allow a full session plus framed CBOR and transport overhead in either direction.
    let pages = (MAX_MEMORY + (6 << 20)) / 4096;
    let mut guest = SandboxBuilder::new()
        .with_h2g_buffer_size(256 << 10)
        .with_h2g_queue_size(512)
        .with_g2h_buffer_size(256 << 10)
        .with_g2h_queue_size(512)
        .with_h2g_pool_pages(pages)
        .with_g2h_pool_pages(pages)
        .with_guest_scratch_size(384 << 20)
        .build()?
        .load_runtime()?
        .load_module_from_buffer(&module.bytes)?;
    let ok: i32 = timed(&mut guest, caller, |g| {
        g.call_guest_function("weirwall_init", (size as u32,))
    })?;
    ensure!(ok == 1, "invalid weir configuration");
    let baseline = guest.snapshot()?;
    Ok(Sandbox {
        guest,
        baseline,
        _layout: None,
    })
}

impl Runtime {
    pub async fn new(module: Module, size: usize) -> Result<Arc<Self>> {
        ensure!(size <= MAX_MEMORY);
        let sandbox = spawn_blocking(move || {
            let sandbox = boot_sandbox(&module, size)?;
            Cache::new(sandbox, module.compact)
        })
        .await??;
        Ok(Arc::new(Self::Wasm(WasmRuntime {
            scheduler: Scheduler::default(),
            sandbox: Arc::new(Mutex::new(sandbox)),
            size: AtomicUsize::new(size),
        })))
    }

    pub fn lazy(
        size: usize,
        load: impl Fn() -> Result<Vec<u8>> + Send + 'static,
    ) -> Result<Arc<Self>> {
        ensure!(size <= MAX_MEMORY);
        Ok(Arc::new(Self::Wasm(WasmRuntime {
            scheduler: Scheduler::default(),
            sandbox: Arc::new(Mutex::new(Cache::lazy(Box::new(load)))),
            size: AtomicUsize::new(size),
        })))
    }

    pub fn idle_since(&self) -> Option<std::time::Instant> {
        let Self::Wasm(wasm) = self else { return None };
        wasm.sandbox.try_lock().ok()?.last_used()
    }

    pub fn evict(&self) -> bool {
        matches!(self, Self::Wasm(wasm) if wasm.sandbox.try_lock().is_ok_and(|mut cache| cache.evict()))
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Wasm(wasm) => wasm.size.load(Ordering::Relaxed),
            Self::Connect | Self::UnixSocket(_) => 0,
        }
    }

    pub fn grow(&self, size: usize) {
        assert!(size <= MAX_MEMORY);
        if let Self::Wasm(wasm) = self {
            wasm.size.fetch_max(size, Ordering::Relaxed);
        }
    }
}

impl Instance {
    #[cfg(test)]
    pub async fn new(
        module: Module,
        upstreams: BTreeMap<String, Arc<Self>>,
        env: Env,
        size: usize,
    ) -> Result<Arc<Self>> {
        let runtime = Runtime::new(module, size).await?;
        Ok(Self::bind(runtime, upstreams, env))
    }

    pub fn bind(
        runtime: Arc<Runtime>,
        upstreams: BTreeMap<String, Arc<Self>>,
        env: Env,
    ) -> Arc<Self> {
        let mut subjects = Vec::new();
        for user in upstreams.values().flat_map(|p| &p.subjects) {
            if !subjects.iter().any(|u| Arc::ptr_eq(u, user)) {
                subjects.push(user.clone());
            }
        }
        Arc::new(Self {
            branch: Branch::new(
                env.shared.id,
                upstreams
                    .values()
                    .max_by_key(|p| p.branch.depth())
                    .map(|p| p.branch.clone()),
            ),
            subjects,
            runtime,
            upstreams,
            env,
        })
    }

    pub fn fork(&self, caller: &Instance, shared: Arc<WeirState>) -> Arc<Self> {
        Arc::new(Self {
            branch: Branch::new(shared.id, Some(caller.branch.clone())),
            runtime: self.runtime.clone(),
            upstreams: self.upstreams.clone(),
            subjects: self.subjects.clone(),
            env: Env {
                shared,
                ..self.env.clone()
            },
        })
    }

    // Bind the subject throughout a configured graph. Share repeated ancestors
    // without modifying the templates used by other logins or static grants.
    pub fn bind_root(&self, user: Arc<User>) -> Arc<Self> {
        fn bind(
            node: &Instance,
            user: &Arc<User>,
            seen: &mut BTreeMap<*const Instance, Arc<Instance>>,
        ) -> Arc<Instance> {
            if let Some(bound) = seen.get(&std::ptr::from_ref(node)) {
                return bound.clone();
            }
            let upstreams = node
                .upstreams
                .iter()
                .map(|(alias, parent)| (alias.clone(), bind(parent, user, seen)))
                .collect();
            let bound = Arc::new(Instance {
                branch: node.branch.clone(),
                runtime: node.runtime.clone(),
                upstreams,
                subjects: vec![user.clone()],
                env: Env {
                    user: Some(user.clone()),
                    ..node.env.clone()
                },
            });
            seen.insert(node, bound.clone());
            bound
        }
        bind(self, &user, &mut BTreeMap::new())
    }

    #[cfg(test)]
    pub fn connect(self: &Arc<Self>) -> Connection {
        self.connection(&[])
    }

    pub fn connection(&self, callers: &[i64]) -> Connection {
        Connection {
            path: self.branch.path(callers),
            state: Arc::default(),
            runtime: self.runtime.clone(),
        }
    }
}

impl Connection {
    #[cfg(test)]
    pub fn image_len(&self) -> usize {
        self.state.len()
    }

    pub async fn invoke(&mut self, env: &Env, events: Vec<Event>) -> Result<Vec<Action>> {
        let Runtime::Wasm(runtime) = &*self.runtime else {
            anyhow::bail!("builtin has no sandbox")
        };
        let turn = runtime.scheduler.enter(&self.path).await?;
        let mut sandbox = runtime.sandbox.clone().lock_owned().await;
        // Retain the last good compact image through traps and cancellation.
        // Copy potentially large buffers only on the blocking worker.
        let saved = if sandbox.compact() == Some(false) {
            std::mem::take(&mut self.state)
        } else {
            self.state.clone()
        };
        let size = self.runtime.size();
        let snapshot = env.shared.current.read().unwrap().clone();
        let env = env.encode(&snapshot)?;
        drop(snapshot);
        let (caller, _guard) = oneshot::channel();
        let (state, actions) = spawn_blocking(move || {
            let _turn = turn;
            let (
                Sandbox {
                    guest, baseline, ..
                },
                compact,
            ) = sandbox.get(size)?;
            let mut input = Arc::unwrap_or_clone(saved);
            if !compact {
                input.resize(size, 0);
            } else if input.is_empty() {
                input.extend(INITIAL_IMAGE);
            }
            let event = serde_cbor::to_vec(&events)?;
            ensure!(event.len() <= MAX_EVENT);
            // Restore even after a trap or cancellation of the previous caller.
            guest.restore(baseline.clone())?;
            let output: Vec<u8> = timed(guest, caller, |g| {
                if compact {
                    g.call_guest_function("weirwall_compact", (input, env, event, size as u32))
                } else {
                    g.call_guest_function("weirwall", (input, env, event))
                }
            })?;
            decode_output(output, size, compact)
        })
        .await??;
        self.state = Arc::new(state);
        Ok(actions)
    }
}

fn decode_output(
    mut output: Vec<u8>,
    limit: usize,
    compact: bool,
) -> Result<(Vec<u8>, Vec<Action>)> {
    let size = if compact {
        let (prefix, _) = output
            .split_first_chunk::<4>()
            .ok_or_else(|| anyhow::anyhow!("missing image length"))?;
        let size = u32::from_le_bytes(*prefix) as usize;
        ensure!(
            (INITIAL_IMAGE.len()..=limit).contains(&size),
            "invalid image length"
        );
        output.drain(..4);
        size
    } else {
        limit
    };
    ensure!((size..=size + MAX_ACTIONS).contains(&output.len()));
    let actions: Vec<Action> = serde_cbor::from_slice(&output[size..])?;
    ensure!(actions.len() <= 128);
    output.truncate(size);
    output.shrink_to_fit();
    Ok((output, actions))
}

#[test]
fn compact_output_bounds() -> Result<()> {
    let mut output = 4u32.to_le_bytes().to_vec();
    output.extend([1, 2, 3, 4, 0x80]);
    assert_eq!(
        decode_output(output.clone(), 32, true)?,
        (vec![1, 2, 3, 4], vec![])
    );
    assert!(decode_output(vec![0; 3], 32, true).is_err());
    for length in [0u32, 3, 5, 6, u32::MAX] {
        output[..4].copy_from_slice(&length.to_le_bytes());
        assert!(decode_output(output.clone(), 32, true).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "requires KVM"]
fn guest_cpu_budget() -> Result<()> {
    // (func (export "weirwall_init") (param i32) (result i32)
    //   (loop (br_if 0 (local.get 0))) i32.const 1)
    let module = compile(
        b"\0asm\x01\0\0\0\x01\x06\x01\x60\x01\x7f\x01\x7f\
          \x03\x02\x01\0\x05\x03\x01\0\x01\
          \x07\x1a\x02\x06memory\x02\0\x0dweirwall_init\0\0\
          \x0a\x0d\x01\x0b\0\x03\x40\x20\0\x0d\0\x0b\x41\x01\x0b",
    )?;
    let mut guest = SandboxBuilder::new()
        .with_guest_scratch_size(384 << 20)
        .build()?
        .load_runtime()?
        .load_module_from_buffer(&module.bytes)?;
    let baseline = guest.snapshot()?;
    let (caller, _guard) = oneshot::channel();
    let result: i32 = timed(&mut guest, caller, |g| {
        std::thread::sleep(Duration::from_millis(2100));
        g.call_guest_function("weirwall_init", (0u32,))
    })?;
    assert_eq!(result, 1);
    let (caller, _guard) = oneshot::channel();
    let error = timed::<i32>(&mut guest, caller, |g| {
        g.call_guest_function("weirwall_init", (1u32,))
    })
    .unwrap_err();
    assert!(error.to_string().contains("CPU limit"), "{error}");
    guest.restore(baseline.clone())?;
    let (caller, guard) = oneshot::channel();
    drop(guard);
    let error = timed::<i32>(&mut guest, caller, |g| {
        g.call_guest_function("weirwall_init", (1u32,))
    })
    .unwrap_err();
    assert!(!error.to_string().contains("CPU limit"), "{error}");
    guest.restore(baseline)?;
    let (caller, _guard) = oneshot::channel();
    assert_eq!(
        timed::<i32>(&mut guest, caller, |g| g
            .call_guest_function("weirwall_init", (0u32,)))?,
        1
    );
    Ok(())
}
