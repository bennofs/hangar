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
use tokio::{sync::Mutex, task::spawn_blocking};
use weirwall_weir::{Action, Event, MAX_ACTIONS, MAX_ENV, MAX_EVENT};

pub const LIMIT: usize = 4 << 20;
pub type Module = Arc<Vec<u8>>;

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
    state: Vec<u8>,
}

fn timed<T>(
    guest: &mut LoadedWasmSandbox,
    call: impl FnOnce(&mut LoadedWasmSandbox) -> hyperlight_wasm::Result<T>,
) -> Result<T> {
    let interrupt = guest.interrupt_handle()?;
    let timer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        interrupt.kill();
    });
    let result = call(guest);
    timer.abort();
    Ok(result?)
}

impl Runtime {
    pub async fn new(module: Module, size: usize) -> Result<Arc<Self>> {
        ensure!(size <= MAX_MEMORY);
        let sandbox = spawn_blocking(move || {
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
                .load_module_from_buffer(&module)?;
            let ok: i32 = timed(&mut guest, |g| {
                g.call_guest_function("weirwall_init", (size as u32,))
            })?;
            ensure!(ok == 1, "invalid weir configuration");
            let baseline = guest.snapshot()?;
            Cache::new(Sandbox {
                guest,
                baseline,
                _layout: None,
            })
        })
        .await??;
        Ok(Arc::new(Self::Wasm(WasmRuntime {
            scheduler: Scheduler::default(),
            sandbox: Arc::new(Mutex::new(sandbox)),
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
            state: Vec::new(),
            runtime: self.runtime.clone(),
        }
    }
}

impl Connection {
    pub async fn invoke(&mut self, env: &Env, event: Event) -> Result<Vec<Action>> {
        let Runtime::Wasm(runtime) = &*self.runtime else {
            anyhow::bail!("builtin has no sandbox")
        };
        let turn = runtime.scheduler.enter(&self.path).await?;
        let mut sandbox = runtime.sandbox.clone().lock_owned().await;
        let mut input = std::mem::take(&mut self.state);
        let size = self.runtime.size();
        let snapshot = env.shared.current.read().unwrap().clone();
        let env = env.encode(&snapshot)?;
        drop(snapshot);
        let (state, actions) = spawn_blocking(move || {
            let _turn = turn;
            input.resize(size, 0);
            let event = serde_cbor::to_vec(&event)?;
            ensure!(event.len() <= MAX_EVENT);
            let Sandbox {
                guest, baseline, ..
            } = sandbox.get()?;
            // Restore even after a trap or cancellation of the previous caller.
            guest.restore(baseline.clone())?;
            let mut output: Vec<u8> = timed(guest, |g| {
                g.call_guest_function("weirwall", (input, env, event))
            })?;
            ensure!((size..=size + MAX_ACTIONS).contains(&output.len()));
            let actions: Vec<Action> = serde_cbor::from_slice(&output[size..])?;
            ensure!(actions.len() <= 128);
            output.truncate(size);
            output.shrink_to_fit();
            anyhow::Ok((output, actions))
        })
        .await??;
        self.state = state;
        Ok(actions)
    }
}
