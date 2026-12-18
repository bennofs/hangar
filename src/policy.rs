use anyhow::{Result, bail, ensure};
use hyperlight_wasm::{LoadedWasmSandbox, SandboxBuilder, Snapshot};
use serde::Serialize;
use siev_authlet::{Action, Event};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::spawn_blocking};
use wasmparser::{Parser, Payload};

pub const LIMIT: usize = 4 << 20;
pub type Module = Arc<Vec<u8>>;

pub fn compile(wasm: &[u8]) -> Result<Module> {
    ensure!(wasm.len() <= LIMIT && Parser::is_core_wasm(wasm));
    // No guest code may execute until the interrupt handle is available.
    for section in Parser::new(0).parse_all(wasm) {
        match section? {
            Payload::StartSection { .. } => bail!("start functions unsupported"),
            Payload::ImportSection(imports) => ensure!(imports.count() == 0),
            _ => {}
        }
    }
    // Match hyperlight-wasm-aot's LTS target. Never deserialize user-supplied AOT.
    let mut config = wasmtime::Config::new();
    config.target("x86_64-unknown-hyperlight")?;
    config.cranelift_opt_level(wasmtime::OptLevel::None);
    let engine = wasmtime::Engine::new(&config)?;
    let bytes = engine.precompile_module(wasm)?;
    ensure!(bytes.len() <= 16 << 20);
    Ok(Arc::new(bytes))
}

pub const MAX_SESSION: usize = 12 << 20;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct User {
    pub sub: String,
    pub claims: serde_bytes::ByteBuf,
}

#[derive(Serialize, Default)]
pub struct Env {
    pub user: Option<User>,
}

impl Env {
    pub fn delegated<'a>(mut parents: impl Iterator<Item = &'a Self>) -> Self {
        // Siev has one configured provider. Claims can change between logins,
        // so compare subjects only and keep the first upstream's snapshot.
        let user = parents
            .next()
            .and_then(|env| env.user.as_ref())
            .filter(|first| {
                parents.all(|env| env.user.as_ref().is_some_and(|user| user.sub == first.sub))
            });
        Self {
            user: user.cloned(),
        }
    }
}

struct Sandbox {
    guest: LoadedWasmSandbox,
    baseline: Snapshot<LoadedWasmSandbox>,
}

pub struct Instance {
    sandbox: Arc<Mutex<Sandbox>>,
    pub upstreams: Vec<Arc<Instance>>,
    pub env: Env,
    size: usize,
}

// One image per connection at each level of delegation. Never expose it
// to the client or pass it between instances.
pub struct Connection {
    instance: Arc<Instance>,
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

impl Instance {
    pub async fn new(
        module: Module,
        upstreams: Vec<Arc<Self>>,
        env: Env,
        size: usize,
    ) -> Result<Arc<Self>> {
        ensure!(size <= MAX_SESSION);
        let init = serde_cbor::to_vec(&(size as u32))?;
        let sandbox = spawn_blocking(move || {
            // Reserve room for the module or session plus one framed item.
            let mut guest = SandboxBuilder::new()
                .with_h2g_buffer_size(256 << 10)
                .with_h2g_queue_size(128)
                .with_g2h_buffer_size(256 << 10)
                .with_h2g_pool_pages(4608)
                .with_g2h_pool_pages(1536 + size.div_ceil(4096))
                .with_guest_scratch_size(128 << 20)
                .build()?
                .load_runtime()?
                .load_module_from_buffer(&module)?;
            let ok: i32 = timed(&mut guest, |g| g.call_guest_function("siev_init", (init,)))?;
            ensure!(ok == 1, "invalid authlet configuration");
            let baseline = guest.snapshot()?;
            anyhow::Ok(Sandbox { guest, baseline })
        })
        .await??;
        Ok(Arc::new(Self {
            sandbox: Arc::new(Mutex::new(sandbox)),
            upstreams,
            env,
            size,
        }))
    }

    pub fn connect(self: &Arc<Self>) -> Connection {
        Connection {
            instance: self.clone(),
            state: vec![0; self.size],
        }
    }
}

impl Connection {
    pub async fn invoke(&mut self, env: &Env, event: Event) -> Result<Vec<Action>> {
        let mut sandbox = self.instance.sandbox.clone().lock_owned().await;
        let mut input = std::mem::take(&mut self.state);
        let size = self.instance.size;
        ensure!(input.len() == size);
        serde_cbor::to_writer(&mut input, env)?;
        let (state, actions) = spawn_blocking(move || {
            serde_cbor::to_writer(&mut input, &event)?;
            ensure!(
                input.len() <= size + (5 << 20),
                "environment and event exceed scratch space"
            );
            let Sandbox { guest, baseline } = &mut *sandbox;
            // Restore even after a trap or cancellation of the previous caller.
            guest.restore(baseline.clone())?;
            let mut output: Vec<u8> = timed(guest, |g| g.call_guest_function("siev", (input,)))?;
            ensure!((size..=size + (5 << 20)).contains(&output.len()));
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
