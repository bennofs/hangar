use anyhow::{Result, bail, ensure};
use hyperlight_wasm::{LoadedWasmSandbox, SandboxBuilder};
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

pub struct Instance {
    sandbox: Arc<Mutex<LoadedWasmSandbox>>,
    pub parent: Option<Arc<Instance>>,
}

impl Instance {
    pub async fn new(module: Module, parent: Option<Arc<Self>>, init: Event) -> Result<Arc<Self>> {
        let sandbox = spawn_blocking(move || {
            // Leave spare descriptors and pages beyond the 16 MiB module
            // and 4 MiB reply limits for Hyperlight framing. Scratch also
            // holds the runtime, guest heap and temporary copies.
            SandboxBuilder::new()
                .with_h2g_buffer_size(256 << 10)
                .with_h2g_queue_size(128)
                .with_g2h_buffer_size(256 << 10)
                .with_h2g_pool_pages(4608)
                .with_g2h_pool_pages(1536)
                .with_guest_scratch_size(128 << 20)
                .build()?
                .load_runtime()?
                .load_module_from_buffer(&module)
        })
        .await??;
        let instance = Arc::new(Self {
            sandbox: Arc::new(Mutex::new(sandbox)),
            parent,
        });
        ensure!(
            matches!(instance.invoke(init).await?, Action::Accept),
            "initialization denied"
        );
        Ok(instance)
    }

    pub async fn invoke(&self, event: Event) -> Result<Action> {
        let mut sandbox = self.sandbox.clone().lock_owned().await;
        spawn_blocking(move || {
            let input = serde_cbor::to_vec(&event)?;
            let interrupt = sandbox.interrupt_handle()?;
            let timer = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                interrupt.kill();
            });
            let output: hyperlight_wasm::Result<Vec<u8>> =
                sandbox.call_guest_function("siev", (input,));
            timer.abort();
            Ok(serde_cbor::from_slice(&output?)?)
        })
        .await?
    }
}
