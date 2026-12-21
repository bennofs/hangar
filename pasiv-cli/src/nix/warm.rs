//! One single-use, enrolled client per managed namespace. The name binding
//! is also the reservation. It is never copied to the destination VM.
use super::*;
use std::os::unix::process::CommandExt;

pub(super) const NAME: &str = "_nix_ready";

pub(super) fn enabled() -> bool {
    std::env::var("PASIV_NIX_PREWARM").as_deref() != Ok("0")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn discard(api: &Api, store: &Value, vm: &Value) {
    if let Err(e) = links::release(api, store, vm, None) {
        eprintln!("pasiv: Could not release warm client link ({e:#})");
    }
    import::discard_vm(api, vm);
}

pub(super) fn fill(c: &Catalog, options: &StoreOptions, progress: &Progress) -> Result<()> {
    // Background work must never bootstrap another namespace after a
    // login change or recreate a coordinator the user has just deleted.
    let background = std::env::var("PASIV_NIX_REFILL_STORE").ok();
    if let Some(id) = &background {
        ensure!(
            c.find(store::STORE)?["vm"] == *id,
            "Coordinator changed during refill"
        );
        if c.lookup(NAME)?.is_some() {
            return Ok(());
        }
    }
    let store = store::ensure_running(c, true, options, progress)?;
    if c.lookup(NAME)?.is_some() {
        let start = std::time::Instant::now();
        loop {
            let current = Catalog::load(c.api)?;
            let Some(vm) = current.lookup(NAME)? else {
                break;
            };
            let slot = current
                .name_binding(vm)
                .context("Missing standby binding")?;
            let data = &slot["spec"]["data"];
            if data["nix"] == "ready" && usable(vm, &store.vm, data)? {
                return Ok(());
            }
            ensure!(
                matches!(data["nix"].as_str(), Some("warming" | "ready")),
                "{NAME} is occupied"
            );
            if data["nix"] == "ready" || expired(data) {
                if take(&current, slot)? {
                    discard(c.api, &store.vm, vm);
                    break;
                }
                continue;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(60),
                "Timed out waiting for {NAME}"
            );
            thread::sleep(Duration::from_millis(250));
        }
    }
    let mut vm = store::prepared_client(c, &store, progress)?;
    let slot = match c.reserve_name(&vm, NAME, json!({"nix":"warming","started":now()})) {
        Ok(slot) => slot,
        Err(e) => {
            import::discard_vm(c.api, &vm);
            if e.to_string().contains("metadata name already exists") {
                return Ok(());
            }
            return Err(e);
        }
    };
    (|| -> Result<()> {
        provision(c, &mut vm, Some(&store.vm), None, true, true, progress)?;
        progress.stage("Starting the standby Nix daemon");
        Client {
            guest: Builder {
                api: c.api,
                vm: &vm,
            },
            installed: true,
        }
        .exec(&[INSTALLED_BOOT, "prewarm"], io::empty())?;
        Ok(())
    })()
    .inspect_err(|_| discard(c.api, &store.vm, &vm))?;
    let mut spec = slot["spec"].clone();
    spec["data"] =
        json!({"nix":"ready","version":store::client_version()?,"generation":vm["generation"]});
    // A lost response could mean a successful publication and even a claim.
    // Never destroy the guest after attempting to publish it.
    c.api.mutate("update", &slot, json!({"spec":spec}))?;
    Ok(())
}

fn expired(data: &Value) -> bool {
    now().saturating_sub(data["started"].as_u64().unwrap_or_default()) > 300
}

fn usable(vm: &Value, store: &Value, data: &Value) -> Result<bool> {
    Ok(data["nix"] == "ready"
        && data["version"] == store::client_version()?
        && data["generation"] == vm["generation"]
        && vm["status"]["state"] == "running"
        && vm["status"]["boot"] == "exec"
        && vm["spec"]["pmem_links"]["0"] == json!({"vm":store["vm"],"volume":"store"})
        && vm["spec"]["links"]["1"]["vm"] == store["vm"])
}

// A binding has a random, immutable ID. A successful deletion is the
// exclusive right to consume or retire this client. A stale catalog can
// never delete a replacement by name. Publication also requires the same
// binding to still exist, so a late publisher cannot resurrect a slot.
fn take(c: &Catalog, slot: &Value) -> Result<bool> {
    match c.api.mutate("delete", slot, json!({})) {
        Ok(_) => Ok(true),
        Err(e) if e.to_string().contains("unknown metadata") => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn claim(c: &Catalog, store: &Value, progress: &Progress) -> Result<Option<Value>> {
    let Some(vm) = c.lookup(NAME)? else {
        return Ok(None);
    };
    let Some(slot) = c.name_binding(vm) else {
        return Ok(None);
    };
    let data = &slot["spec"]["data"];
    if data["nix"] != "ready" && !(data["nix"] == "warming" && expired(data)) {
        return Ok(None);
    }
    progress.stage("Claiming the pre-warmed Nix client");
    if !take(c, slot)? {
        return Ok(None);
    }
    if !usable(vm, store, data)? {
        discard(c.api, store, vm);
        return Ok(None);
    }
    Ok(Some(vm.clone()))
}

pub(super) fn refill(store: &Value) -> Result<()> {
    // Reuse the CLI's connection options and normal credential resolution.
    // Do not pass user inputs, commands or tokens on the command line.
    let cli = Cli::parse();
    let mut cmd = Command::new(std::env::current_exe()?);
    if let Some(url) = cli.weirwall_url {
        cmd.arg("--weirwall-url").arg(url);
    }
    if let Some(socket) = cli.socket {
        cmd.arg("--socket").arg(socket);
    }
    cmd.arg("--namespace")
        .arg(cli.namespace)
        .args(["nix", "--prewarm"])
        .env(
            "PASIV_NIX_REFILL_STORE",
            store["vm"].as_str().context("Missing coordinator ID")?,
        )
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
