//! One single-use, enrolled client per managed namespace. The name binding
//! is also the reservation. It is never copied to the destination VM.
use super::*;
use std::os::unix::process::CommandExt;

const NAME: &str = "nix/standby";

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

// A standby is already the future user VM. Its reservation lives with the
// coordinator, so claiming it neither changes identity nor copies live links.
pub(super) fn fill(c: &Catalog, options: &StoreOptions, progress: &Progress) -> Result<()> {
    let infra = store::internal(c.api)?;
    let background = std::env::var("PASIV_NIX_REFILL_STORE").ok();
    if let Some(id) = &background {
        ensure!(
            Catalog::load(&infra)?.find(store::STORE)?["vm"] == *id,
            "Coordinator changed during refill"
        );
    }
    let store = store::ensure_running(c, background.is_some(), options, progress)?;
    while let Some(slot) = store::global(&infra, NAME)? {
        let data = &slot["spec"]["data"];
        let current = Catalog::load(c.api)?;
        let vm = current
            .lookup(data["vm"].as_str().context("Missing standby ID")?)?
            .filter(|v| v["incarnation"] == data["incarnation"]);
        if vm.is_some_and(|vm| usable(vm, &store, data)) {
            return Ok(());
        }
        if data["state"] == "warming" && !expired(data) && vm.is_some() {
            ensure!(
                !INTERRUPTED.load(Ordering::Relaxed),
                "Nix prewarm interrupted"
            );
            thread::sleep(Duration::from_millis(250));
            continue;
        }
        if take(&infra, &slot)?
            && let Some(vm) = vm
        {
            discard(c.api, &store.vm, vm)
        }
    }
    let mut vm = store::client(c.api)?;
    let slot = match store::save_global(
        &infra,
        NAME,
        None,
        json!({"state":"warming","vm":vm["vm"],"incarnation":vm["incarnation"],"started":now()}),
    ) {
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
        provision(c, &mut vm, Some(&store.vm), None, options, true, progress)?;
        progress.stage("Starting the standby Nix daemon");
        Builder {
            api: c.api,
            vm: &vm,
        }
        .exec(&[INSTALLED_BOOT, "prewarm"], io::empty())?;
        Ok(())
    })()
    .inspect_err(|_| {
        let _ = take(&infra, &slot);
        discard(c.api, &store.vm, &vm)
    })?;
    store::save_global(
        &infra,
        NAME,
        Some(&slot),
        json!({"state":"ready","vm":vm["vm"],"incarnation":vm["incarnation"],"release":store.release,"generation":vm["generation"]}),
    )?;
    Ok(())
}

fn expired(data: &Value) -> bool {
    now().saturating_sub(data["started"].as_u64().unwrap_or_default()) > 300
}

fn usable(vm: &Value, store: &store::Managed, data: &Value) -> bool {
    data["state"] == "ready"
        && data["release"] == store.release
        && data["generation"] == vm["generation"]
        && vm["status"]["state"] == "running"
        && vm["status"]["boot"] == "exec"
        && vm["spec"]["pmem_links"]["0"] == json!({"vm":store.vm["vm"],"volume":"store"})
        && vm["spec"]["links"]["1"]["vm"] == store.vm["vm"]
}

fn take(api: &Api, slot: &Value) -> Result<bool> {
    match api.mutate("delete", slot, json!({})) {
        Ok(_) => Ok(true),
        Err(e) if e.to_string().contains("unknown metadata") => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn claim(
    c: &Catalog,
    store: &store::Managed,
    progress: &Progress,
) -> Result<Option<Value>> {
    let infra = store::internal(c.api)?;
    let Some(slot) = store::global(&infra, NAME)? else {
        return Ok(None);
    };
    let data = &slot["spec"]["data"];
    if data["state"] != "ready" && !expired(data) {
        return Ok(None);
    }
    if !take(&infra, &slot)? {
        return Ok(None);
    }
    let current = Catalog::load(c.api)?;
    let Some(vm) = current
        .lookup(data["vm"].as_str().context("Missing standby VM")?)?
        .filter(|v| v["incarnation"] == data["incarnation"])
    else {
        return Ok(None);
    };
    if !usable(vm, store, data) {
        discard(c.api, &store.vm, vm);
        return Ok(None);
    }
    progress.stage("Claiming the pre-warmed Nix client");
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
