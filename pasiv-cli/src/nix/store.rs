//! Namespace-local Nix infrastructure. Publish the store only after it is ready.
use super::*;

pub(super) const STORE: &str = "_nix_store";
const TEMPLATE: &str = "_nix_builder";
const STORE_BYTES: u64 = 1 << 40;

pub(super) fn parse_size(input: &str) -> Result<u64> {
    let (number, unit) = input.split_at(
        input
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(input.len()),
    );
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1 << 10,
        "m" | "mib" => 1 << 20,
        "g" | "gib" => 1 << 30,
        "t" | "tib" => 1 << 40,
        _ => bail!("Expected bytes or a KiB, MiB, GiB or TiB suffix"),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(multiplier))
        .filter(|n| (1..=STORE_BYTES).contains(n))
        .context("Store size must be between 1 byte and 1 TiB")
}

pub(super) fn size(api: &Api, vm: &Value, bytes: Option<u64>) -> Result<u64> {
    let value = bytes.map(|n| n.to_string());
    let mut args = vec!["/bin/pasiv-nix-coordinator", "store-size"];
    args.extend(value.as_deref());
    let output = Builder { api, vm }
        .exec(&args, io::empty())
        .context("Could not access the Nix store size")?;
    let size = std::str::from_utf8(&output)?
        .trim()
        .parse::<u64>()
        .context("Invalid Nix store size response")?;
    ensure!((1..=STORE_BYTES).contains(&size), "Invalid Nix store size");
    Ok(size)
}

fn serve(api: &Api, vm: &Value, start: bool) -> Result<Value> {
    if start {
        api.process(
            vm,
            Process::Main {
                args: vec![BOOT.into(), "coordinator-serve".into()],
                tty: false,
                detach: true,
            },
        )?;
    }
    let builder = Builder { api, vm };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match builder.exec(&[BOOT, "coordinator-ready"], io::empty()) {
            Ok(_) => return Ok(vm.clone()),
            Err(error)
                if INTERRUPTED.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline =>
            {
                return Err(error.context("Nix coordinator is unavailable"));
            }
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

fn template(c: &Catalog) -> Result<Value> {
    if let Some(vm) = c.lookup(TEMPLATE)? {
        ensure!(
            c.record(vm)["nix"] == "builder"
                && vm["status"]["state"] == "stopped"
                && vm["spec"]["uplink"] == "outbound"
                && vm["spec"]["disk"]["vm"].is_null()
                && vm["spec"]["disk"]["volume"] == "root",
            "Cannot use {TEMPLATE} as the Nix builder template"
        );
        return Ok(vm.clone());
    }
    let vm = c.api.create(&json!({
        "mode":"linux", "init_args":["container"], "uplink":"outbound",
        "volumes":{"root":{}}, "disk":{"volume":"root"}
    }))?;
    c.bind_name(&vm, TEMPLATE, json!({"nix":"builder"}))
        .inspect_err(|_| import::discard_vm(c.api, &vm))?;
    Ok(vm)
}

pub(super) fn ensure_running(c: &Catalog, options: &StoreOptions) -> Result<Value> {
    let api = c.api;
    if let Some(vm) = c.lookup(STORE)? {
        let data = c.record(vm);
        let link = &vm["spec"]["pmem_links"]["0"];
        ensure!(
            data["nix"] == "store"
                && vm["spec"]["uplink"] == "outbound"
                && vm["spec"]["interfaces"].as_u64().unwrap_or_default() >= 2
                && link["volume"] == "store"
                && link["vm"].is_null()
                && vm["spec"]["volumes"]["store"]["size_bytes"] == STORE_BYTES,
            "Cannot use {STORE} as the Nix coordinator. Legacy shared stores require fresh Nix infrastructure"
        );
        let builder = c.find(TEMPLATE)?;
        ensure!(
            c.record(builder)["nix"] == "builder" && data["template"] == builder["vm"],
            "Nix builder template changed"
        );
        return match vm["status"]["state"].as_str() {
            Some("running") if vm["status"]["boot"] == "initrd" => serve(api, vm, false),
            Some("stopped") => serve(api, &api.start(vm, true, false)?, true),
            _ => bail!("Stop {STORE} before using it as a coordinator"),
        };
    }
    let Transport::Weirwall(client) = api.transport.as_ref() else {
        bail!(
            "Creating {STORE} needs authenticated Weirwall access. Use --weirwall-url without PASIV_SOCKET or supply --coordinator"
        )
    };
    let url = options
        .guest_weirwall_url
        .as_deref()
        .unwrap_or_else(|| client.origin());
    let origin = reqwest::Url::parse(url).context("Invalid guest Weirwall URL")?;
    ensure!(
        matches!(origin.scheme(), "http" | "https")
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "Expected an HTTP(S) Weirwall origin"
    );
    ensure!(
        !matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "Set --guest-weirwall-url to a Weirwall origin reachable from the VM"
    );
    let path = options
        .weir_wasm
        .as_deref()
        .or(option_env!("PASIV_NIX_WEIR_WASM").map(Path::new))
        .context("Use the packaged CLI or set --weir-wasm to a trusted pasiv_nix.wasm")?;
    let wasm = fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
    let builder = template(c)?;
    let vm = api.create(&json!({
        "mode":"linux", "init_args":["container"], "uplink":"outbound", "interfaces":2,
        "volumes":{"root":{}, "store":{"size_bytes":STORE_BYTES}}, "disk":{"volume":"root"},
        "pmems":1, "pmem_links":{"0":{"volume":"store"}}
    }))?;
    let mut grant = None;
    let result = (|| -> Result<Value> {
        let vm = api.start(&vm, true, false)?;
        let token = client.delegate(
            &wasm,
            json!({
                "namespace":api.namespace, "owner":vm["vm"], "template":builder["vm"],
                "result_bytes":16u64 << 30, "initrd_builder":true
            }),
        )?;
        let token = grant.insert(token);
        Builder { api, vm: &vm }
            .exec(&[BOOT, "coordinator-init", url], token.as_bytes())
            .context("Could not initialize Nix store")?;
        serve(api, &vm, true)?;
        c.bind_name(&vm, STORE, json!({"nix":"store","template":builder["vm"]}))?;
        Ok(vm)
    })();
    if result.is_err() {
        if let Some(token) = grant
            && let Err(error) = client.revoke(&token)
        {
            eprintln!("pasiv: Could not revoke Nix grant: {error:#}");
        }
        import::discard_vm(api, &vm);
    }
    result
}
