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
            Guest::Main(Job {
                args: vec![BOOT.into(), "coordinator-serve".into()],
                tty: false,
            }),
            true,
        )?;
    }
    let builder = Builder { api, vm };
    // The guest readiness probe exits 1 until the listener is up.
    loop {
        match builder.exec(&[BOOT, "coordinator-ready"], io::empty()) {
            Ok(_) => return Ok(vm.clone()),
            Err(error)
                if !INTERRUPTED.load(Ordering::Relaxed)
                    && matches!(error.downcast_ref(), Some(import::HelperExit(1))) =>
            {
                thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error.context("Nix coordinator is unavailable")),
        }
    }
}

// Use only a newly allocated root volume as scratch space. After the build,
// clones need just the boot script, bootstrap files and a one-use template marker.
const BOOTSTRAP: &str = r#"set -eu
mkfs.ext4 -q -m 0 -E nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1 /dev/vda >&2
mount -t ext4 /dev/vda /mnt
mkdir /mnt/bin /mnt/etc /mnt/nix /mnt/tmp
chmod 1777 /mnt/tmp
mount -o bind /mnt/nix /nix
mount -o bind /mnt/tmp /tmp
mkdir /tmp/pasiv-nix
tar -xf - -C /tmp/pasiv-nix
test -s /tmp/pasiv-nix/nix-boot.sh
cp /tmp/pasiv-nix/nix-boot.sh /mnt/bin/pasiv-nix-boot
chmod 755 /mnt/bin/pasiv-nix-boot
out=$(nix build --no-update-lock-file --no-link --print-out-paths --cores 2 path:/tmp/pasiv-nix#bootstrap)
for file in pasiv-nix-bootstrap.erofs pasiv-nix-registration pasiv-nix-path; do
    test -s "$out/$file"
    cp "$out/$file" /mnt/etc/
done
umount /tmp
umount /nix
rm -rf /mnt/tmp /mnt/nix
touch /mnt/etc/pasiv-nix-template
sync
fstrim /mnt >&2 || true
umount /mnt
"#;

fn template(c: &Catalog, options: &StoreOptions, progress: &Progress) -> Result<Value> {
    let previous = c.lookup(TEMPLATE)?;
    if let Some(vm) = previous {
        ensure!(
            c.record(vm)["nix"] == "builder"
                && vm["status"]["state"] == "stopped"
                && vm["spec"]["uplink"] == "outbound"
                && vm["spec"]["disk"]["vm"].is_null()
                && vm["spec"]["disk"]["volume"] == "root",
            "Cannot use {TEMPLATE} as the Nix builder template"
        );
        if c.record(vm)["bootstrap"] == 2 {
            ensure!(vm["spec"]["frozen"] == true, "{TEMPLATE} must be frozen");
            return Ok(vm.clone());
        }
        // A failed legacy initialization may have published a blank builder
        // or a seed without a boot script.
        // Rebind its name only after the new template is ready. Never format it.
        ensure!(
            c.record(vm)["bootstrap"].is_null() || c.record(vm)["bootstrap"] == 1,
            "Incompatible Nix builder template. Use a fresh namespace"
        );
    }
    ensure!(
        c.lookup(STORE)?.is_none(),
        "Existing {STORE} requires its original seeded builder template. Use a fresh namespace"
    );
    let path = options.bootstrap_src.as_deref()
        .or(option_env!("PASIV_NIX_BOOTSTRAP_SRC").map(Path::new))
        .context("Use the packaged CLI or set PASIV_NIX_BOOTSTRAP_SRC to a trusted pasiv-nix source archive")?;
    let source = File::open(path).with_context(|| format!("Cannot read {}", path.display()))?;
    let api = c.api;
    progress.stage("Creating the Nix builder VM");
    let vm = api.create(&json!({
        "mode":"linux", "init_args":["container"], "uplink":"outbound",
        "volumes":{"root":{}}, "disk":{"volume":"root"}
    }))?;
    let build = (|| -> Result<Value> {
        progress.stage("Building the Nix bootstrap image in _nix_builder");
        api.start(&vm, true, false)?;
        Builder { api, vm: &vm }
            .exec(&["sh", "-c", BOOTSTRAP], source)
            .context("Could not build the Nix bootstrap image in the tools VM")?;
        progress.stage("Freezing the Nix builder template");
        let stopped = api.mutate("stop", &vm, json!({}))?;
        let frozen = c.freeze_vm(&stopped)?;
        c.bind_name(&frozen, TEMPLATE, json!({"nix":"builder","bootstrap":2}))?;
        if let Some(old) = previous {
            eprintln!(
                "pasiv: Retained the previous {TEMPLATE} as VM {}",
                old["vm"]
            );
        }
        Ok(frozen)
    })();
    build.inspect_err(|_| {
        progress.stage("Removing the failed Nix builder VM");
        import::discard_vm(api, &vm);
    })
}

pub(super) struct Managed {
    pub vm: Value,
    template: Value,
}

fn provision(api: &Api, template: &Value, coordinator: bool) -> Result<Value> {
    let vm = api.mutate("copy", template, json!({}))?;
    let mut spec = vm["spec"].clone();
    spec["interfaces"] = json!(2);
    spec["pmems"] = json!(1);
    if coordinator {
        spec["volumes"]["store"] = json!({"size_bytes":STORE_BYTES});
        spec["pmem_links"]["0"] = json!({"volume":"store"});
    }
    api.mutate("update", &vm, json!({"spec":spec}))
        .inspect_err(|_| import::discard_vm(api, &vm))
}

pub(super) const CLIENT: &str = "_nix_client";

// Freeze only the disk. In particular no secrets, PMEM references, network
// leases, running processes or guest random state can cross client boundaries.
pub(super) fn prepared_client(c: &Catalog, store: &Managed, progress: &Progress) -> Result<Value> {
    let api = c.api;
    let builder = &store.template;
    let version = client_version()?;
    let script = include_bytes!("../../nix/nix-boot.sh");
    let previous = c.lookup(CLIENT)?;
    if let Some(vm) = previous {
        let data = c.record(vm);
        ensure!(
            data["nix"] == "client-template"
                && data["template"] == builder["vm"]
                && vm["spec"]["frozen"] == true
                && vm["status"]["state"] == "stopped"
                && vm["spec"]["pmem_links"]["0"].is_null()
                && vm["spec"]["links"]["1"].is_null()
                && !vm["status"]["checkpoints"]
                    .as_array()
                    .is_some_and(|entries| entries.iter().any(|c| c["kind"] == "full")),
            "Incompatible {CLIENT}. Check the frozen client template"
        );
    }
    let seed = if let Some(vm) = previous.filter(|vm| c.record(vm)["version"] == version) {
        vm.clone()
    } else {
        progress.stage("Preparing the reusable Nix client disk");
        let vm = provision(api, builder, false)?;
        (|| -> Result<Value> {
            let tools = start_tools(api, &vm)?;
            let guest = Builder { api, vm: &tools };
            let platform = guest.platform()?;
            // Existing builders retain their original boot script. Update
            // only the private client copy, never the running coordinator.
            guest.exec(&["sh", "-ec", "cat > /mnt/bin/pasiv-nix-boot"], &script[..])?;
            guest
                .exec(&[BOOT, "seed-client"], platform.init)
                .context("Could not initialize the Nix client template")?;
            let stopped = api.mutate("stop", &tools, json!({}))?;
            let frozen = c.freeze_vm(&stopped)?;
            c.bind_name(
                &frozen,
                CLIENT,
                json!({"nix":"client-template","template":builder["vm"],"version":version}),
            )?;
            if let Some(old) = previous {
                eprintln!("pasiv: Retained the previous {CLIENT} as VM {}", old["vm"]);
            }
            Ok(frozen)
        })()
        .inspect_err(|_| import::discard_vm(api, &vm))?
    };
    progress.stage("Copying the prepared Nix client disk");
    api.mutate("copy", &seed, json!({}))
}

pub(super) fn client(
    c: &Catalog,
    managed: Option<&Managed>,
    options: &StoreOptions,
    progress: &Progress,
) -> Result<Value> {
    // The catalog predates any template created by this invocation.
    let builder = match managed {
        Some(store) => &store.template,
        None => &template(c, options, progress)?,
    };
    progress.stage("Creating the Nix guest from the builder template");
    provision(c.api, builder, false)
}

fn validate_guest_url(url: &str) -> Result<()> {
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
    Ok(())
}

pub(super) fn ensure_running(
    c: &Catalog,
    check_during_boot: bool,
    options: &StoreOptions,
    progress: &Progress,
) -> Result<Managed> {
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
        let builder = template(c, options, progress)?;
        ensure!(
            data["template"] == builder["vm"],
            "Nix builder template changed"
        );
        if check_during_boot
            && vm["status"]["state"] == "running"
            && vm["status"]["boot"] == "initrd"
        {
            // bind_client checks readiness in the same exec as VLAN setup.
            return Ok(Managed {
                vm: vm.clone(),
                template: builder,
            });
        }
        progress.stage("Waiting for the Nix coordinator to be ready");
        let vm = match vm["status"]["state"].as_str() {
            Some("running") if vm["status"]["boot"] == "initrd" => serve(api, vm, false),
            Some("stopped") => serve(api, &start_tools(api, vm)?, true),
            _ => bail!("Stop {STORE} before using it as a coordinator"),
        }?;
        return Ok(Managed {
            vm,
            template: builder,
        });
    }
    let Transport::Weirwall(client) = api.transport.as_ref() else {
        bail!(
            "Creating {STORE} needs authenticated Weirwall access. Use --weirwall-url without PASIV_SOCKET or supply --coordinator"
        )
    };
    let explicit_url = options.guest_weirwall_url.as_deref();
    if let Some(url) = explicit_url {
        validate_guest_url(url)?;
    }
    let path = options
        .weir_wasm
        .as_deref()
        .or(option_env!("PASIV_NIX_WEIR_WASM").map(Path::new))
        .context("Use the packaged CLI or set --weir-wasm to a trusted pasiv_nix.wasm")?;
    let wasm = fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
    let builder = template(c, options, progress)?;
    progress.stage("Creating the shared Nix store VM");
    let vm = provision(api, &builder, true)?;
    let mut grant = None;
    let result = (|| -> Result<Value> {
        let vm = start_tools(api, &vm)?;
        let url = if let Some(url) = explicit_url {
            url
        } else {
            let url = match &vm["status"]["weirwall_url"] {
                Value::Null => client.origin(),
                Value::String(url) => url,
                _ => bail!("Invalid guest Weirwall URL"),
            };
            validate_guest_url(url)?;
            url
        };
        progress.stage("Granting the Nix coordinator access to Pasiv");
        let token = client.delegate(
            &wasm,
            json!({
                "namespace":api.namespace, "owner":vm["vm"], "template":builder["vm"],
                "result_bytes":16u64 << 30, "initrd_builder":true
            }),
        )?;
        let token = grant.insert(token);
        progress.stage("Initializing the shared Nix store");
        Builder { api, vm: &vm }
            .exec(&[BOOT, "coordinator-init", url], token.as_bytes())
            .context("Could not initialize Nix store")?;
        progress.stage("Starting the Nix coordinator");
        serve(api, &vm, true)?;
        c.bind_name(&vm, STORE, json!({"nix":"store","template":builder["vm"]}))?;
        Ok(vm)
    })();
    if result.is_err() {
        progress.stage("Cleaning up the failed Nix coordinator");
        if let Some(token) = grant
            && let Err(error) = client.revoke(&token)
        {
            eprintln!("pasiv: Could not revoke Nix grant: {error:#}");
        }
        import::discard_vm(api, &vm);
    }
    result.map(|vm| Managed {
        vm,
        template: builder,
    })
}

pub(super) fn client_version() -> Result<String> {
    use sha2::{Digest, Sha256};
    let script = include_bytes!("../../nix/nix-boot.sh");
    let mut hash = Sha256::new();
    hash.update(script);
    for arch in ["amd64", "arm64"] {
        hash.update(import::GuestPlatform::for_arch(arch)?.init);
    }
    Ok(format!("{:x}", hash.finalize()))
}
