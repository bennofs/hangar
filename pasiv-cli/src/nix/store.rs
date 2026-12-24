//! Namespace-local Nix infrastructure. Publish the store only after it is ready.
use super::*;

pub(super) const STORE: &str = "_nix_store";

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

pub(super) fn internal(api: &Api) -> Result<Api> {
    Ok(Api {
        transport: api.transport.clone(),
        namespace: qualify(None, &format!("{}::nix", api.namespace))?,
    })
}

const VERSION: u64 = 1;
const INSTALL: &str = include_str!("../../nix/install.sh");
const FORMAT: &str = r#"set -eu
mkfs.ext4 -q -m 0 -E nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1 /dev/vda >&2
mount -t ext4 /dev/vda /mnt
cat > /mnt/.pasiv-init
chmod 755 /mnt/.pasiv-init
"#;

pub(super) fn global(api: &Api, name: &str) -> Result<Option<Value>> {
    match api.call(
        "get_by_name",
        json!({"extension":"pasiv/cli/v1","name":name}),
    ) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.to_string() == "unknown metadata" => Ok(None),
        Err(e) => Err(e),
    }
}
pub(super) fn save_global(
    api: &Api,
    name: &str,
    old: Option<&Value>,
    data: Value,
) -> Result<Value> {
    let spec = json!({"extension":"pasiv/cli/v1","name":name,"owner":"global","data":data});
    match old {
        Some(m) => api.mutate("update", m, json!({"spec":spec})),
        None => api.call("create", json!({"kind":"metadata","spec":spec})),
    }
}

fn source(o: &StoreOptions) -> Result<File> {
    let path = o
        .bootstrap_src
        .as_deref()
        .or(option_env!("PASIV_NIX_BOOTSTRAP_SRC").map(Path::new))
        .context("Use the packaged CLI or set PASIV_NIX_BOOTSTRAP_SRC")?;
    File::open(path).with_context(|| format!("Cannot read {}", path.display()))
}
fn fingerprint(o: &StoreOptions) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    io::copy(&mut source(o)?, &mut hash)?;
    hash.update(INSTALL);
    hash.update(include_bytes!("../../nix/preboot.sh"));
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) struct Managed {
    pub vm: Value,
    pub release: String,
}

pub(super) fn ipv6(vm: &Value) -> Result<std::net::Ipv6Addr> {
    vm["status"]["network"][2]
        .as_str()
        .context("Missing Pasiv IPv6 address")?
        .parse()
        .context("Invalid Pasiv IPv6 address")
}

fn ready(api: &Api, vm: &Value) -> Result<()> {
    for _ in 0..120 {
        match (Builder { api, vm }).exec(&[INSTALLED_BOOT, "coordinator-ready"], io::empty()) {
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(e.downcast_ref(), Some(import::HelperExit(1)))
                    && !INTERRUPTED.load(Ordering::Relaxed) =>
            {
                thread::sleep(Duration::from_millis(250))
            }
            Err(e) => return Err(e),
        }
    }
    bail!("Nix coordinator failed its readiness check")
}

pub(super) fn client(api: &Api) -> Result<Value> {
    api.create(&json!({"mode":"linux","init_args":["container"],"uplink":"outbound","interfaces":1,"pmems":1,"volumes":{"root":{}},"disk":{"volume":"root"}}))
}

fn format_disk(guest: &Builder) -> Result<()> {
    guest.exec(&["sh", "-ec", FORMAT], guest.platform()?.init)?;
    Ok(())
}

pub(super) fn prepare_disk(
    api: &Api,
    vm: &mut Value,
    store: Option<&Value>,
    o: &StoreOptions,
    tty: bool,
) -> Result<()> {
    let id = vm["vm"].as_str().context("Missing client ID")?;
    let desc = if let Some(store) = store {
        let infra = internal(api)?;
        let bytes = Builder {
            api: &infra,
            vm: store,
        }
        .exec(
            &[
                "/bin/pasiv-nix-coordinator",
                "preboot",
                id,
                vm["incarnation"]
                    .as_str()
                    .context("Missing client incarnation")?,
            ],
            io::empty(),
        )?;
        let mut spec = vm["spec"].clone();
        spec["tty"] = json!(tty);
        spec["pmem_links"]["0"] = json!({"vm":store["vm"],"volume":"store"});
        *vm = api.mutate("update", vm, json!({"spec":spec}))?;
        Some(String::from_utf8(bytes)?)
    } else {
        None
    };
    *vm = api.start(vm, true, false)?;
    let guest = Builder { api, vm };
    format_disk(&guest)?;
    if let Some(desc) = desc {
        guest.exec(&["sh","-ec",r#"
mkdir -p /mnt/bin /mnt/etc /mnt/root /mnt/usr/bin /mnt/nix/store /mnt/nix/var/nix /mnt/sbin /mnt/tmp /mnt/var/lib/pasiv-nix
chmod 1777 /mnt/tmp
chmod 700 /mnt/var/lib/pasiv-nix
printf '%s\n' "$1" > /mnt/var/lib/pasiv-nix/initial
cp -a /etc/nix /etc/ssl /etc/group /etc/passwd /etc/mke2fs.conf /mnt/etc/
cp /bin/busybox /mnt/bin/
ln -s busybox /mnt/bin/sh
ln -s busybox /mnt/bin/env
ln -s /bin/env /mnt/usr/bin/env
touch /mnt/etc/pasiv-nix-seed
cat > /mnt/bin/pasiv-nix-boot
chmod 755 /mnt/bin/pasiv-nix-boot
cat > /mnt/bin/pasiv-nix-entry <<'ENTRY'
#!/run/busybox sh
if [ ! -f /etc/pasiv-nix-env ]; then exec "$@"; fi
# The first boot loaded its process defaults before the runtime was mounted.
read -r runtime < /run/pasiv-runtime-path
read -r tools < "$runtime/path"
export PATH="$tools:$PATH"
exec /bin/bash -c 'declare -ar pasiv_args=("$@"); source /etc/pasiv-nix-env && exec "${pasiv_args[@]}"' pasiv-nix "$@"
ENTRY
chmod 755 /mnt/bin/pasiv-nix-entry
echo '{"args":["/bin/bash"],"env":["HOME=/root","USER=root","PATH=/bin:/usr/bin","NIX_REMOTE=daemon"],"dir":"/","entrypoint":["/bin/pasiv-nix-entry"]}' > /mnt/.pasiv.json
sync
"#,"sh",desc.trim()],include_bytes!("../../nix/preboot.sh").as_slice())?;
        *vm = api.mutate("stop", vm, json!({}))?;
    } else {
        guest.exec(&["sh","-ec",r#"
mkdir -p /mnt/bin /mnt/etc /mnt/nix /mnt/tmp
mount --bind /mnt/nix /nix
mount --bind /mnt/tmp /tmp
mkdir /tmp/src
tar -xf - -C /tmp/src
out=$(nix build --no-update-lock-file --no-link --print-out-paths --cores 2 path:/tmp/src#standalone)
cp /tmp/src/nix-boot.sh /mnt/bin/pasiv-nix-boot
chmod 755 /mnt/bin/pasiv-nix-boot
cp "$out"/pasiv-nix-* /mnt/etc/
umount /tmp
umount /nix
rm -rf /mnt/nix /mnt/tmp
touch /mnt/etc/pasiv-nix-template
"#],source(o)?)?;
    }
    Ok(())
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
    existing_only: bool,
    options: &StoreOptions,
    progress: &Progress,
) -> Result<Managed> {
    let infra = internal(c.api)?;
    let api = &infra;
    let catalog = Catalog::load(api)?;
    let meta = global(api, "nix/release")?;
    let release = fingerprint(options)?;
    // The delegated Wasm is installed separately from the guest release.
    // Rebuilding the coordinator alone leaves the old policy in effect.
    let wasm = options
        .weir_wasm
        .as_deref()
        .or(option_env!("PASIV_NIX_WEIR_WASM").map(Path::new))
        .map(fs::read)
        .transpose()?;
    let previous_policy = meta
        .as_ref()
        .and_then(|m| m["spec"]["data"]["policy"].as_str());
    let policy = wasm.as_ref().map(|bytes| {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    });
    let update_policy = policy.is_some() && policy.as_deref() != previous_policy;
    let delegate = |vm: &Value| -> Result<String> {
        let Transport::Weirwall(client) = api.transport.as_ref() else {
            bail!("Installing the Nix builder policy requires authenticated Weirwall access")
        };
        client.delegate(
            wasm.as_deref().context("Missing Nix Weirwall policy")?,
            json!({
                "namespace":api.namespace, "client_namespace":c.api.namespace,
                "owner":vm["vm"], "result_bytes":16u64<<30, "initrd_builder":true
            }),
        )
    };
    if let Some(m) = &meta {
        ensure!(
            m["spec"]["data"]["version"]
                .as_u64()
                .is_some_and(|v| v <= VERSION),
            "Unsupported Nix namespace version"
        );
    }
    let vm = if let Some(vm) = catalog.lookup(STORE)? {
        let spec = &vm["spec"];
        ensure!(
            catalog.record(vm)["nix"] == "store"
                && matches!(spec["uplink"].as_str(), Some("shared" | "outbound"))
                && spec["pmem_links"]["0"] == json!({"volume":"store"})
                && spec["volumes"]["store"]["size_bytes"] == STORE_BYTES
                && spec["init_args"][0] == "systemd",
            "Cannot use {STORE} as the Nix coordinator"
        );
        if let Some(m) = &meta {
            ensure!(
                m["spec"]["data"]["store"] == vm["vm"]
                    && m["spec"]["data"]["incarnation"] == vm["incarnation"],
                "Managed store identity changed"
            )
        }
        let vm = match vm["status"]["state"].as_str() {
            Some("running") => vm.clone(),
            Some("stopped") => api.start(vm, false, false)?,
            _ => bail!("Resume the Nix coordinator first"),
        };
        if !update_policy
            && meta.as_ref().is_some_and(|m| {
                m["spec"]["data"]["release"] == release && m["spec"]["data"]["version"] == VERSION
            })
        {
            ready(api, &vm)?;
            return Ok(Managed { vm, release });
        }
        if update_policy {
            ensure!(
                matches!(api.transport.as_ref(), Transport::Weirwall(_)),
                "Updating the Nix builder policy requires authenticated Weirwall access"
            );
        }
        progress.stage("Upgrading the Nix store in place");
        let previous = meta
            .as_ref()
            .and_then(|m| m["spec"]["data"]["release"].as_str())
            .unwrap_or_default();
        Builder { api, vm: &vm }.exec(
            &[
                "/run/busybox",
                "sh",
                "-ec",
                INSTALL,
                "install",
                "upgrade",
                previous,
                &release,
            ],
            source(options)?,
        )?;
        if update_policy {
            progress.stage("Updating the Nix builder policy");
            let grant = delegate(&vm)?;
            Builder { api, vm: &vm }.exec(
                &["/bin/pasiv-nix-coordinator", "install-policy", &release],
                grant.as_bytes(),
            )?;
        }
        vm
    } else {
        ensure!(
            !existing_only && meta.is_none(),
            "Missing managed Nix store"
        );
        let Transport::Weirwall(client) = api.transport.as_ref() else {
            bail!(
                "Creating {STORE} needs authenticated Weirwall access. Use --weirwall-url without PASIV_SOCKET or supply --coordinator"
            )
        };
        ensure!(wasm.is_some(), "Missing Nix Weirwall policy");
        progress.stage("Installing the shared Nix store in the tools initrd");
        let vm = api.create(&json!({
            "mode":"linux","init_args":["systemd"],"interfaces":1,
            "uplink":"shared","pmems":1,
            "volumes":{"root":{},"store":{"size_bytes":STORE_BYTES}},
            "disk":{"volume":"root"},"pmem_links":{"0":{"volume":"store"}}
        }))?;
        let mut token = None;
        let mut install = || -> Result<Value> {
            let tools = api.start(&vm, true, false)?;
            let url = match (
                options.guest_weirwall_url.as_deref(),
                &tools["status"]["weirwall_url"],
            ) {
                (Some(url), _) => url,
                (_, Value::Null) => client.origin(),
                (_, Value::String(url)) => url,
                _ => bail!("Invalid guest Weirwall URL"),
            };
            validate_guest_url(url)?;
            let guest = Builder { api, vm: &tools };
            format_disk(&guest)?;
            guest.exec(
                &[
                    "sh",
                    "-ec",
                    INSTALL,
                    "install",
                    "init",
                    url,
                    &release,
                    &ipv6(&tools)?.to_string(),
                ],
                source(options)?,
            )?;
            let grant = token.insert(delegate(&vm)?);
            guest.exec(
                &[
                    "sh",
                    "-ec",
                    "umask 077; cat > /mnt/var/lib/pasiv-nix/token; sync",
                ],
                grant.as_bytes(),
            )?;
            let stopped = api.mutate("stop", &tools, json!({}))?;
            let running = api.start(&stopped, false, false)?;
            ready(api, &running)?;
            catalog.bind_name(&running, STORE, json!({"nix":"store"}))?;
            Ok(running)
        };
        install().inspect_err(|_| {
            if let Some(t) = token
                && let Err(e) = client.revoke(&t)
            {
                eprintln!("pasiv: Could not revoke Nix grant: {e:#}")
            }
            import::discard_vm(api, &vm)
        })?
    };
    ready(api, &vm)?;
    let data = json!({"version":VERSION,"release":release,"policy":policy.as_deref().or(previous_policy),"store":vm["vm"],"incarnation":vm["incarnation"]});
    if let Err(e) = save_global(api, "nix/release", meta.as_ref(), data.clone()) {
        ensure!(
            global(api, "nix/release")?.is_some_and(|m| m["spec"]["data"] == data),
            "{e:#}"
        );
    }
    Ok(Managed { vm, release })
}
