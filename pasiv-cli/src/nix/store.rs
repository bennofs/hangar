//! Namespace-local Nix infrastructure. Publish the store only after it is ready.
use super::*;

pub(super) const STORE: &str = "_nix_store";

const STORE_BYTES: u64 = 1 << 40;
const RESULT_BYTES: u64 = 256 << 30;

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

const SEED_NAME: &str = "nix/seed";
const SEED_SCRIPT: &str = r#"
mkdir -p /mnt/bin /mnt/etc /mnt/root /mnt/usr/bin /mnt/nix/store /mnt/nix/var/nix /mnt/sbin /mnt/tmp /mnt/var/lib/pasiv-nix
chmod 1777 /mnt/tmp
chmod 700 /mnt/var/lib/pasiv-nix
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
cat > /mnt/bin/pasiv-nix-seed-runner <<'RUNNER'
#!/run/busybox sh
set -eu
bb=/run/busybox
exec 3</run/pasiv-restore
data=$($bb cat <&3)
exec 3<&-
$bb rm -f /run/pasiv-restore
[ -n "$data" ] || exit 0
# Disposable task or probe restore: always power off on exit.
trap '$bb poweroff -f' EXIT
set -- $data
op=$1
shift
case "$op" in
    probe)
        tag=$1
        dev=
        tries=0
        while :; do
            for f in /sys/block/pmem*/size; do
                [ -f "$f" ] && read -r sectors < "$f" && [ "$sectors" = 536870912 ] || continue
                dir=${f%/size}
                dev=/dev/${dir##*/}
            done
            [ -b "$dev" ] && break
            tries=$((tries+1))
            [ "$tries" -lt 250 ] || exit 1
            $bb sleep 0.02
        done
        printf '%s' "$tag" | $bb dd of="$dev" bs=4096 seek=67108863 conv=sync,notrunc 2>/dev/null
        $bb sync
        ;;
    run)
        /bin/pasiv-nix-boot task "$*"
        ;;
    *)
        exit 1
        ;;
esac
RUNNER
chmod 755 /mnt/bin/pasiv-nix-seed-runner
echo '{"args":["/bin/bash"],"env":["HOME=/root","USER=root","PATH=/bin:/usr/bin","NIX_REMOTE=daemon"],"dir":"/","entrypoint":["/bin/pasiv-nix-entry"]}' > /mnt/.pasiv.json
truncate -s 274877906944 /mnt/var/lib/pasiv-nix/store.img
mkfs.ext4 -q -F -b 4096 -E nodiscard,assume_storage_prezeroed=1,lazy_itable_init=1,lazy_journal_init=1 /mnt/var/lib/pasiv-nix/store.img >&2
sync
"#;

const SEED_MOUNT: &str = r#"
loop=$(/run/busybox losetup -f)
/run/busybox losetup "$loop" /var/lib/pasiv-nix/store.img
/run/busybox mount -t storefs -o nosuid,nodev "$loop" /nix/store
/run/busybox losetup -d "$loop"
/run/busybox chmod 0755 /nix/store
/run/busybox mkdir -m 0700 /nix/store/.storefs-trash
/run/busybox rm -f /run/pasiv-restore
/run/busybox mkfifo -m 600 /run/pasiv-restore
/bin/pasiv-nix-seed-runner </dev/null >/dev/null 2>&1 &
pid=$!
tries=0
while [ "$tries" -lt 200 ]; do
    wchan=$(/run/busybox cat "/proc/$pid/wchan" 2>/dev/null || true)
    case "$wchan" in *partner*|*fifo*|*pipe*) break ;; esac
    tries=$((tries+1))
    /run/busybox sleep 0.01
done
/run/busybox sync
"#;

fn seed_digest(platform: &import::GuestPlatform, store: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"seed-checkpoint-v6");
    hash.update(store["vm"].as_str().unwrap_or_default());
    hash.update(b"\0");
    hash.update(store["incarnation"].as_str().unwrap_or_default());
    hash.update(b"\0");
    hash.update(FORMAT);
    hash.update(SEED_SCRIPT);
    hash.update(SEED_MOUNT);
    hash.update(include_bytes!("../../nix/preboot.sh"));
    hash.update(platform.init_hash());
    format!("{:x}", hash.finalize())
}

fn seed_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn seed_expired(data: &Value) -> bool {
    seed_now().saturating_sub(data["started"].as_u64().unwrap_or_default()) > 300
}

fn seed_usable(vm: &Value, data: &Value, store: &Value) -> bool {
    let Some(arch) = data["init_arch"].as_str() else {
        return false;
    };
    let Ok(platform) = import::GuestPlatform::for_arch(arch) else {
        return false;
    };
    data["state"] == "ready"
        && data["digest"] == seed_digest(&platform, store)
        && vm["spec"]["frozen"] == true
        && vm["status"]["state"] == "stopped"
        && vm["status"]["checkpoints"]
            .as_array()
            .is_some_and(|c| !c.is_empty())
}

fn grant_store_ro(infra: &Api, store: &Value, peer: &str) -> Result<()> {
    let mut current = store.clone();
    let id = store["vm"].as_str().context("Missing Nix store ID")?;
    for attempt in 0..8 {
        if current["spec"]["volumes"]["store"]["share"][peer] == "ro" {
            return Ok(());
        }
        let mut spec = current["spec"].clone();
        spec["volumes"]["store"]["share"][peer] = json!("ro");
        match infra.mutate("update", &current, json!({"spec": spec})) {
            Ok(_) => return Ok(()),
            Err(e) if attempt < 7 && e.to_string().contains("generation") => {
                thread::sleep(Duration::from_millis(50));
                current = Catalog::load(infra)?
                    .lookup(id)?
                    .cloned()
                    .context("Missing Nix store VM")?;
            }
            Err(e) => return Err(e),
        }
    }
    bail!("Could not grant read-only Nix store access to seed VM")
}

fn take_seed(api: &Api, slot: &Value) -> Result<bool> {
    match api.mutate("delete", slot, json!({})) {
        Ok(_) => Ok(true),
        Err(e) if e.to_string().contains("unknown metadata") => Ok(false),
        Err(e) => Err(e),
    }
}

fn ensure_seed(c: &Catalog, store: &Value, progress: &Progress) -> Result<Value> {
    let infra = internal(c.api)?;
    while let Some(slot) = global(&infra, SEED_NAME)? {
        let data = &slot["spec"]["data"];
        let current = Catalog::load(c.api)?;
        let vm = current
            .lookup(data["vm"].as_str().context("Missing seed VM ID")?)?
            .filter(|v| v["incarnation"] == data["incarnation"]);
        if let Some(vm) = vm
            && seed_usable(vm, data, store)
        {
            return Ok(vm.clone());
        }
        if data["state"] == "building" && !seed_expired(data) && vm.is_some() {
            ensure!(
                !INTERRUPTED.load(Ordering::Relaxed),
                "Nix seed setup interrupted"
            );
            thread::sleep(Duration::from_millis(250));
            continue;
        }
        if take_seed(&infra, &slot)?
            && let Some(vm) = vm
        {
            import::discard_vm(c.api, vm);
        }
    }
    progress.stage("Preparing the frozen Nix client seed");
    let mut vm = c.api.create(&json!({
        "mode":"linux","init_args":["container"],"tty":true,"uplink":"none","memory_mib":256,
        "interfaces":1,"pmems":2,
        "volumes":{"root":{},"result":{"size_bytes":RESULT_BYTES}},
        "disk":{"volume":"root"}
    }))?;
    let slot = match save_global(
        &infra,
        SEED_NAME,
        None,
        json!({"state":"building","vm":vm["vm"],"incarnation":vm["incarnation"],"started":seed_now()}),
    ) {
        Ok(slot) => slot,
        Err(e) => {
            import::discard_vm(c.api, &vm);
            if e.to_string().contains("metadata name already exists") {
                return ensure_seed(c, store, progress);
            }
            return Err(e);
        }
    };
    let ready = (|| -> Result<(Value, String, String)> {
        vm = c.api.start(&vm, true, false)?;
        let guest = Builder {
            api: c.api,
            vm: &vm,
        };
        let platform = guest.platform()?;
        guest.exec(&["sh", "-ec", FORMAT], platform.init)?;
        guest.exec(
            &["sh", "-ec", SEED_SCRIPT],
            include_bytes!("../../nix/preboot.sh").as_slice(),
        )?;
        vm = c.api.mutate("stop", &vm, json!({}))?;
        // Pre-attach the read-only Nix store PMEM (slot 0) and an uncheckpointed
        // 256 GiB result PMEM (slot 1) before taking the seed checkpoint so both
        // devices are already probed and mapped in restored clones (nothing
        // mounts EROFS or reads db.sqlite or result during seed boot, preserving
        // PMEM GC safety, and builders can rebind slot 1 to their per-slot
        // result volume on restore without hotplugging).
        let seed_id = vm["vm"].as_str().context("Missing seed VM ID")?;
        grant_store_ro(&infra, store, seed_id)?;
        let mut spec = vm["spec"].clone();
        spec["pmem_links"]["0"] = json!({"vm":store["vm"],"volume":"store"});
        spec["pmem_links"]["1"] = json!({"volume":"result"});
        vm = c.api.mutate("update", &vm, json!({"spec":spec}))?;
        // Boot once at 256 MiB with uplink=none, pre-mount StoreFS on store.img
        // with empty routes (zero PMEM references), and capture a full checkpoint
        // of only `root` after /.pasiv-init and pasiv-agent are up, before any
        // network routes or Nix enrollment, so clones skip ext4/StoreFS mount
        // and init startup while keeping slot 1 uncheckpointed and rebindable.
        vm = c.api.start(&vm, false, true)?;
        Builder {
            api: c.api,
            vm: &vm,
        }
        .exec(&["/run/busybox", "sh", "-ec", SEED_MOUNT], io::empty())?;
        let mut stream = std::io::BufReader::new(c.api.open(
            "checkpoint",
            json!({"vm":vm["vm"],"kind":"full","volumes":[{"volume":"root"}]}),
        )?);
        loop {
            let frame: Value = crate::recv(&mut stream)?;
            match frame["type"].as_str() {
                Some("captured") => continue,
                Some("done") => {
                    ensure!(frame["vm"].is_object(), "Missing VM in checkpoint reply");
                    vm = frame["vm"].clone();
                    break;
                }
                _ => bail!("Unexpected checkpoint frame"),
            }
        }
        vm = c.api.mutate("stop", &vm, json!({}))?;
        vm = c.freeze_vm(&vm)?;
        Ok((
            vm.clone(),
            platform.oci_arch.to_owned(),
            seed_digest(&platform, store),
        ))
    })()
    .inspect_err(|_| {
        let _ = take_seed(&infra, &slot);
        import::discard_vm(c.api, &vm);
    })?;
    save_global(
        &infra,
        SEED_NAME,
        Some(&slot),
        json!({"state":"ready","vm":ready.0["vm"],"incarnation":ready.0["incarnation"],"init_arch":ready.1,"digest":ready.2}),
    )?;
    Ok(ready.0)
}

pub(super) fn client_from_seed(
    c: &Catalog,
    store: &Value,
    progress: &Progress,
) -> Result<Value> {
    let seed = ensure_seed(c, store, progress)?;
    progress.stage("Copying the frozen Nix client seed");
    c.api.mutate("copy", &seed, json!({}))
}

pub(super) fn client(api: &Api) -> Result<Value> {
    api.create(&json!({"mode":"linux","init_args":["container"],"uplink":"outbound","interfaces":1,"pmems":1,"volumes":{"root":{}},"disk":{"volume":"root"}}))
}

fn format_disk(guest: &Builder) -> Result<()> {
    guest.exec(&["sh", "-ec", FORMAT], guest.platform()?.init)?;
    Ok(())
}

pub(super) fn preboot(api: &Api, store: &Value, id: &str, incarnation: &str) -> Result<String> {
    let infra = internal(api)?;
    let bytes = Builder {
        api: &infra,
        vm: store,
    }
    .exec(
        &["/bin/pasiv-nix-coordinator", "preboot", id, incarnation],
        io::empty(),
    )?;
    Ok(String::from_utf8(bytes)?.trim().to_owned())
}

pub(super) fn prepare_disk(
    api: &Api,
    vm: &mut Value,
    store: Option<&Value>,
    o: &StoreOptions,
) -> Result<()> {
    if let Some(store) = store {
        // The clone still has the seed's full checkpoint, so boot settings
        // such as tty are fixed. Change only live targets here.
        let mut spec = vm["spec"].clone();
        spec["memory_mib"] = json!(0);
        spec["uplink"] = json!("outbound");
        spec["pmem_links"]["0"] = json!({"vm":store["vm"],"volume":"store"});
        *vm = api.mutate("update", vm, json!({"spec":spec}))?;
        return Ok(());
    }
    *vm = api.start(vm, true, false)?;
    let guest = Builder { api, vm };
    format_disk(&guest)?;
    guest.exec(
        &[
            "sh",
            "-ec",
            r#"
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
"#,
        ],
        source(o)?,
    )?;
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
                "owner":vm["vm"], "result_bytes":RESULT_BYTES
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
            "uplink":"shared","pmems":17,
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
