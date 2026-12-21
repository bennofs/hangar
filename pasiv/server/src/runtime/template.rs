//! Host-local boot checkpoints. Never checkpoint a tenant's disk or uplink.
use super::*;

pub(super) struct Template {
    pub state: PathBuf,
    // A competing supervisor must not replace the files during snapshot load.
    _lock: File,
}

fn slot(v: &Vm) -> String {
    let machine = &v.machine;
    let mut name = format!(
        "{}-{}-{}-{}nic",
        machine.backend.exe(),
        if machine.nested { "nested" } else { "plain" },
        if v.mode() == BootMode::Initrd {
            "tools"
        } else {
            "linux"
        },
        machine.interfaces,
    );
    // Cloud Hypervisor's copy-on-write restore requires fixed RAM.
    if machine.backend == Backend::CloudHypervisor {
        name.push_str(&format!("-{}mib", v.live.memory));
    }
    name
}

fn fingerprint(v: &Vm, kvm: Option<&str>) -> Result<String> {
    // Nix store paths identify immutable inputs. Exclude changing cpu MHz,
    // scheduler statistics and other per-boot noise from the CPU signature.
    let cpu = fs::read_to_string("/proc/cpuinfo")?;
    let features: Vec<_> = cpu
        .lines()
        .take_while(|line| !line.is_empty())
        .filter(|line| {
            line.split_once(':').is_some_and(|(key, _)| {
                matches!(
                    key.trim(),
                    "vendor_id"
                        | "cpu family"
                        | "model"
                        | "stepping"
                        | "microcode"
                        | "flags"
                        | "Features"
                        | "CPU implementer"
                        | "CPU variant"
                        | "CPU part"
                        | "CPU revision"
                )
            })
        })
        .collect();
    let inputs = (
        "pasiv-boot-v5",
        env::var("PASIV_GUEST")?,
        binary(v)?.canonicalize()?,
        fs::read_to_string("/proc/version")?,
        features,
        kvm,
        v.live.cpus,
        v.live.memory,
        memory::boot_mib(v),
        v.machine.interfaces,
        v.live.devices["disk"].size,
    );
    Ok(blake3::hash(&serde_cbor::to_vec(&inputs)?)
        .to_hex()
        .to_string())
}

fn valid(dir: &Path, hash: &str, backend: Backend) -> bool {
    fs::read_to_string(dir.join("hash")).is_ok_and(|stored| stored == hash)
        && valid_files(dir, backend)
}

fn valid_files(dir: &Path, backend: Backend) -> bool {
    let files: &[&str] = match backend {
        Backend::Firecracker => &["vm"],
        Backend::CloudHypervisor => &["config.json", "state.json"],
    };
    files.iter().copied().chain([ram_file(backend)]).all(|f| {
        let path = dir.join("state").join(f);
        verify_ram(&path).is_ok() && path.metadata().is_ok_and(|m| m.len() > 0)
    })
}

pub(super) fn acquire(v: &Vm, kvm: Option<&str>) -> Result<Template> {
    let dir = root().join("templates").join(slot(v));
    fs::create_dir_all(&dir)?;
    let hash = fingerprint(v, kvm)?;
    let lock = File::open(&dir)?;
    // A hit can load in parallel with other readers. Recheck after
    // upgrading because another supervisor may have completed the build.
    lock.lock_shared()?;
    if !valid(&dir, &hash, v.machine.backend) {
        lock.unlock()?;
        lock.lock()?;
        if !valid(&dir, &hash, v.machine.backend) {
            rebuild(v, kvm, &dir, &lock, &hash)?;
        }
    }
    Ok(Template {
        state: dir.join("state"),
        _lock: lock,
    })
}

fn rebuild(v: &Vm, kvm: Option<&str>, dir: &Path, lock: &File, hash: &str) -> Result<()> {
    // The hash is the commit record. A crash leaves at most one
    // incomplete slot, never a second generation to garbage collect.
    let marker = dir.join("hash");
    if marker.try_exists()? {
        fs::remove_file(&marker)?;
    }
    let state = dir.join("state");
    if state.try_exists()? {
        fs::remove_dir_all(&state)?;
    }
    lock.sync_all()?;
    let mut builder = v.clone();
    builder.lease = None;
    builder.machine.uplink = Access::None;
    builder.machine.links.clear();
    let result = generate(&mut builder, kvm, dir);
    let cleanup = stop(&builder);
    result.context("creating shared boot checkpoint")?;
    cleanup?;
    ensure!(
        valid_files(dir, v.machine.backend),
        "incomplete boot checkpoint"
    );
    File::open(&state)?.sync_all()?;
    let mut commit = File::create_new(&marker)?;
    commit.write_all(hash.as_bytes())?;
    commit.sync_all()?;
    lock.sync_all()?;
    Ok(())
}

fn generate(v: &mut Vm, kvm: Option<&str>, dir: &Path) -> Result<()> {
    launch(v, None, true)?;
    configure(v, kvm)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    let watch = v.live.watch.as_ref().context("missing template VMM")?;
    // No active vsock connections in the snapshot. The early listener
    // announces itself on the serial console before it blocks in accept().
    loop {
        let ready = v
            .live
            .log
            .lock()
            .unwrap()
            .make_contiguous()
            .windows(BOOT_READY.len())
            .any(|w| w == BOOT_READY.as_bytes());
        if ready {
            break;
        }
        ensure!(
            Instant::now() < deadline && !watch.wait_exit(Duration::from_millis(25))?,
            "guest did not reach pre-disk checkpoint"
        );
    }
    // Capture only boot RAM. After restore, memory::apply grows each clone
    // to its own target without needing to unplug pinned guest pages.
    pause(v, true)?;
    save_memory(v)?;
    // Close all staging writers before publishing shared, root-owned files.
    release_units(v)?;
    finish_snapshot(v, dir, *b"-E")
}

pub(super) fn resume(v: &Vm) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let watch = v.live.watch.as_ref().context("missing VMM")?;
    let mut stream = loop {
        match connect_guest(v, BOOT_PORT) {
            Ok(s) => break s,
            Err(e)
                if Instant::now() >= deadline || watch.wait_exit(Duration::from_millis(25))? =>
            {
                return Err(e).context("connecting to restored boot listener");
            }
            Err(_) => continue,
        }
    };
    send(
        stream.get_mut(),
        &BootIdentity {
            seed: random(32)?,
            realtime: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?,
            systemd: v.mode() == BootMode::Systemd,
            init: v.linux_init().then(|| ImageInit {
                args: v.machine.init_args.clone(),
                exec: v.mode() == BootMode::Exec,
                tty: v.machine.tty,
            }),
        },
    )?;
    if let Some(error) =
        recv::<Option<String>>(&mut stream).context("initializing clone identity")?
    {
        bail!("{error}");
    }
    Ok(())
}
