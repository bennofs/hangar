//! Operations on a single locked VM. All host paths are derived from broker IDs.
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::{
    Access, Backend, BootMode, Start, State, Vm, add_properties, bind_closure, broker,
    check_output, devices, diagnostic, exec_unit, ignore_not_found, network, poll, random,
    readable, run, start_unit, storage_root, volumes,
};
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::{
    BOOT_PORT, BOOT_READY, BootIdentity, EXIT_PORT, Frame, Guest, ImageInit, recv, send,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

const GUEST_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(1);

fn has_leftover_runtime(vm: &Vm) -> Result<bool> {
    Ok(vm.dir().join("jail").try_exists()?
        || vm.dir().join("tpm-jail").try_exists()?
        || Path::new("/run/netns").join(vm.iface()).try_exists()?
        || network::veth_exists(vm)?)
}

pub fn boot(vm: &mut Vm, start: &Start) -> Result<()> {
    let kvm = if vm.machine.boot.nested {
        Some(
            ["intel", "amd"]
                .into_iter()
                .find(|vendor| {
                    fs::read_to_string(format!("/sys/module/kvm_{vendor}/parameters/nested"))
                        .is_ok_and(|value| matches!(value.trim(), "Y" | "1"))
                })
                .context("nested KVM is unavailable or disabled on the host")?,
        )
    } else {
        None
    };
    if has_leftover_runtime(vm)? {
        ensure!(pid(vm)? == 0, "already running");
        // An interrupted boot may have created the namespace, veth or firewall
        // before ever starting a VMM.
        stop(vm).context("clearing previous VM runtime before boot")?;
    }
    devices::prepare(vm, start)?;
    let template = if matches!(start, Start::Cold) && !vm.mode().firmware() {
        Some(acquire_template(vm, kvm)?)
    } else {
        None
    };
    let state = match start {
        Start::Cold => template.as_ref().map(|t| t.state.clone()),
        Start::Restore(path, _, _, _) => Some(path.clone()),
    };
    prepare_jail(&vm.dir().join("jail"))?;
    let (process, bg_net) = launch(vm, state.as_deref(), false, false)?;
    let boot_result = (|| -> Result<()> {
        if let Some(state) = state.as_deref() {
            load_state(vm, &process, state)?;
        } else {
            configure(vm, kvm)?;
        }
        if let Some(loaded) = template {
            drop(loaded);
            resume_template(vm)?;
        }
        if !vm.mode().firmware() {
            let stream = wait_agent(vm)?;
            // Hotplug PMEM before Identity so the guest kernel's nd_pmem probe
            // overlaps with hostname/MAC setup, memory hotplug, and guest_link.
            devices::attach_all(vm, start)?;
            match start {
                Start::Restore(_, _, reseed, data) => {
                    identify(vm, stream, *reseed, Some(data.clone().unwrap_or_default()))?
                }
                Start::Cold => identify(vm, stream, false, None)?,
            }
        }
        Ok(())
    })();
    // Always join background network setup before returning or rolling back.
    let net_result = match bg_net {
        Some(handle) => handle
            .join()
            .map_err(|_| anyhow::anyhow!("background network setup panicked"))?,
        None => Ok(()),
    };
    boot_result?;
    net_result?;
    fault_point!("guest.sent");
    // Firecracker accepts resize requests only after driver activation.
    vm.live.observed.oom = false;
    vm.runtime.balloon_pending = false;
    vm.runtime.settings = None;
    vm.runtime.network = Some((vm.machine.targets.uplink, Default::default()));
    verify(vm)?;
    Ok(())
}

fn load_state(vm: &Vm, process: &Path, state: &Path) -> Result<()> {
    let mounts = fs::read_to_string(process.join("mountinfo"))?;
    ensure!(
        mounts.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.nth(4) == Some("/state")
                && fields
                    .next()
                    .is_some_and(|flags| flags.split(',').any(|f| f == "ro"))
        }),
        "snapshot backing is writable"
    );
    let ram = ram_file(vm.machine.boot.backend);
    let backing = process.join("root/state").join(ram);
    verify_ram(&backing)?;
    ensure!(same(&backing, &state.join(ram))?, "unexpected RAM backing");
    call_backend(
        vm,
        (
            "PUT",
            "/snapshot/load",
            json!({"snapshot_path":"/state/vm","mem_backend":{"backend_type":"File","backend_path":"/state/ram"},"huge_pages":"Transparent","resume_vm":true}),
        ),
        (
            "PUT",
            "/api/v1/vm.restore",
            json!({"source_url":"file:///state","memory_restore_mode":"CopyOnWrite","resume":true}),
        ),
    )?;
    Ok(())
}

fn wait_agent(vm: &Vm) -> Result<UnixStream> {
    Ok(wait_guest(vm, 1024)
        .with_context(|| {
            format!(
                "guest boot with {} MiB RAM (see journalctl -b -u {})",
                vm.runtime.memory,
                vm.unit()
            )
        })?
        .into_inner())
}

fn identify(vm: &Vm, stream: UnixStream, reseed: bool, data: Option<Vec<u8>>) -> Result<()> {
    let reseed = reseed
        .then(|| -> Result<_> {
            Ok((
                random(32)?,
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?,
            ))
        })
        .transpose()?;
    let identity = Guest::Identity(
        format!("p-{}", vm.id),
        (0..vm.machine.boot.interfaces).map(|i| vm.mac(i)).collect(),
        reseed,
        data.map(serde_bytes::ByteBuf::from),
    );
    send(&stream, &identity)?;
    guest_reply(vm, stream)?;
    Ok(())
}

/// A VMM sandbox that outlives its guests. `pasiv-launch` is its first process
/// and exits when `control` closes.
pub struct Sandbox {
    control: UnixStream,
    pub pidfd: File,
    /// The sandbox's root directory as seen through its first process.
    root: PathBuf,
    state: PathBuf,
    pub saved: crate::Saved,
    /// Volumes that a reset may map into each PMEM slot, the slot's own first.
    pub volumes: BTreeMap<String, Vec<(volumes::VolumeRef, PathBuf)>>,
}

/// Set up everything around the VMM of a resettable VM, but no VMM.
pub fn open_sandbox(
    vm: &mut Vm,
    saved: crate::Saved,
    volumes: BTreeMap<String, Vec<(volumes::VolumeRef, PathBuf)>>,
) -> Result<()> {
    if has_leftover_runtime(vm)? {
        ensure!(pid(vm)? == 0, "already running");
        stop(vm).context("clearing previous VM runtime before boot")?;
    }
    let state = saved.dir(vm).join("state");
    let start = Start::Restore(state.clone(), saved, false, None);
    devices::prepare(vm, &start)?;
    let Start::Restore(_, saved, ..) = start else {
        unreachable!()
    };
    ensure!(
        vm.live.devices.keys().eq(saved.devices.keys()),
        "reset requires a checkpoint with every device attached"
    );
    let listener = {
        let jail = vm.dir().join("jail");
        prepare_jail(&jail)?;
        let io = File::open(jail.join("io"))?;
        let listener = UnixListener::bind(format!("/proc/self/fd/{}/launch", io.as_raw_fd()))?;
        fs::set_permissions(jail.join("io/launch"), fs::Permissions::from_mode(0o666))?;
        listener
    };
    let (process, bg_net) = launch(vm, Some(&state), false, true)?;
    let result = (|| -> Result<_> {
        let pidfd = process_fd(vm_pid(&process)?)?;
        let mut fds = [readable(&listener), readable(&pidfd)];
        poll(&mut fds, None)?;
        ensure!(
            fds[1].revents().is_empty(),
            "launcher exited. See journalctl -b -u {}",
            vm.unit()
        );
        let (control, _) = listener.accept()?;
        // No guest has run yet, so only the launcher can have connected.
        // Later the VMM cannot reach this connection.
        fs::remove_file(vm.dir().join("jail/io/launch"))?;
        Ok(Sandbox {
            control,
            pidfd,
            root: process.join("root"),
            state,
            saved,
            volumes,
        })
    })();
    let net = bg_net
        .context("missing network setup")?
        .join()
        .map_err(|_| anyhow::anyhow!("background network setup panicked"))?;
    vm.runtime.sandbox = Some(result?.into());
    net
}

/// Start an idle VMM in the sandbox.
pub fn start_vmm(vm: &mut Vm) -> Result<()> {
    let sandbox = vm.runtime.sandbox.clone().context("missing sandbox")?;
    (&sandbox.control).write_all(b"s")?;
    let pidfd = File::from(crate::handoff::receive_fd(&sandbox.control)?);
    // The launcher only knows its child's PID inside the namespace.
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let pid = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .context("missing pidfd PID")?
        .trim()
        .parse()
        .context("VMM exited at startup")?;
    watch_process(vm, pid, pidfd)?;
    let watch = vm.runtime.watch.as_ref().context("missing VMM watch")?;
    wait_socket(&vm.dir().join("jail/io/api"), &watch.pidfd, || {
        format!(
            "VMM exited before API startup. See journalctl -b -u {}",
            vm.unit()
        )
    })
}

/// Load the checkpoint into the idle VMM and hand the guest its identity.
pub fn start_guest(vm: &mut Vm, reseed: bool, data: Vec<u8>) -> Result<()> {
    let process = verify(vm)?;
    let sandbox = vm.runtime.sandbox.clone().context("missing sandbox")?;
    load_state(vm, &process, &sandbox.state)?;
    identify(vm, wait_agent(vm)?, reseed, Some(data))
}

/// Kill whatever runs in the sandbox and remove everything it could write.
/// Returns the VMM's exit code or negated signal.
pub fn clear_sandbox(vm: &mut Vm) -> Result<i32> {
    let sandbox = vm.runtime.sandbox.clone().context("missing sandbox")?;
    (&sandbox.control).write_all(b"k")?;
    let mut status = [0; 4];
    (&sandbox.control)
        .read_exact(&mut status)
        .context("clearing sandbox")?;
    vm.runtime.watch = None;
    // No process is left that could race with this walk.
    for dir in ["io", "save", "tmp", "var/tmp", "dev/shm", "dev/mqueue"] {
        let entries = match fs::read_dir(sandbox.root.join(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(i32::from_be_bytes(status))
}

fn vm_pid(process: &Path) -> Result<u32> {
    Ok(process
        .file_name()
        .and_then(|name| name.to_str())
        .context("missing process ID")?
        .parse()?)
}

pub fn recover(vm: &mut Vm) -> Result<()> {
    watch(vm, pid(vm)?)?;
    verify(vm)?;
    if vm.mode() == BootMode::Windows {
        verify_tpm(vm)?;
    }
    if broker::frozen(vm)? {
        vm.runtime.deferred_recovery = true;
        return Ok(());
    }
    recover_settings(vm)
}

pub fn recover_settings(vm: &mut Vm) -> Result<()> {
    vm.runtime.deferred_recovery = false;
    if vm.state == State::Paused {
        return ensure_paused(vm, true);
    }
    ensure_running(vm)
}

pub fn pause(vm: &Vm, yes: bool) -> Result<()> {
    call_backend(
        vm,
        (
            "PATCH",
            "/vm",
            json!({"state": if yes { "Paused" } else { "Resumed" }}),
        ),
        (
            "PUT",
            if yes {
                "/api/v1/vm.pause"
            } else {
                "/api/v1/vm.resume"
            },
            Value::Null,
        ),
    )?;
    Ok(())
}

pub fn ensure_running(vm: &Vm) -> Result<()> {
    ensure_paused(vm, false)
}

fn ensure_paused(vm: &Vm, paused: bool) -> Result<()> {
    // A broker crash during snapshot creation can leave the VMM paused.
    let info = call_backend(
        vm,
        ("GET", "/", Value::Null),
        ("GET", "/api/v1/vm.info", Value::Null),
    )?;
    match info["state"].as_str() {
        Some("Running") if paused => pause(vm, true),
        Some("Paused") if !paused => pause(vm, false),
        Some("Running" | "Paused") => Ok(()),
        _ => bail!("unexpected VMM state"),
    }
}

// Keep the agent stream open until exit. A guest may power off before
// replying, so only the VMM pidfd establishes that shutdown completed.
pub fn request_poweroff(vm: &Vm) -> Result<Option<UnixStream>> {
    verify(vm)?;
    if vm.mode().firmware() {
        api(vm, "PUT", "/api/v1/vm.power-button", Value::Null)?;
        Ok(None)
    } else {
        let stream = stream(vm, &Guest::Poweroff)?;
        Ok(Some(stream))
    }
}

pub fn stop(vm: &Vm) -> Result<()> {
    release_units(vm)?;
    fault_point!("runtime.units.released");
    network::remove(vm)?;
    for name in ["jail", "tpm-jail"] {
        ignore_not_found(fs::remove_dir_all(vm.dir().join(name)))?;
    }
    Ok(())
}

pub fn snapshot(vm: &Vm, dest: &Path, saved: &crate::Saved) -> Result<()> {
    verify(vm)?;
    clear_snapshot_files(vm)?;
    {
        let _guard = volumes::lock()?;
        saved.capture_storage(vm, dest)?;
    }
    fault_point!("snapshot.disk");
    save_memory(vm)?;
    fault_point!("snapshot.memory");
    Ok(())
}

// The VMM has finished writing. Guests can resume before this step.
pub fn finish_snapshot(vm: &Vm, dest: &Path) -> Result<()> {
    let save = vm.dir().join("jail/save");
    let state = dest.join("state");
    ignore_not_found(fs::remove_dir_all(&state))?;
    fs::create_dir(&state)?;
    let ram = ram_file(vm.machine.boot.backend);
    for entry in fs::read_dir(&save)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "expected regular snapshot file"
        );
        let name = entry.file_name();
        let name_str = name.to_str().context("invalid snapshot filename")?;
        ensure!(
            !name_str.contains(['\\', ':']) && !name_str.chars().any(char::is_control),
            "invalid snapshot filename"
        );
        let target = state.join(&name);
        if name == ram {
            // Pin and unlink the staging file before modifying it. Never punch
            // another link or follow a replacement inside the writable jail.
            let file = File::options()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(entry.path())?;
            fs::remove_file(entry.path())?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.nlink() == 0 && meta.uid() == vm.live.observed.uid,
                "invalid staged RAM file"
            );
            // The fault suite can hold this worker while exercising the
            // command loop, independent of host speed or snapshot size.
            #[cfg(feature = "fault-injection")]
            faults::hold(vm.dir().join("hold-sparse"))?;
            volumes::punch_zeros(&file, meta.len()).context("sparsifying guest RAM")?;
            fault_point!("snapshot.sparse");
            // A VMM could retain writable descriptors to staging. Only share
            // the new, broker-owned read-only inode between saved VMs.
            volumes::clone_open(&file, &target, 0o444)?;
        } else {
            volumes::clone_file(&entry.path(), &target, 0o444)?;
            fs::remove_file(entry.path())?;
        }
    }
    ensure!(state.join(ram).is_file(), "missing snapshot RAM");
    fs::set_permissions(state, fs::Permissions::from_mode(0o555))?;
    Ok(())
}

// Files in the VMM's save directory are temporary. Published snapshots
// live in checkpoint slots outside the jail.
pub fn clear_snapshot_files(vm: &Vm) -> Result<()> {
    let save = vm.dir().join("jail/save");
    if save.try_exists()? {
        for p in fs::read_dir(save)? {
            let p = p?;
            if p.file_type()?.is_dir() {
                fs::remove_dir_all(p.path())?;
            } else {
                fs::remove_file(p.path())?;
            }
        }
    }
    Ok(())
}

fn save_memory(vm: &Vm) -> Result<()> {
    call_backend(
        vm,
        (
            "PUT",
            "/snapshot/create",
            json!({"snapshot_type":"Full","sync_snapshot_files":false,"snapshot_path":"/save/vm","mem_file_path":"/save/ram"}),
        ),
        (
            "PUT",
            "/api/v1/vm.snapshot",
            json!({"destination_url":"file:///save"}),
        ),
    )?;
    Ok(())
}

pub fn verify_ram(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o222 == 0,
        "invalid snapshot backing"
    );
    Ok(())
}

fn ram_file(backend: Backend) -> &'static str {
    match backend {
        Backend::Firecracker => "ram",
        Backend::CloudHypervisor => "memory-ranges",
    }
}

// Template generation uses the same isolated systemd unit as normal boots.
fn launch(
    vm: &mut Vm,
    state: Option<&Path>,
    building: bool,
    resettable: bool,
) -> Result<(PathBuf, Option<std::thread::JoinHandle<Result<()>>>)> {
    let jail = vm.dir().join("jail");
    let io = jail.join("io");
    fs::create_dir(jail.join("save"))?;
    let mut cmd = exec_unit(&vm.unit());
    add_properties(&mut cmd, SANDBOX_PROPERTIES);
    add_properties(
        &mut cmd,
        &[
            // The guest controls the serial console.
            "StandardError=journal",
            "MountAPIVFS=yes",
            "ProtectProc=invisible",
            "SystemCallFilter=~@mount @reboot @swap @module @raw-io @debug",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "DeviceAllow=/dev/kvm rw",
            "BindPaths=/dev/kvm",
            "SupplementaryGroups=kvm",
            "ReadWritePaths=+/io +/save",
            "LimitNOFILE=4096",
            // Forced poweroff must work even when namespace PID 1 ignores SIGTERM.
            "KillMode=control-group",
            "KillSignal=SIGKILL",
            "SuccessExitStatus=SIGKILL",
            "DeviceAllow=/dev/net/tun rw",
            "BindPaths=/dev/net/tun",
        ],
    );
    let mut property = |s: &str| {
        cmd.arg(format!("--property={s}"));
    };
    if vm.mode() == BootMode::Windows {
        start_tpm(vm)?;
        property(&format!("BindsTo={}", tpm_unit(vm)));
        property(&format!("After={}", tpm_unit(vm)));
        property(&format!(
            "BindReadOnlyPaths={}/tpm-jail/io:/tpm",
            vm.dir().display()
        ));
    }
    let bg_prepare = if building {
        None
    } else {
        network::create_namespace(vm).context("preparing VM network namespace")?;
        let vm_net = vm.clone();
        Some(std::thread::spawn(move || {
            network::finish_prepare(&vm_net).context("preparing VM network namespace")
        }))
    };
    property(&format!("RootDirectory={}", jail.display()));
    property(&format!("NetworkNamespacePath=/run/netns/{}", vm.iface()));
    bind_closure(&mut cmd, "PASIV_CLOSURE")?;
    let mut property = |s: &str| {
        cmd.arg(format!("--property={s}"));
    };
    if vm.mode().firmware() {
        property(&format!(
            "BindReadOnlyPaths={}:/firmware",
            env::var("PASIV_FIRMWARE")?
        ));
    } else {
        let guest = env::var("PASIV_GUEST")?;
        let initrd = if vm.mode() == BootMode::Initrd {
            "tools-initrd"
        } else {
            "initrd"
        };
        property(&format!("BindReadOnlyPaths={guest}/kernel:/kernel"));
        property(&format!("BindReadOnlyPaths={guest}/{initrd}:/initrd"));
    }
    let disk = &vm.live.devices["disk"];
    let path = if building {
        // Templates must never see a tenant volume.
        let blank = jail.join("blank");
        let file = File::create_new(&blank)?;
        file.set_len(disk.size)?;
        file.set_permissions(fs::Permissions::from_mode(0o666))?;
        blank
    } else {
        for access in ["ro", "rw"] {
            let mount = if access == "ro" {
                "BindReadOnlyPaths"
            } else {
                "BindPaths"
            };
            property(&format!(
                "{mount}={}/pins/{access}:/{access}",
                vm.dir().display()
            ));
        }
        vm.dir().join("block")
    };
    let mount = if disk.ro {
        "BindReadOnlyPaths"
    } else {
        "BindPaths"
    };
    property(&format!("{mount}={}:/disk0", path.display()));
    property(&format!(
        "StandardOutput=file:{}/serial",
        vm.dir().display()
    ));
    property(&format!("Slice=pasiv-{}.slice", vm.id));
    // Enable the CPU controller in the parent hierarchy even without module.nix.
    property("CPUWeight=100");
    if let Some(p) = state {
        property(&format!("BindReadOnlyPaths={}:/state", p.display()))
    }
    let fc = vm.machine.boot.backend == Backend::Firecracker;
    if resettable {
        cmd.arg(launcher()?);
    }
    cmd.arg(binary(vm)?)
        .arg(if fc { "--api-sock" } else { "--api-socket" })
        .arg("/io/api");
    if fc {
        cmd.arg("--enable-pci");
    } else {
        cmd.args(["--seccomp", "true"]);
        // Managed guests need identity, network and workload setup after reset.
        // Firmware guests can reboot directly in Cloud Hypervisor.
        if !vm.mode().firmware() {
            cmd.args(["--guest-reset-action", "exit-vmm"]);
        }
    }
    if building {
        network::prepare(vm).context("preparing VM network namespace")?;
    }
    let started = (|| -> Result<PathBuf> {
        start_unit(&mut cmd, "starting VMM")?;
        let main_pid = pid(vm)?;
        if !resettable {
            watch(vm, main_pid)
                .with_context(|| format!("watching VMM. See journalctl -b -u {}", vm.unit()))?;
            let watch = vm.runtime.watch.as_ref().context("missing VMM watch")?;
            wait_socket(&io.join("api"), &watch.pidfd, || {
                format!(
                    "VMM exited before API startup. See journalctl -b -u {}",
                    vm.unit()
                )
            })?;
        }
        fault_point!("vm.vmm.ready");
        broker::launched(vm)?;
        vm.live.observed.uid = process_uid(main_pid)?;
        let process = verify(vm)?;
        std::os::unix::fs::chown(
            jail.join("save"),
            Some(vm.live.observed.uid),
            Some(vm.live.observed.uid),
        )?;
        if vm.mode() == BootMode::Windows {
            verify_tpm(vm)?;
        }
        if building {
            network::tap(vm)?;
            fault_point!("vm.network.ready");
        } else {
            // Create tap devices (down, no veth yet) so /snapshot/load can open
            // them immediately while firewall/tc/router setup finishes in parallel.
            network::create_taps(vm)?;
        }
        Ok(process)
    })();
    let process = match started {
        Ok(ok) => ok,
        Err(e) => {
            if let Some(handle) = bg_prepare {
                let _ = handle.join();
            }
            return Err(e);
        }
    };
    let bg_net = bg_prepare.map(|prep| {
        let vm_net = vm.clone();
        std::thread::spawn(move || -> Result<()> {
            prep.join()
                .map_err(|_| anyhow::anyhow!("background network prepare panicked"))??;
            network::finish_tap(&vm_net)?;
            fault_point!("vm.network.ready");
            Ok(())
        })
    });
    Ok((process, bg_net))
}

fn configure(vm: &Vm, kvm: Option<&str>) -> Result<()> {
    let machine = &vm.machine;
    let base = devices::boot_mib(vm);
    let extra = (vm.runtime.memory - base).next_multiple_of(128);
    // Allow some hotplugged blocks to hold kernel allocations (including
    // page metadata) when boot memory is small relative to total RAM.
    let mut cmdline = format!(
        "console=ttyS0 reboot=k panic=1 quiet random.trust_cpu=on memhp_default_state=online memory_hotplug.online_policy=auto-movable systemd.getty_auto=no{}",
        if vm.mode() == BootMode::Initrd {
            " pasiv.initrd=1"
        } else {
            ""
        }
    );
    if let Some(vendor) = kvm {
        cmdline.push_str(&format!(" pasiv.kvm={vendor}"));
    }
    let put = |p: &str, d| api(vm, "PUT", p, d);
    if machine.boot.backend == Backend::Firecracker {
        put(
            "/machine-config",
            json!({"vcpu_count":vm.runtime.cpus,"mem_size_mib":base}),
        )?;
        // Firecracker exposes host KVM features by default. Clear VMX
        // (CPUID.1:ECX[5]) and SVM (CPUID.80000001:ECX[2]) on every vCPU.
        if cfg!(target_arch = "x86_64") && !machine.boot.nested {
            put(
                "/cpu-config",
                json!({"cpuid_modifiers":[
                    {"leaf":"0x1","subleaf":"0x0","flags":0,"modifiers":[
                        {"register":"ecx","bitmap":"0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx"}]},
                    {"leaf":"0x80000001","subleaf":"0x0","flags":0,"modifiers":[
                        {"register":"ecx","bitmap":"0bxxxxxxxxxxxxxxxxxxxxxxxxxxxxx0xx"}]}
                ]}),
            )?;
        }
        if extra != 0 {
            put("/hotplug/memory", json!({"total_size_mib":extra}))?;
        }
        put(
            "/boot-source",
            json!({"kernel_image_path":"/kernel","initrd_path":"/initrd","boot_args":cmdline}),
        )?;
        put(
            "/drives/d0",
            json!({
                "drive_id": "d0",
                "path_on_host": "/disk0",
                "is_root_device": false,
                "is_read_only": vm.live.devices["disk"].ro,
                "io_engine": "Sync",
                "discard": !vm.live.devices["disk"].ro,
            }),
        )?;
        for i in 0..machine.boot.interfaces {
            let name = format!("eth{i}");
            put(
                &format!("/network-interfaces/{name}"),
                json!({"iface_id":name,"host_dev_name":format!("tap{i}"),"guest_mac":vm.mac(i)}),
            )?;
        }
        put("/vsock", json!({"guest_cid":3,"uds_path":"/io/vsock"}))?;
        put(
            "/balloon",
            json!({"amount_mib":0,"stats_polling_interval_s":60,"deflate_on_oom":true,"free_page_reporting":true}),
        )?;
        put("/actions", json!({"action_type":"InstanceStart"}))?;
    } else {
        let mut pmem = Vec::new();
        let mut config = json!({
            "cpus":{"boot_vcpus":vm.runtime.cpus,"max_vcpus":vm.runtime.cpus,"nested":machine.boot.nested},
            "memory":{"size":base<<20},
            "disks":[{"id":"d0","path":"/disk0","image_type":"Raw","readonly":vm.live.devices["disk"].ro}],
            "serial":{"mode":"Tty"}, "console":{"mode":"Off"},
            "net":(0..machine.boot.interfaces).map(|i|json!({"tap":format!("tap{i}"),"mac":vm.mac(i)})).collect::<Vec<_>>()
        });
        if vm.mode().firmware() {
            for (id, a) in &vm.live.devices {
                if id != "disk" {
                    pmem.push(devices::ch_config(id, a));
                }
            }
            config["payload"] = json!({"firmware":"/firmware"});
            if vm.mode() == BootMode::Windows {
                config["cpus"]["kvm_hyperv"] = json!(true);
                config["tpm"] = json!({"socket":"/tpm/control"});
            }
        } else {
            config["payload"] = json!({"kernel":"/kernel","initramfs":"/initrd","cmdline":cmdline});
            config["vsock"] = json!({"cid":3,"socket":"/io/vsock"});
        }
        if !pmem.is_empty() {
            config["pmem"] = Value::Array(pmem);
        }
        config["balloon"] = json!({"size":0,"deflate_on_oom":true,"free_page_reporting":true});
        put("/api/v1/vm.create", config)?;
        put("/api/v1/vm.boot", Value::Null)?;
    }
    Ok(())
}

const SANDBOX_PROPERTIES: &[&str] = &[
    "DynamicUser=yes",
    "PrivatePIDs=yes",
    "PrivateIPC=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "NoNewPrivileges=yes",
    "CapabilityBoundingSet=",
    "RestrictNamespaces=yes",
    "RestrictSUIDSGID=yes",
    "SystemCallArchitectures=native",
    "UMask=0077",
    "TimeoutStopSec=2s",
];

fn prepare_jail(jail: &Path) -> Result<PathBuf> {
    ignore_not_found(fs::remove_dir_all(jail))?;
    let io = jail.join("io");
    fs::create_dir_all(&io)?;
    fs::set_permissions(&io, fs::Permissions::from_mode(0o777))?;
    Ok(io)
}

// Host-local boot checkpoints. Never checkpoint a tenant's disk or uplink.

struct Template {
    state: PathBuf,
    // A competing supervisor must not replace the files during snapshot load.
    _lock: File,
}

fn acquire_template(vm: &Vm, kvm: Option<&str>) -> Result<Template> {
    let dir = storage_root().join("templates").join(slot(vm));
    fs::create_dir_all(&dir)?;
    let hash = fingerprint(vm, kvm)?;
    let lock = File::open(&dir)?;
    // A hit can load in parallel with other readers. Recheck after
    // upgrading because another supervisor may have completed the build.
    lock.lock_shared()?;
    if !valid(&dir, &hash, vm.machine.boot.backend) {
        lock.unlock()?;
        lock.lock()?;
        if !valid(&dir, &hash, vm.machine.boot.backend) {
            rebuild(vm, kvm, &dir, &lock, &hash)?;
        }
    }
    Ok(Template {
        state: dir.join("state"),
        _lock: lock,
    })
}

fn resume_template(vm: &Vm) -> Result<()> {
    let mut stream = wait_guest(vm, BOOT_PORT).context("connecting to restored boot listener")?;
    send(
        stream.get_mut(),
        &BootIdentity {
            seed: random(32)?,
            realtime: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?,
            init: (vm.mode() != BootMode::Initrd).then(|| ImageInit {
                args: vm.machine.boot.init_args.clone(),
                exec: vm.mode() == BootMode::Exec,
                tty: vm.machine.boot.tty,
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

fn rebuild(vm: &Vm, kvm: Option<&str>, dir: &Path, lock: &File, hash: &str) -> Result<()> {
    // The hash is the commit record. A crash leaves at most one
    // incomplete slot, never a second generation to garbage collect.
    let marker = dir.join("hash");
    ignore_not_found(fs::remove_file(&marker))?;
    let state = dir.join("state");
    ignore_not_found(fs::remove_dir_all(&state))?;
    lock.sync_all()?;
    let mut builder = vm.clone();
    builder.lease = None;
    builder.machine.targets.uplink = Access::None;
    builder.machine.targets.links.clear();
    let result = generate(&mut builder, kvm, dir);
    let cleanup = stop(&builder);
    if let Err(err) = result {
        cleanup.with_context(|| {
            format!("creating shared boot checkpoint failed: {err:#}; cleanup failed")
        })?;
        return Err(err).context("creating shared boot checkpoint");
    }
    cleanup.context("stopping boot checkpoint builder")?;
    ensure!(
        valid_files(dir, vm.machine.boot.backend),
        "incomplete boot checkpoint"
    );
    File::open(&state)?.sync_all()?;
    let mut commit = File::create_new(&marker)?;
    commit.write_all(hash.as_bytes())?;
    commit.sync_all()?;
    lock.sync_all()?;
    Ok(())
}

fn generate(vm: &mut Vm, kvm: Option<&str>, dir: &Path) -> Result<()> {
    prepare_jail(&vm.dir().join("jail"))?;
    launch(vm, None, true, false)?;
    configure(vm, kvm)?;
    let watch = vm.runtime.watch.as_ref().context("missing template VMM")?;
    // No active vsock connections in the snapshot. The early listener
    // announces itself on the serial console before it blocks in accept().
    loop {
        let ready = vm
            .runtime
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
            !watch.wait_exit(GUEST_POLL_INTERVAL)?,
            "guest did not reach pre-disk checkpoint"
        );
    }
    // Capture only boot RAM. After restore, devices::apply grows each clone
    // to its own target without needing to unplug pinned guest pages.
    pause(vm, true)?;
    save_memory(vm)?;
    // Close all staging writers before publishing shared, root-owned files.
    release_units(vm)?;
    finish_snapshot(vm, dir)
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

fn fingerprint(vm: &Vm, kvm: Option<&str>) -> Result<String> {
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
        "pasiv-boot-v7",
        env::var("PASIV_GUEST")?,
        binary(vm)?.canonicalize()?,
        fs::read_to_string("/proc/version")?,
        features,
        kvm,
        vm.runtime.cpus,
        vm.runtime.memory,
        devices::boot_mib(vm),
        vm.machine.boot.interfaces,
        vm.live.devices["disk"].size,
        vm.live.devices["disk"].ro,
    );
    Ok(blake3::hash(&serde_cbor::to_vec(&inputs)?)
        .to_hex()
        .to_string())
}

fn slot(vm: &Vm) -> String {
    let machine = &vm.machine;
    let mut name = format!(
        "{}-{}-{}-{}nic",
        machine.boot.backend.exe(),
        if machine.boot.nested {
            "nested"
        } else {
            "plain"
        },
        if vm.mode() == BootMode::Initrd {
            "tools"
        } else {
            "linux"
        },
        machine.boot.interfaces,
    );
    // Cloud Hypervisor's copy-on-write restore requires fixed RAM.
    if machine.boot.backend == Backend::CloudHypervisor {
        name.push_str(&format!("-{}mib", vm.runtime.memory));
    }
    name
}

fn start_tpm(vm: &Vm) -> Result<()> {
    ensure!(
        unit_pid(&tpm_unit(vm))? == 0,
        "software TPM already running"
    );
    let jail = vm.dir().join("tpm-jail");
    // The broker's 0700 store hides this directory from host users. Only
    // this VM receives a read-only bind of it, never the TPM root.
    let io = prepare_jail(&jail)?;
    let state = vm.dir().join("tpm-state");
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&state)?;
    ensure!(file.metadata()?.is_file(), "invalid TPM state");

    let mut cmd = exec_unit(&tpm_unit(vm));
    cmd.arg(format!("--slice=pasiv-{}.slice", vm.id));
    add_properties(&mut cmd, SANDBOX_PROPERTIES);
    add_properties(
        &mut cmd,
        &[
            "PrivateNetwork=yes",
            "MountAPIVFS=no",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ProtectKernelLogs=yes",
            "ProtectClock=yes",
            "ProtectHostname=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@privileged @resources @mount @debug @keyring",
            "LimitCORE=0",
            "LimitNOFILE=64",
            "LimitFSIZE=8M",
            "MemoryMax=64M",
            "TasksMax=8",
            "ReadWritePaths=+/io",
        ],
    );
    cmd.arg(format!("--property=RootDirectory={}", jail.display()))
        .arg(format!("--property=BindPaths={}:/state", state.display()));
    bind_closure(&mut cmd, "PASIV_SWTPM_CLOSURE")?;
    cmd.arg(env::var("PASIV_SWTPM")?).args([
        "socket",
        "--tpm2",
        "--seccomp",
        "action=kill",
        "--ctrl",
        "type=unixio,path=/io/control,mode=0666",
        "--tpmstate",
        "backend-uri=file:///state,mode=0600,lock",
    ]);
    start_unit(&mut cmd, "starting software TPM")?;
    // swtpm opens state on the first INIT from Cloud Hypervisor. Assign
    // this boot's dynamic UID before the VMM can connect.
    let uid = verify_tpm(vm)?;
    std::os::unix::fs::fchown(&file, Some(uid), Some(uid))?;
    let pidfd = process_fd(unit_pid(&tpm_unit(vm))?)?;
    wait_socket(&io.join("control"), &pidfd, || {
        "software TPM exited before creating its control socket".into()
    })?;
    // Once bound, the helper needs no writable directory.
    fs::set_permissions(&io, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn verify_tpm(vm: &Vm) -> Result<u32> {
    let p = PathBuf::from(format!("/proc/{}", unit_pid(&tpm_unit(vm))?));
    let uid = fs::metadata(&p)?.uid();
    let jail = vm.dir().join("tpm-jail");
    let exe = env::var("PASIV_SWTPM")?;
    verify_process(&p, uid, &jail, Path::new(&exe))?;
    ensure!(uid != vm.live.observed.uid, "shared TPM and VMM identity");
    ensure!(
        same(&p.join("root/state"), &vm.dir().join("tpm-state"))?
            && !p.join("root/dev/kvm").try_exists()?
            && !p.join("root/dev/net/tun").try_exists()?,
        "invalid TPM sandbox"
    );
    Ok(uid)
}

// A VMM can use its TPM control socket but cannot read or replace its state.
fn tpm_unit(vm: &Vm) -> String {
    format!("pasiv-tpm-{}.service", vm.id)
}

pub struct Watch {
    pub pid: u32,
    pub pidfd: File,
    pub exit: Option<UnixListener>,
    reboot: Option<std::os::unix::net::UnixListener>,
    pub oom: Option<std::os::unix::net::UnixListener>,
}

// Keep partial reports local to this boot. A guest that stalls mid-message
// must never hold up lifecycle commands or prevent a later reconnect.
#[derive(Clone)]
pub struct ExitReport {
    pub peer: Arc<UnixStream>,
    bytes: [u8; 4],
    used: usize,
    since: Instant,
}

impl ExitReport {
    pub fn expired(&self) -> bool {
        self.since.elapsed() >= Duration::from_secs(2)
    }
}

impl Watch {
    pub fn exit_report(&self, pending: &mut Option<ExitReport>) -> Option<(i32, Arc<UnixStream>)> {
        let mut report = match pending.take() {
            Some(report) => report,
            None => {
                let (peer, _) = self.exit.as_ref()?.accept().ok()?;
                peer.set_nonblocking(true).ok()?;
                ExitReport {
                    peer: Arc::new(peer),
                    bytes: [0; 4],
                    used: 0,
                    since: Instant::now(),
                }
            }
        };
        match (&*report.peer).read(&mut report.bytes[report.used..]) {
            Ok(0) => return None,
            Ok(n) => report.used += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(_) => return None,
        }
        if report.used == report.bytes.len() {
            return Some((i32::from_be_bytes(report.bytes), report.peer));
        }
        if !report.expired() {
            *pending = Some(report);
        }
        None
    }

    pub fn wait_exit(&self, timeout: Duration) -> Result<bool> {
        exited(&self.pidfd, timeout)
    }

    pub fn oom_reported(&self) -> bool {
        let Some(s) = &self.oom else { return false };
        // One allocation can trigger many deflations. Coalesce queued reports
        // without letting a continuously writing guest starve the supervisor.
        for i in 0..256 {
            if s.accept().is_err() {
                return i != 0;
            }
        }
        true
    }

    pub fn reboot_requested(&self) -> bool {
        self.reboot.as_ref().is_some_and(|s| s.accept().is_ok())
    }
}

pub(super) fn watch(vm: &mut Vm, pid: u32) -> Result<()> {
    watch_process(vm, pid, process_fd(pid)?)
}

fn watch_process(vm: &mut Vm, pid: u32, pidfd: File) -> Result<()> {
    let listen = |name: &str, port: u16| -> Result<_> {
        if vm.mode().firmware() {
            return Ok(None);
        }
        // Stage outside the VMM-writable directory and rebind on recovery.
        let path = vm.dir().join(name);
        let _ = fs::remove_file(&path);
        let dir = File::open(vm.dir())?;
        let listener = std::os::unix::net::UnixListener::bind(format!(
            "/proc/self/fd/{}/{name}",
            dir.as_raw_fd()
        ))?;
        listener.set_nonblocking(true)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        fs::rename(path, vm.dir().join(format!("jail/io/vsock_{port}")))?;
        Ok(Some(listener))
    };
    vm.runtime.watch = Some(
        Watch {
            pid,
            pidfd,
            exit: listen("exit", EXIT_PORT)?,
            reboot: listen("reboot", 1025)?,
            oom: listen("oom", 1027)?,
        }
        .into(),
    );
    Ok(())
}

pub fn verify(vm: &Vm) -> Result<PathBuf> {
    let main_pid = match &vm.runtime.watch {
        Some(w) => w.pid,
        None => pid(vm)?,
    };
    let p = PathBuf::from(format!("/proc/{main_pid}"));
    verify_process(
        &p,
        vm.live.observed.uid,
        &vm.dir().join("jail"),
        // Without a VMM the main process of a resettable VM is its launcher.
        &if vm.runtime.watch.is_none() && vm.machine.targets.reset.is_some() {
            launcher()?
        } else {
            binary(vm)?
        },
    )?;
    ensure!(
        same(&p.join("ns/net"), &Path::new("/run/netns").join(vm.iface()))?,
        "unexpected network namespace"
    );
    let dev = p.join("root/dev");
    for f in ["kvm", "net/tun"] {
        ensure!(
            same(&dev.join(f), &Path::new("/dev").join(f))?,
            "missing device"
        )
    }
    for entry in fs::read_dir(&dev)? {
        let n = entry?.file_name();
        ensure!("kvm null zero full random urandom tty pts ptmx shm mqueue fd stdin stdout stderr log core hugepages char net".split_whitespace().any(|s|s==n),"unexpected device");
    }
    ensure!(
        fs::read_dir(dev.join("net"))?.count() == 1,
        "unexpected network device"
    );
    Ok(p)
}

fn verify_process(p: &Path, uid: u32, jail: &Path, exe: &Path) -> Result<()> {
    ensure!(
        (61184..=65519).contains(&uid)
            && same(&p.join("root"), jail)?
            && same(&p.join("exe"), exe)?,
        "invalid identity or root"
    );
    for ns in ["mnt", "net", "ipc", "pid"] {
        ensure!(
            !same(&p.join("ns").join(ns), &Path::new("/proc/self/ns").join(ns))?,
            "shared namespace"
        )
    }
    for task in fs::read_dir(p.join("task"))? {
        let status = fs::read_to_string(task?.path().join("status"))?;
        let fields: BTreeMap<_, _> = status
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, s)| (k, s.trim()))
            .collect();
        ensure!(
            fields["Uid"]
                .split_whitespace()
                .all(|u| u == uid.to_string())
                && fields["NoNewPrivs"] == "1"
                && fields["Seccomp"] == "2",
            "invalid jail"
        );
        for k in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            ensure!(
                u64::from_str_radix(fields[k], 16)? == 0,
                "capability retained"
            );
        }
    }
    Ok(())
}

pub(super) fn pid(vm: &Vm) -> Result<u32> {
    unit_pid(&vm.unit())
}

pub(super) fn unit_pid(unit: &str) -> Result<u32> {
    run(Command::new("systemctl").args(["show", "--value", "-p", "MainPID", unit]))
        .and_then(|pid| Ok(pid.parse()?))
        .with_context(|| format!("reading MainPID for {unit}"))
}

fn launcher() -> Result<PathBuf> {
    Ok(env::var_os("PASIV_LAUNCH").context("PASIV_LAUNCH")?.into())
}

// The launcher is not dumpable, so root owns its /proc files.
fn process_uid(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .context("missing process UID")?
        .parse()
        .context("invalid process UID")
}

fn binary(vm: &Vm) -> Result<PathBuf> {
    env::split_paths(&env::var_os("PATH").context("PATH")?)
        .map(|p| p.join(vm.machine.boot.backend.exe()))
        .find(|p| p.is_file())
        .context("missing VMM")
}

pub fn same(a: &Path, b: &Path) -> Result<bool> {
    let x = a.metadata()?;
    let y = b.metadata()?;
    Ok(x.ino() == y.ino() && x.dev() == y.dev())
}

pub(super) fn process_fd(pid: u32) -> Result<File> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let pid = Pid::from_raw(pid.try_into()?).context("missing service PID")?;
    Ok(File::from(pidfd_open(pid, PidfdFlags::empty())?))
}

pub(super) fn exited(pidfd: &File, interval: Duration) -> Result<bool> {
    let mut fd = [readable(pidfd)];
    let n = poll(&mut fd, Some(interval))?;
    ensure!(
        !fd[0].revents().contains(rustix::event::PollFlags::NVAL),
        "invalid process watch"
    );
    Ok(n > 0)
}

pub fn guest(vm: &Vm, msg: Guest) -> Result<String> {
    let stream = stream(vm, &msg)?;
    guest_reply(vm, stream)
}

pub fn stream(vm: &Vm, msg: &Guest) -> Result<UnixStream> {
    let s = connect_guest(vm, 1024)?.into_inner();
    send(&s, msg)?;
    Ok(s)
}

pub fn connect_guest(vm: &Vm, port: u32) -> Result<BufReader<UnixStream>> {
    let mut s = socket(vm, "vsock").context("connecting to guest vsock")?;
    // Firecracker reads the handshake in one receive. Formatting directly
    // into the socket can send the prefix before the port and newline.
    s.write_all(format!("CONNECT {port}\n").as_bytes())?;
    let mut line = String::new();
    let mut s = BufReader::new(s);
    (&mut s)
        .take(128)
        .read_line(&mut line)
        .with_context(|| format!("VM {} waiting for vsock CONNECT {port}", vm.id))?;
    ensure!(
        line.starts_with("OK ") && line.ends_with('\n'),
        "vsock not ready"
    );
    Ok(s)
}

fn guest_reply(vm: &Vm, stream: UnixStream) -> Result<String> {
    let mut r = BufReader::new(stream);
    let mut out = vec![];
    loop {
        match recv(&mut r).with_context(|| format!("VM {} reading guest reply", vm.id))? {
            Frame::Data(b) => {
                ensure!(out.len() + b.len() <= 4 << 20, "guest response too large");
                out.extend(b)
            }
            Frame::Exit(0) => return Ok(String::from_utf8(out)?),
            Frame::Error(b) => bail!("guest: {}", String::from_utf8_lossy(&b)),
            Frame::Exit(code) => bail!("guest request exited with status {code}"),
            _ => bail!("unexpected guest reply"),
        }
    }
}

// Retry only the transport handshake. Once the guest has accepted a
// request, propagate its response (including explicit setup failures).
fn wait_guest(vm: &Vm, port: u32) -> Result<BufReader<UnixStream>> {
    let watch = vm.runtime.watch.as_ref().context("missing VMM watch")?;
    wait_until(
        &watch.pidfd,
        GUEST_POLL_INTERVAL,
        || bail!("VMM exited before the guest agent was ready on port {port}"),
        || Ok(connect_guest(vm, port).ok()),
    )
}

pub fn api(vm: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    vmm_request(vm, method, path, data)
        .inspect_err(|e| {
            eprintln!(
                "pasivd: VM={} {} {method} {path}: {}",
                vm.id,
                vm.machine.boot.backend.exe(),
                diagnostic(e)
            )
        })
        .with_context(|| format!("{} {method} {path}", vm.machine.boot.backend.exe()))
}

pub(super) fn call_backend(
    vm: &Vm,
    firecracker: (&str, &str, Value),
    cloud_hypervisor: (&str, &str, Value),
) -> Result<Value> {
    let (method, path, body) = match vm.machine.boot.backend {
        Backend::Firecracker => firecracker,
        Backend::CloudHypervisor => cloud_hypervisor,
    };
    api(vm, method, path, body)
}

pub(super) fn vmm_request(vm: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    let mut stream = connect_api(vm)?;
    write_request(&mut stream, method, path, data)?;
    // Interrupt a mutation while its acknowledgement is outstanding.
    #[cfg(feature = "fault-injection")]
    if method != "GET" {
        fault_point!("vmm.sent");
    }
    read_response(&mut BufReader::new(stream))
}

fn connect_api(vm: &Vm) -> Result<UnixStream> {
    // bind(2) publishes the path before listen(2). Only retry a refused
    // connection during launch, never a request that may have been sent.
    loop {
        match socket(vm, "api") {
            Ok(stream) => return Ok(stream),
            Err(e)
                if (vm.booting() || vm.runtime.sandbox.is_some() && !vm.runtime.guest)
                    && e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
                    && !vm
                        .runtime
                        .watch
                        .as_ref()
                        .context("missing VMM watch")?
                        .wait_exit(SOCKET_POLL_INTERVAL)? => {}
            Err(e) => return Err(e).context("connecting to VMM API"),
        }
    }
}

fn write_request(stream: &mut UnixStream, method: &str, path: &str, data: Value) -> Result<()> {
    let body = if data.is_null() {
        String::new()
    } else {
        data.to_string()
    };
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

fn read_response(reader: &mut impl BufRead) -> Result<Value> {
    const HEADER_BYTES: usize = 16 << 10;
    const MAX_HEADERS: usize = 64;
    const MAX_REPLY: usize = 4 << 20;
    let mut line = String::new();
    let status_len =
        read_header_line(reader, &mut line, HEADER_BYTES).context("reading VMM status")?;
    ensure!(
        status_len > 0,
        "VMM closed the API socket before responding"
    );
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .context("missing VMM status")?
        .parse()
        .context("invalid VMM status")?;
    let mut len = 0;
    let mut headers = 0;
    let mut header_bytes = status_len;
    loop {
        let remaining = HEADER_BYTES.saturating_sub(header_bytes);
        ensure!(remaining > 0, "oversized API headers");
        let n = read_header_line(reader, &mut line, remaining)?;
        ensure!(n > 0, "incomplete API reply");
        if line == "\r\n" {
            break;
        }
        headers += 1;
        header_bytes += n;
        ensure!(headers <= MAX_HEADERS, "too many API headers");
        let lower = line.to_lowercase();
        if let Some(te) = lower.strip_prefix("transfer-encoding:") {
            ensure!(!te.contains("chunked"), "unsupported chunked API reply");
        }
        if let Some(n) = lower.strip_prefix("content-length:") {
            len = n.trim().parse()?;
        }
    }
    ensure!(len < MAX_REPLY, "oversized reply");
    let mut body = vec![0; len];
    reader.read_exact(&mut body)?;
    if !(200..300).contains(&code) {
        let detail = String::from_utf8_lossy(&body);
        return Err(anyhow::Error::msg(format!("HTTP {code}"))
            .context(format!("VMM rejected request ({})", detail.trim())));
    }
    Ok(if len == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&body)?
    })
}

fn read_header_line(r: &mut impl BufRead, line: &mut String, limit: usize) -> Result<usize> {
    line.clear();
    let n = r.take(limit as u64 + 1).read_line(line)?;
    ensure!(n <= limit, "oversized API headers");
    Ok(n)
}

fn socket(vm: &Vm, name: &str) -> Result<UnixStream> {
    // Pin the socket inode, including across replacement by the sandbox.
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(vm.dir().join("jail/io").join(name))?;
    ensure!(f.metadata()?.file_type().is_socket(), "invalid socket");
    let s = UnixStream::connect(format!("/proc/self/fd/{}", f.as_raw_fd()))?;
    Ok(s)
}

// A transient unit can reserve its name without a PID, even after stop.
// Check all helpers regardless of saved boot mode or namespace existence:
// a failed launch may have used settings that were never committed.
fn release_units(vm: &Vm) -> Result<()> {
    release_transient_units(&[
        vm.unit(),
        format!("pasiv-dhcp-{}.service", vm.id),
        tpm_unit(vm),
    ])
}

pub(super) fn release_transient_units(units: &[String]) -> Result<()> {
    // Collected units usually disappear immediately. A retained dependency
    // must not keep the supervisor polling systemd forever.
    const COLLECT_TIMEOUT: Duration = Duration::from_secs(30);
    let started = Instant::now();
    loop {
        let expired = started.elapsed() >= COLLECT_TIMEOUT;
        let states = run(Command::new("systemctl")
            .args(["show", "-p", "Id,LoadState,ActiveState,Transient"])
            .args(units))
        .context("checking VM systemd units")?;
        let mut pending = Vec::new();
        for block in states.split("\n\n") {
            let fields: BTreeMap<_, _> = block
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            if fields.get("LoadState") == Some(&"not-found") {
                continue;
            }
            let unit = *fields.get("Id").context("missing systemd unit ID")?;
            ensure!(
                units.iter().any(|name| name == unit) && fields.get("Transient") == Some(&"yes"),
                "refusing to stop unexpected or non-transient unit {unit}"
            );
            let state = *fields
                .get("ActiveState")
                .context("missing systemd unit state")?;
            pending.push(unit);
            if state == "inactive" {
                // A dependent unit can hold this name until it stops.
                continue;
            }
            let action = if state == "failed" {
                "reset-failed"
            } else {
                "stop"
            };
            if state == "failed" {
                eprintln!("pasivd: clearing failed transient unit {unit}");
            }
            fault_point!("unit.stop");
            let output = Command::new("systemctl")
                .args([action, unit])
                .output()
                .context("releasing VM systemd unit")?;
            fault_point!("unit.stopped");
            // BindsTo and --collect can remove a worker between show and stop.
            if !output.status.success()
                && run(Command::new("systemctl").args([
                    "show",
                    "--value",
                    "-p",
                    "LoadState",
                    unit,
                ]))? != "not-found"
            {
                check_output("systemctl", &output).with_context(|| format!("{action} {unit}"))?;
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        ensure!(
            !expired,
            "timed out releasing transient units: {}",
            pending.join(", ")
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_socket(path: &Path, pidfd: &File, on_exit: impl FnOnce() -> String) -> Result<()> {
    use rustix::fs::inotify::{CreateFlags, WatchFlags, add_watch, init};
    let parent = path.parent().context("missing socket directory")?;
    let inotify =
        init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).context("initializing inotify")?;
    add_watch(&inotify, parent, WatchFlags::CREATE | WatchFlags::MOVED_TO)
        .context("watching socket directory")?;
    let mut buf = [0u8; 4096];
    loop {
        match path.symlink_metadata() {
            Ok(meta) => {
                ensure!(meta.file_type().is_socket(), "invalid socket");
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let mut fds = [readable(&inotify), readable(pidfd)];
        poll(&mut fds, None)?;
        if !fds[1].revents().is_empty() {
            if let Ok(meta) = path.symlink_metadata() {
                ensure!(meta.file_type().is_socket(), "invalid socket");
                return Ok(());
            }
            bail!("{}", on_exit());
        }
        if !fds[0].revents().is_empty() {
            while rustix::io::read(&inotify, &mut buf).is_ok_and(|n| n > 0) {}
        }
    }
}

// A frozen VM can be suspended indefinitely. Poll for readiness or process
// exit. The broker's independent kill operation cancels a hung boot.
pub(super) fn wait_until<T>(
    pidfd: &File,
    interval: Duration,
    on_exit: impl FnOnce() -> Result<T>,
    mut check: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    loop {
        if let Some(value) = check()? {
            return Ok(value);
        }
        if exited(pidfd, interval)? {
            return on_exit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmm_responses_are_complete_and_bounded() -> Result<()> {
        let mut reply = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..];
        assert_eq!(read_response(&mut reply)?, json!({}));
        for response in [
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
        ] {
            assert!(read_response(&mut response.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn exit_report_handles_disconnect_and_fragmentation() -> Result<()> {
        use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};
        let address = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
        let listener = UnixListener::bind_addr(&address)?;
        listener.set_nonblocking(true)?;
        let watch = Watch {
            pid: 0,
            pidfd: File::open("/dev/null")?,
            exit: Some(listener),
            reboot: None,
            oom: None,
        };
        let mut pending = None;
        let mut guest = UnixStream::connect_addr(&address)?;
        guest.write_all(&[0])?;
        assert!(watch.exit_report(&mut pending).is_none());
        drop(guest);
        assert!(watch.exit_report(&mut pending).is_none());
        assert!(pending.is_none());
        let mut guest = UnixStream::connect_addr(&address)?;
        let bytes = (-17i32).to_be_bytes();
        guest.write_all(&bytes[..2])?;
        assert!(watch.exit_report(&mut pending).is_none());
        assert!(watch.exit_report(&mut pending).is_none());
        guest.write_all(&bytes[2..])?;
        assert_eq!(watch.exit_report(&mut pending).unwrap().0, -17);
        assert!(pending.is_none());
        Ok(())
    }

    #[test]
    fn coalesce_oom_reports() -> Result<()> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let addr = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
        let listener = UnixListener::bind_addr(&addr)?;
        listener.set_nonblocking(true)?;
        let watch = Watch {
            pid: 0,
            pidfd: File::open("/dev/null")?,
            exit: None,
            reboot: None,
            oom: Some(listener),
        };
        for _ in 0..10 {
            UnixStream::connect_addr(&addr)?;
        }
        assert!(watch.oom_reported());
        assert!(!watch.oom_reported());
        Ok(())
    }
}
