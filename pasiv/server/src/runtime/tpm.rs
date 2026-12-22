//! A VMM can use its TPM control socket but cannot read or replace its state.
use super::*;

pub(super) fn unit(v: &Vm) -> String {
    format!("pasiv-tpm-{}.service", v.id)
}

pub(super) fn verify(v: &Vm) -> Result<u32> {
    let p = PathBuf::from(format!("/proc/{}", unit_pid(&unit(v))?));
    let uid = fs::metadata(&p)?.uid();
    let jail = v.dir().join("tpm-jail");
    let exe = env::var("PASIV_SWTPM")?;
    verify_process(&p, uid, &jail, Path::new(&exe))?;
    ensure!(uid != v.live.observed.uid, "shared TPM and VMM identity");
    ensure!(
        same(&p.join("root/state"), &v.dir().join("tpm-state"))?
            && !p.join("root/dev/kvm").try_exists()?
            && !p.join("root/dev/net/tun").try_exists()?,
        "invalid TPM sandbox"
    );
    Ok(uid)
}

pub(super) fn start(v: &Vm) -> Result<()> {
    ensure!(unit_pid(&unit(v))? == 0, "software TPM already running");
    let jail = v.dir().join("tpm-jail");
    if jail.try_exists()? {
        fs::remove_dir_all(&jail)?;
    }
    let io = jail.join("io");
    fs::create_dir_all(&io)?;
    // The broker's 0700 store hides this directory from host users. Only
    // this VM receives a read-only bind of it, never the TPM root.
    fs::set_permissions(&io, fs::Permissions::from_mode(0o777))?;
    let state = v.dir().join("tpm-state");
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&state)?;
    ensure!(file.metadata()?.is_file(), "invalid TPM state");

    let mut cmd = exec_unit(&unit(v));
    cmd.arg(format!("--slice=pasiv-{}.slice", v.id));
    for prop in [
        "DynamicUser=yes",
        "PrivatePIDs=yes",
        "PrivateNetwork=yes",
        "PrivateIPC=yes",
        "PrivateDevices=yes",
        "MountAPIVFS=no",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged @resources @mount @debug @keyring",
        "LimitCORE=0",
        "LimitNOFILE=64",
        "LimitFSIZE=8M",
        "MemoryMax=64M",
        "TasksMax=8",
        "UMask=0077",
        "TimeoutStopSec=2s",
        "ReadWritePaths=+/io",
    ] {
        cmd.arg(format!("--property={prop}"));
    }
    cmd.arg(format!("--property=RootDirectory={}", jail.display()))
        .arg(format!("--property=BindPaths={}:/state", state.display()));
    for path in fs::read_to_string(env::var("PASIV_SWTPM_CLOSURE")?)?.lines() {
        cmd.arg(format!("--property=BindReadOnlyPaths={path}"));
    }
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
    let uid = verify(v)?;
    std::os::unix::fs::fchown(&file, Some(uid), Some(uid))?;
    let pidfd = process_fd(unit_pid(&unit(v))?)?;
    loop {
        if fs::symlink_metadata(io.join("control")).is_ok_and(|m| m.file_type().is_socket()) {
            // Once bound, the helper needs no writable directory.
            fs::set_permissions(&io, fs::Permissions::from_mode(0o755))?;
            return Ok(());
        }
        ensure!(
            !exited(&pidfd, Duration::from_millis(10))?,
            "software TPM exited before creating its control socket"
        );
    }
}
