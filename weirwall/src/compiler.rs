use crate::policy::{LIMIT, Module};
use anyhow::{Result, bail, ensure};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen::Dword, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::fd::FromRawFd,
    process::{Command, Stdio},
};
use wasmparser::{Parser, Payload};

const MAX_AOT: usize = 16 << 20;
const REJECTED: i32 = 2;

pub fn compile(wasm: &[u8]) -> Result<Module> {
    ensure!(wasm.len() <= LIMIT);
    // A private anonymous file avoids blocking on a pipe if the worker hangs.
    // The worker reads the input, then appends either the artifact or a diagnostic.
    let fd = unsafe { libc::memfd_create(c"weirwall-weir".as_ptr(), libc::MFD_CLOEXEC) };
    ensure!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(wasm)?;
    file.rewind()?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear();
    #[cfg(not(test))]
    cmd.arg("--compile-weir");
    #[cfg(test)]
    cmd.args(["--exact", "compiler::worker_entry"])
        .env("WEIRWALL_WORKER", "compile");
    // The worker enforces RLIMIT_CPU before processing untrusted input.
    let status = cmd
        .stdin(file.try_clone()?)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    file.seek(SeekFrom::Start(wasm.len() as u64))?;
    if status.code() == Some(REJECTED) {
        let mut error = String::new();
        file.take(4096).read_to_string(&mut error)?;
        bail!("invalid weir: {error}");
    }
    ensure!(status.success(), "weir compiler failed: {status}");
    // Keep all Wasm parsing inside the restricted worker. The first
    // byte of a successful response selects the invocation ABI.
    let mut flag = [0];
    file.read_exact(&mut flag)?;
    ensure!(flag[0] <= 1);
    let mut bytes = Vec::new();
    file.take(MAX_AOT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= MAX_AOT);
    Ok(Module {
        bytes,
        compact: flag[0] == 1,
    })
}

pub fn worker() -> ! {
    // This single-use process owns stdin and exits without running cleanup
    // that would require additional syscalls after installing seccomp.
    let mut file = unsafe { File::from_raw_fd(0) };
    let code = run_worker(&mut file).unwrap_or(1);
    unsafe { libc::_exit(code) }
}

fn run_worker(file: &mut File) -> Result<i32> {
    let len = file.metadata()?.len();
    ensure!(len <= LIMIT as u64);
    // Match hyperlight-wasm-aot’s LTS target. Initialize before denying host probes.
    let mut config = wasmtime::Config::new();
    config.target(&format!("{}-unknown-hyperlight", std::env::consts::ARCH))?;
    config.cranelift_opt_level(wasmtime::OptLevel::None);
    let engine = wasmtime::Engine::new(&config)?;
    restrict()?;
    let mut wasm = vec![0; len as usize];
    file.read_exact(&mut wasm)?;
    match precompile(&engine, &wasm) {
        Ok(module) => {
            file.write_all(&[module.compact as u8])?;
            file.write_all(&module.bytes)?;
            Ok(0)
        }
        Err(error) => {
            write!(file, "{error:#}")?;
            Ok(REJECTED)
        }
    }
}

fn restrict() -> Result<()> {
    for (resource, max) in [
        (libc::RLIMIT_AS, 1 << 30),
        (libc::RLIMIT_CPU, 10),
        (libc::RLIMIT_FSIZE, (LIMIT + MAX_AOT + 1) as u64),
        (libc::RLIMIT_CORE, 0),
    ] {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        ensure!(unsafe { libc::getrlimit(resource, &mut limit) } == 0);
        limit.rlim_cur = limit.rlim_cur.min(max);
        limit.rlim_max = limit.rlim_cur;
        ensure!(unsafe { libc::setrlimit(resource, &limit) } == 0);
    }
    let mut rules = std::collections::BTreeMap::new();
    for syscall in [
        libc::SYS_brk,
        libc::SYS_rt_sigprocmask,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_exit_group,
        libc::SYS_exit,
    ] {
        rules.insert(syscall, vec![]);
    }
    for syscall in [libc::SYS_read, libc::SYS_write] {
        rules.insert(
            syscall,
            vec![SeccompRule::new(vec![SeccompCondition::new(
                0,
                Dword,
                SeccompCmpOp::Eq,
                0,
            )?])?],
        );
    }
    for syscall in [libc::SYS_mmap, libc::SYS_mprotect] {
        let mut conditions = vec![SeccompCondition::new(
            2,
            Dword,
            SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
            0,
        )?];
        if syscall == libc::SYS_mmap {
            let mask = libc::MAP_ANONYMOUS as u64;
            conditions.push(SeccompCondition::new(
                3,
                Dword,
                SeccompCmpOp::MaskedEq(mask),
                mask,
            )?);
        }
        rules.insert(syscall, vec![SeccompRule::new(conditions)?]);
    }
    // Return EPERM so optional probes (e.g. /proc/sys/vm/overcommit_memory)
    // can fall back without allowing any filesystem access.
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    ensure!(unsafe { libc::syscall(libc::SYS_close_range, 1u32, u32::MAX, 0u32) } == 0);
    seccompiler::apply_filter_all_threads(&filter)?;
    Ok(())
}

fn precompile(engine: &wasmtime::Engine, wasm: &[u8]) -> Result<Module> {
    ensure!(wasm.len() <= LIMIT && Parser::is_core_wasm(wasm));
    // No guest code may execute until the interrupt handle is available.
    let mut compact = false;
    for section in Parser::new(0).parse_all(wasm) {
        match section? {
            Payload::ExportSection(exports) => {
                for export in exports {
                    let export = export?;
                    if export.name == "weirwall_compact" {
                        ensure!(export.kind == wasmparser::ExternalKind::Func);
                        compact = true;
                    }
                }
            }
            Payload::StartSection { .. } => bail!("start functions unsupported"),
            Payload::ImportSection(imports) => ensure!(imports.count() == 0),
            _ => {}
        }
    }
    let bytes = engine.precompile_module(wasm)?;
    ensure!(bytes.len() <= MAX_AOT);
    Ok(Module { bytes, compact })
}

#[test]
fn compiles_module() -> Result<()> {
    let aot = compile(b"\0asm\x01\0\0\0")?;
    ensure!(!aot.compact);
    ensure!(aot.bytes.starts_with(b"\x7fELF"));
    Ok(())
}

// The Rust test harness replaces main. Re-enter the same worker through
// an exact test filter, and exercise denied syscalls in a disposable child.
#[test]
fn worker_entry() -> Result<()> {
    match std::env::var("WEIRWALL_WORKER").as_deref() {
        Ok("compile") => worker(),
        Ok("probe") => {
            restrict()?;
            let denied = || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            let blocked = unsafe {
                libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) == -1
                    && denied()
                    && libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) == -1
                    && denied()
                    && libc::mmap(
                        std::ptr::null_mut(),
                        4096,
                        libc::PROT_EXEC,
                        libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                        -1,
                        0,
                    ) == libc::MAP_FAILED
                    && denied()
                    && libc::syscall(libc::SYS_getppid) == -1
                    && denied()
            };
            unsafe { libc::_exit(i32::from(!blocked)) }
        }
        _ => {
            let status = Command::new("/proc/self/exe")
                .args(["--exact", "compiler::worker_entry"])
                .env_clear()
                .env("WEIRWALL_WORKER", "probe")
                .stdout(Stdio::null())
                .status()?;
            ensure!(status.success(), "sandbox probe failed: {status}");
            Ok(())
        }
    }
}
