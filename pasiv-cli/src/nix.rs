//! Provision managed clients directly on their installed disk.
use super::*;
use import::{Builder, INTERRUPTED};
use std::{
    io::{IsTerminal, Seek},
    os::unix::ffi::OsStrExt,
    process::Stdio,
    sync::atomic::Ordering,
};

const BOOT: &str = "/mnt/bin/pasiv-nix-boot";

const INSTALLED_BOOT: &str = "/bin/pasiv-nix-boot";

fn boot(installed: bool) -> &'static str {
    if installed { INSTALLED_BOOT } else { BOOT }
}

fn start_tools(api: &Api, vm: &Value) -> Result<Value> {
    let vm = api.start(vm, true, false)?;
    Builder { api, vm: &vm }
        .exec(&["mount", "-t", "ext4", "/dev/vda", "/mnt"], io::empty())
        .context("Could not mount the Nix disk")
        .inspect_err(|_| {
            if let Err(e) = api.mutate("stop", &vm, json!({})) {
                eprintln!("pasiv: Could not stop tools VM: {e:#}");
            }
        })?;
    Ok(vm)
}

#[derive(Args)]
struct StoreOptions {
    /// Override the Weirwall origin advertised to the new coordinator
    #[arg(long, env = "PASIV_NIX_GUEST_WEIRWALL_URL")]
    guest_weirwall_url: Option<String>,
    /// Trusted source archive for local development
    #[arg(long, env = "PASIV_NIX_BOOTSTRAP_SRC")]
    bootstrap_src: Option<PathBuf>,
    /// Trusted pasiv_nix.wasm for development (receives delegated Pasiv access)
    #[arg(long, env = "PASIV_NIX_WEIR_WASM")]
    weir_wasm: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Action {
    /// Ensure the managed Nix store is running the packaged release
    Upgrade,
}

#[derive(Args)]
#[command(subcommand_negates_reqs = true, subcommand_precedence_over_arg = true)]
#[command(group(clap::ArgGroup::new("source").requires("vm").args(["flake", "packages", "nixos"])))]
pub struct Nix {
    #[command(subcommand)]
    action: Option<Action>,
    #[arg(requires = "source", required_unless_present_any = ["store_size", "show_store_size", "prewarm"])]
    vm: Option<String>,
    /// Prepare one unused client for the next managed launch
    #[arg(long, conflicts_with_all = ["vm","coordinator","store_size","show_store_size"])]
    prewarm: bool,
    /// Set GC capacity in bytes or binary units (e.g. 64GiB, max 1TiB), creating the managed store if needed
    #[arg(long, value_name = "SIZE", value_parser = store::parse_size, conflicts_with = "coordinator")]
    store_size: Option<u64>,
    /// Print the managed store GC capacity in bytes
    #[arg(long, conflicts_with_all = ["vm", "source", "store_size", "coordinator"])]
    show_store_size: bool,
    #[command(flatten)]
    store: StoreOptions,
    /// Use devShells.<system>.<name> from a locked local flake
    #[arg(long, value_name = "DIR#NAME")]
    flake: Option<String>,
    /// Install nixpkgs attributes. Use -- before a guest command
    #[arg(long, num_args=1.., value_name="ATTR")]
    packages: Vec<String>,
    /// Install or update nixosConfigurations.<name> and boot systemd
    #[arg(long, visible_alias="system", value_name="DIR#NAME", conflicts_with_all=["command","tty"])]
    nixos: Option<String>,
    /// IPv6 enrollment address of a shared Pasiv coordinator
    #[arg(long, env = "PASIV_NIX_COORDINATOR", value_name = "[IPv6]:PORT")]
    coordinator: Option<String>,
    /// Evaluate on the host and transfer derivations and sources
    #[arg(long, requires = "vm")]
    local_eval: bool,
    /// Run in the background and print the VM ID (automatic for NixOS)
    #[arg(short, long, requires = "vm")]
    detach: bool,
    /// Allocate a terminal (default true)
    #[arg(short,long,requires="vm",num_args=0..=1,require_equals=true,default_missing_value="true")]
    tty: Option<bool>,
    #[arg(last = true, requires = "vm")]
    command: Vec<String>,
}

fn checked(cmd: &mut Command) -> Result<Vec<u8>> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let result = cmd
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("Cannot run {program}"))?;
    ensure!(
        result.status.success(),
        "{program} failed ({})",
        result.status
    );
    Ok(result.stdout)
}

fn in_git(dir: &Path) -> Result<bool> {
    for parent in dir.ancestors() {
        let git = parent.join(".git");
        if git.try_exists()? && (git.is_file() || git.join("HEAD").try_exists()?) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn flake_archive(dir: &Path) -> Result<File> {
    let mut tar = Command::new("tar");
    tar.current_dir(dir).args(["-cf", "-", "--exclude=.git"]);
    if in_git(dir)? {
        // Use the index for membership and the working tree for contents.
        // Never follow a replaced parent directory into an untracked tree.
        let names = checked(
            Command::new("git")
                .current_dir(dir)
                .args(["ls-files", "-z", "--cached", "--", "."]),
        )?;
        let mut list = tempfile::tempfile()?;
        let mut flake = false;
        let mut lock = false;
        for raw in names.split(|&b| b == 0).filter(|x| !x.is_empty()) {
            let path = Path::new(std::ffi::OsStr::from_bytes(raw));
            let full = dir.join(path);
            let meta = match full.symlink_metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if meta.is_dir() {
                continue;
            }
            ensure!(
                full.parent().unwrap().canonicalize()? == full.parent().unwrap(),
                "Symlink in tracked path {}",
                path.display()
            );
            flake |= raw == b"flake.nix";
            lock |= raw == b"flake.lock";
            list.write_all(raw)?;
            list.write_all(&[0])?;
        }
        ensure!(
            flake && lock,
            "Track flake.nix and flake.lock in Git before uploading"
        );
        list.rewind()?;
        tar.args(["--no-recursion", "--null", "-T", "-"])
            .stdin(list);
    } else {
        tar.arg(".");
    }
    let mut archive = tempfile::tempfile()?;
    checked(tar.stdout(archive.try_clone()?))?;
    archive.rewind()?;
    Ok(archive)
}

fn local_inputs(installables: Vec<String>) -> Result<(Vec<String>, File)> {
    let mut drvs = Vec::new();
    for target in installables {
        let path = checked(Command::new("nix").args([
            "--extra-experimental-features",
            "nix-command flakes",
            "path-info",
            "--derivation",
            "--no-update-lock-file",
            "--option",
            "allow-import-from-derivation",
            "false",
            &target,
        ]))?;
        let drv = std::str::from_utf8(&path)?.trim();
        ensure!(
            drv.starts_with("/nix/store/")
                && drv.ends_with(".drv")
                && !drv.contains(char::is_whitespace),
            "Expected a derivation for {target}"
        );
        drvs.push(drv.to_owned());
    }
    // Query the input closure of the derivations, without --include-outputs.
    // Feed the path list through stdin since a NixOS closure can exceed ARG_MAX.
    let mut paths = tempfile::tempfile()?;
    checked(
        Command::new("nix-store")
            .args(["--query", "--requisites"])
            .args(&drvs)
            .stdout(paths.try_clone()?),
    )?;
    paths.rewind()?;
    let mut export = tempfile::tempfile()?;
    checked(
        Command::new("nix-store")
            .args(["--export", "--stdin"])
            .stdin(paths)
            .stdout(export.try_clone()?),
    )?;
    export.rewind()?;
    Ok((drvs, export))
}

struct Source {
    kind: &'static str,
    dir: Option<PathBuf>,
    names: Vec<String>,
    archive: Option<File>,
}

impl Source {
    fn new(args: &Nix) -> Result<Self> {
        if let Some(reference) = args.flake.as_ref().or(args.nixos.as_ref()) {
            let (dir, name) = reference.split_once('#').context("Expected DIR#NAME")?;
            ensure!(
                !dir.is_empty() && !name.is_empty() && !name.contains('#'),
                "Expected DIR#NAME"
            );
            let dir = Path::new(dir)
                .canonicalize()
                .with_context(|| format!("Cannot open {dir}"))?;
            for file in ["flake.nix", "flake.lock"] {
                ensure!(
                    dir.join(file).is_file(),
                    "Missing {file} in {}",
                    dir.display()
                );
            }
            let archive = if args.local_eval {
                None
            } else {
                Some(flake_archive(&dir)?)
            };
            Ok(Self {
                kind: if args.nixos.is_some() {
                    "nixos"
                } else {
                    "devshell"
                },
                dir: Some(dir),
                names: vec![name.into()],
                archive,
            })
        } else {
            ensure!(
                args.packages
                    .iter()
                    .all(|s| !s.is_empty() && !s.contains(['#', '^', '/'])),
                "Expected nixpkgs attributes"
            );
            Ok(Self {
                kind: "packages",
                dir: None,
                names: args.packages.clone(),
                archive: None,
            })
        }
    }

    fn prepare(
        self,
        builder: &Builder,
        boot: &str,
        system: Option<&str>,
        progress: &Progress,
    ) -> Result<()> {
        let target = match self.kind {
            "nixos" => format!("NixOS system {}", self.names[0]),
            "devshell" => format!("development shell {}", self.names[0]),
            _ => format!("nixpkgs#{}", self.names.join(" nixpkgs#")),
        };
        let (mode, values, file) = if let Some(system) = system {
            let targets = match self.dir {
                Some(dir) => {
                    let path = dir.to_str().context("Expected UTF-8 flake path")?;
                    let name = &self.names[0];
                    let attr = if self.kind == "nixos" {
                        format!("nixosConfigurations.{name}.config.system.build.toplevel")
                    } else {
                        format!("devShells.{system}.{name}")
                    };
                    let prefix = if in_git(&dir)? { "" } else { "path:" };
                    vec![format!("{prefix}{path}#.{attr}")]
                }
                None => self
                    .names
                    .iter()
                    .map(|name| format!("nixpkgs#.legacyPackages.{system}.{name}"))
                    .collect(),
            };
            progress.stage(format!("Evaluating and exporting {target} locally"));
            let (drvs, export) = local_inputs(targets)?;
            (format!("local-{}", self.kind), drvs, Some(export))
        } else {
            (self.kind.to_owned(), self.names, self.archive)
        };
        progress.stage(format!("Preparing {target} in the guest"));
        let timings = std::env::var_os("PASIV_NIX_TIMINGS").is_some();
        let tty_bar = io::stderr().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb");
        let mut args = Vec::new();
        let columns;
        if tty_bar || timings {
            args.push("/bin/env");
            if timings {
                args.push("PASIV_NIX_TIMINGS=1");
            }
            if tty_bar {
                let width = rustix::termios::tcgetwinsize(io::stderr())
                    .map(|w| w.ws_col)
                    .unwrap_or(0);
                columns = format!("PASIV_NIX_COLUMNS={}", if width == 0 { 80 } else { width });
                args.push(columns.as_str());
                progress.stage("");
                eprintln!("pasiv: Preparing {target} in the guest");
            }
        }
        args.extend([boot, "prepare", &mode]);
        args.extend(values.iter().map(String::as_str));
        match file {
            Some(data) => builder.exec(&args, data),
            None => builder.exec(&args, io::empty()),
        }
        .context("Could not prepare Nix guest")?;
        Ok(())
    }
}

fn provision(
    c: &Catalog,
    vm: &mut Value,
    store: Option<&Value>,
    coordinator: Option<&str>,
    options: &StoreOptions,
    progress: &Progress,
) -> Result<()> {
    let api = c.api;
    let installed = store.is_some();
    let id = vm["vm"].as_str().context("Missing VM ID")?.to_owned();
    let incarnation = vm["incarnation"]
        .as_str()
        .context("Missing client incarnation")?
        .to_owned();
    progress.stage("Preparing the client disk");
    let (desc, target) = if let Some(store) = store {
        // Run coordinator preboot in parallel with update + restore; the clone
        // already inherited the ro PMEM grant from the frozen seed on copy.
        let desc = std::thread::scope(|s| -> Result<String> {
            let preboot = s.spawn(|| store::preboot(api, store, &id, &incarnation));
            let restored = (|| -> Result<()> {
                store::prepare_disk(api, vm, Some(store), options)?;
                *vm = api.mutate("restore", vm, json!({"reseed":true}))?;
                Ok(())
            })();
            let preboot = preboot
                .join()
                .map_err(|_| anyhow::anyhow!("Nix preboot thread panicked"))?;
            restored?;
            preboot
        })?;
        (Some(desc), format!("[{}]:9601", store::ipv6(store)?))
    } else {
        store::prepare_disk(api, vm, None, options)?;
        (
            None,
            coordinator.context("Missing coordinator")?.to_owned(),
        )
    };
    progress.stage("Enrolling the VM with the Nix coordinator");
    let mut args = vec![boot(installed), "enroll", &target, &id, &incarnation];
    if let Some(desc) = desc.as_deref() {
        args.push(desc);
    }
    let output = if installed {
        // Discard the seed checkpoint on the clone in parallel with enrollment.
        let snapshot = vm.clone();
        let (enrolled, discarded) = std::thread::scope(|s| {
            let discard = s.spawn(|| api.mutate("discard", &snapshot, json!({})));
            let enrolled = Builder { api, vm }
                .exec(&args, io::empty())
                .context("Nix enrollment failed");
            let discarded = discard
                .join()
                .map_err(|_| anyhow::anyhow!("Checkpoint discard thread panicked"))
                .and_then(|r| r);
            (enrolled, discarded)
        });
        if let Ok(updated) = discarded {
            *vm = updated;
        }
        enrolled?
    } else {
        Builder { api, vm }
            .exec(&args, io::empty())
            .context("Nix enrollment failed")?
    };
    let owner = std::str::from_utf8(&output)?.trim();
    ensure!(
        !owner.is_empty()
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && owner != id
            && store.is_none_or(|store| store["vm"] == owner),
        "Invalid coordinator VM ID"
    );
    if installed {
        return Ok(());
    }
    progress.stage("Attaching the shared Nix store");
    let mut spec = vm["spec"].clone();
    spec["pmem_links"]["0"] = json!({"vm":owner,"volume":"store"});
    *vm = api.mutate("update", vm, json!({"spec":spec}))?;
    Ok(())
}

impl Nix {
    pub fn run(self, c: &Catalog, progress: Progress) -> Result<()> {
        let api = c.api;
        import::handle_interrupts()?;
        if self.action.is_some() {
            ensure!(
                self.coordinator.is_none(),
                "Upgrade requires a managed store"
            );
            store::ensure_running(c, false, &self.store, &progress)?;
            return Ok(());
        }
        if self.prewarm {
            return warm::fill(c, &self.store, &progress);
        }
        let Some(name) = self.vm.as_deref() else {
            let store = store::ensure_running(c, self.show_store_size, &self.store, &progress)?;
            progress.stage("Checking Nix store capacity");
            println!(
                "{}",
                store::size(&store::internal(api)?, &store.vm, self.store_size)?
            );
            return Ok(());
        };
        let existing = c.lookup(name)?;
        let nixos = self.nixos.is_some();
        if let Some(vm) = existing {
            ensure!(
                nixos
                    && c.record(vm)["nix"] == "nixos"
                    && vm["spec"]["mode"] == "linux"
                    && vm["spec"]["init_args"][0] == "systemd"
                    && vm["spec"]["frozen"] != true
                    && vm["spec"]["pmem_links"]["0"]["volume"] == "store",
                "{} already exists and cannot be updated as a NixOS VM",
                name
            );
            ensure!(
                matches!(vm["status"]["state"].as_str(), Some("running" | "stopped")),
                "Stop or resume the VM first"
            );
        } else {
            c.destination(name)?;
        }
        progress.stage("Preparing Nix inputs");
        let source = Source::new(&self)?;
        let kind = source.kind;
        let fresh = existing.is_none();
        let managed = match existing {
            None if self.coordinator.is_none() => {
                Some(store::ensure_running(c, false, &self.store, &progress)?)
            }
            Some(vm)
                if self.coordinator.is_none()
                    && Catalog::load(&store::internal(api)?)?
                        .lookup(store::STORE)?
                        .is_some_and(|store| {
                            vm["spec"]["pmem_links"]["0"]["vm"] == store["vm"]
                        }) =>
            {
                Some(store::ensure_running(c, false, &self.store, &progress)?)
            }
            _ => None,
        };
        let store = managed.as_ref().map(|store| &store.vm);
        if let Some(bytes) = self.store_size {
            let store = store.context("--store-size requires a managed Nix coordinator")?;
            progress.stage("Setting Nix store capacity");
            store::size(&store::internal(api)?, store, Some(bytes))?;
        }
        let installed = fresh && managed.is_some();
        let warm = if installed && warm::enabled() {
            warm::claim(c, managed.as_ref().unwrap(), &progress)?
        } else {
            None
        };
        let claimed = warm.is_some();
        let mut vm = match existing {
            Some(vm) => {
                if vm["status"]["state"] == "running" {
                    progress.stage("Stopping the VM for a NixOS update");
                    api.mutate("stop", vm, json!({}))?;
                }
                vm.clone()
            }
            None if claimed => warm.unwrap(),
            None if installed => store::client_from_seed(c, store.unwrap(), &progress)?,
            None => store::client(api)?,
        };
        let tty = self.tty.unwrap_or(true);
        let mut tools = false;
        let result = (|| -> Result<()> {
            if !fresh {
                progress.stage("Booting the tools VM and mounting the Nix disk");
                vm = start_tools(api, &vm)?;
                tools = true;
                progress.stage("Resuming NixOS enrollment");
                let id = vm["vm"].as_str().context("Missing VM ID")?;
                Builder { api, vm: &vm }
                    .exec(&[BOOT, "resume", id], io::empty())
                    .context("Could not resume NixOS enrollment")?;
            } else if !claimed {
                provision(
                    c,
                    &mut vm,
                    store,
                    self.coordinator.as_deref(),
                    &self.store,
                    &progress,
                )?;
            }
            let builder = Builder { api, vm: &vm };
            let mut system = None;
            if (fresh && !installed) || self.local_eval {
                progress.stage("Preparing the Nix guest system");
                let arch = builder.exec(&["uname", "-m"], io::empty())?;
                let platform = import::GuestPlatform::for_arch(std::str::from_utf8(&arch)?.trim())?;
                if fresh && !installed {
                    builder
                        .exec(&[BOOT, "install-init"], platform.init)
                        .context("Could not install /.pasiv-init")?;
                }
                if self.local_eval {
                    system = Some(if platform.oci_arch == "amd64" {
                        "x86_64-linux"
                    } else {
                        "aarch64-linux"
                    });
                }
            }
            // Report the final roots even when a NixOS update failed midway.
            let prepared = source.prepare(&builder, boot(installed), system, &progress);
            if installed && !nixos {
                prepared?;
                ensure!(
                    !INTERRUPTED.load(Ordering::Relaxed),
                    "Nix setup interrupted"
                );
                progress.stage("Starting the Nix environment");
                c.bind_name(&vm, name, json!({"nix":kind}))?;
                return Ok(());
            }
            progress.stage("Reporting Nix roots and shutting down the client");
            let shutdown = builder
                .exec(&[boot(installed), "shutdown"], io::empty())
                .context("Could not shut down the Nix client");
            prepared.and(shutdown)?;
            progress.stage("Stopping the provisioning VM");
            api.mutate("stop", &vm, json!({}))?;
            tools = false;
            ensure!(
                !INTERRUPTED.load(Ordering::Relaxed),
                "Nix setup interrupted"
            );
            if fresh {
                let mut spec = vm["spec"].clone();
                progress.stage("Saving the Nix guest configuration");
                spec["mode"] = json!("linux");
                spec["init_args"] = json!([if nixos { "systemd" } else { "container" }]);
                spec["tty"] = json!(!nixos && tty);
                if installed {
                    spec["pmems"] = json!(1);
                    if let Some(links) = spec["pmem_links"].as_object_mut() {
                        links.remove("1");
                    }
                    if let Some(volumes) = spec["volumes"].as_object_mut() {
                        volumes.remove("result");
                    }
                }
                vm = api.mutate("update", &vm, json!({"spec":spec}))?;
                c.bind_name(&vm, name, json!({"nix":kind}))?;
            }
            progress.stage("Booting the guest and restoring the Nix store");
            vm = api.start(&vm, false, !self.command.is_empty())?;
            Ok(())
        })();
        if fresh
            && (claimed || result.is_ok())
            && let Some(store) = store
            && warm::enabled()
            && let Err(e) = warm::refill(store)
        {
            eprintln!("pasiv: Could not start Nix client refill ({e})");
        }
        if let Err(e) = result {
            progress.stage("Cleaning up the failed Nix setup");
            if fresh {
                import::discard_vm(api, &vm);
            } else if tools && let Err(stop) = api.mutate("stop", &vm, json!({})) {
                eprintln!("pasiv: Could not stop tools VM: {stop:#}");
            }
            return Err(e);
        }
        drop(progress);
        // Like `pasiv exec --main`: the restored VM has no main workload yet.
        // The session picks its own TTY mode.
        if !self.command.is_empty() || (installed && !nixos) {
            api.process(
                &vm,
                Guest::Main(Job {
                    args: self.command,
                    tty,
                }),
                self.detach,
            )?;
        } else if !nixos && !self.detach {
            api.process(&vm, Guest::Attach, false)?;
        }
        println!("{}", vm["vm"].as_str().context("Missing VM ID")?);
        Ok(())
    }
}

mod progress;
mod warm;
pub(crate) use progress::Progress;
mod store;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_size_commands() {
        use clap::FromArgMatches;
        let parse = |args: &[&str]| {
            let matches = Nix::augment_args(clap::Command::new("nix"))
                .mut_arg("coordinator", |arg| arg.env(None::<&str>))
                .try_get_matches_from(["nix"].into_iter().chain(args.iter().copied()))?;
            Nix::from_arg_matches(&matches)
        };
        for args in [
            &["--store-size", "64GiB"][..],
            &["vm", "--store-size", "64GiB", "--packages", "hello"],
            &["vm", "--nixos", ".#host", "--store-size", "64GiB"],
        ] {
            let nix = parse(args).unwrap();
            assert_eq!(nix.store_size, Some(64 << 30));
        }
        assert!(parse(&["upgrade"]).unwrap().action.is_some());
        assert!(parse(&["--prewarm"]).unwrap().prewarm);
        parse(&["--show-store-size"]).unwrap();
        parse(&["vm", "--packages", "hello", "--", "hello"]).unwrap();
        for args in [
            &[][..],
            &["vm"],
            &["--prewarm", "vm", "--packages", "hello"],
            &["--prewarm", "--show-store-size"],
            &["--prewarm", "--coordinator", "host:9601"],
            &["--packages", "hello"],
            &["vm", "--store-size", "1"],
            &["--store-size", "1", "--flake", ".#dev"],
            &["--show-store-size", "vm", "--packages", "hello"],
            &["--show-store-size", "--store-size", "1"],
            &["--show-store-size", "--coordinator", "host:9601"],
            &["--store-size", "1", "--coordinator", "host:9601"],
            &["--store-size", "1", "-d"],
            &["--store-size", "1", "--", "hello"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn store_size_bounds() {
        assert_eq!(store::parse_size("1").unwrap(), 1);
        assert_eq!(store::parse_size("1TiB").unwrap(), 1 << 40);
        for size in [
            "0",
            "0G",
            "-1",
            "1099511627777",
            "1025GiB",
            "16777217TiB",
            "GiB",
            "1.5G",
            "1foo",
        ] {
            assert!(store::parse_size(size).is_err(), "{size}");
        }
    }

    #[test]
    #[ignore = "requires host Nix and a writable Nix store"]
    fn export_carries_sources_without_running_the_builder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("source"), "pasiv-local-eval-source")?;
        fs::write(
            dir.path().join("flake.lock"),
            r#"{"nodes":{"root":{}},"root":"root","version":7}"#,
        )?;
        fs::write(
            dir.path().join("flake.nix"),
            r#"{
          outputs = {self}: {
            devShells.x86_64-linux.test = derivation {
              name="pasiv-test"; system="x86_64-linux"; builder="/bin/false"; src=./source;
            };
          };
        }"#,
        )?;
        let target = format!("path:{}#.devShells.x86_64-linux.test", dir.path().display());
        let (paths, mut export) = local_inputs(vec![target])?;
        assert_eq!(paths.len(), 1);
        assert!(paths[0].ends_with("-pasiv-test.drv"));
        let mut bytes = Vec::new();
        export.read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("pasiv-local-eval-source") && text.contains(&paths[0]));
        Ok(())
    }
}
