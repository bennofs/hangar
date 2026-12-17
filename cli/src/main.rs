use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pasiv_guest::Frame;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    thread,
    time::Duration,
};

mod catalog;
mod export;
mod import;
mod terminal;
mod tunnel;
use catalog::Catalog;

#[derive(Parser)]
#[command(version, about = "Run isolated virtual machines")]
struct Cli {
    /// Local daemon (unix or unix:///path/to/socket)
    #[arg(long, env = "PASIV_HOST", default_value = "unix")]
    host: String,
    #[arg(long, env = "PASIV_NAMESPACE", default_value = "default")]
    namespace: String,
    #[arg(long, env = "PASIV_SCOPE", default_value = "default")]
    scope: String,
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Boot an existing VM or create one from a VM or image
    Run(Run),
    /// Copy a VM or image into a frozen image
    Cp {
        name: String,
        /// Copy a VM or image, including saved memory when available
        #[arg(short, long)]
        from: String,
        /// Omit saved memory
        #[arg(long)]
        fresh: bool,
        /// Publish the image in the global scope
        #[arg(long)]
        public: bool,
        /// Keep the previous image by ID
        #[arg(long)]
        replace: bool,
    },
    /// Build an image from an OCI archive, registry, raw file or HTTPS URL
    Import(import::Import),
    /// Export a local frozen image as a sparse disk or snapshot directory
    Export { image: String, path: PathBuf },
    /// Create a scope within the selected namespace
    Scope {
        name: String,
        /// Fail if the scope does not exist
        #[arg(long)]
        join: bool,
    },
    /// List VMs, images and scopes
    Ls {
        #[arg(value_name = "vm|image|scope|SCOPE")]
        filter: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show a VM or image by name or ID
    Inspect { vm: String },
    /// Request graceful shutdown
    Stop {
        vm: String,
        /// Seconds to wait for the main VM to shut down without forcing poweroff
        #[arg(long, default_value = "60")]
        timeout: std::num::NonZeroU16,
    },
    /// Immediately power off a pod
    Kill { vm: String },
    /// Delete a stopped VM or image
    Rm { vm: String },
    /// Save a running pod including RAM
    Suspend { vm: String },
    /// Restore a suspended pod
    Resume { vm: String },
    /// Connect to the main workload (Ctrl-P Ctrl-Q to detach)
    Attach { vm: String },
    /// Execute a command over vsock
    Exec {
        vm: String,
        /// Allocate a terminal
        #[arg(short, long)]
        tty: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Read host or VM usage
    Metrics { vm: Option<String> },
    /// Print the recent serial log
    Serial { vm: String },
    /// Set direct networking on a stopped VM or scope
    Network {
        vm: String,
        #[arg(value_parser=["online","offline"])]
        mode: String,
    },
    /// Forward a local socket or standard I/O to an online VM
    Tunnel(tunnel::Tunnel),
    /// Trim unused disk blocks live or in an offline tools VM
    #[command(subcommand)]
    Disk(Disk),
}
#[derive(Subcommand)]
enum Disk {
    Trim { vm: String },
}

#[derive(Args)]
#[group(multiple = true)]
struct Run {
    name: String,
    /// Fail if the VM does not exist
    #[arg(long, conflicts_with = "from")]
    no_create: bool,
    /// Copy a VM or image, including saved memory when available
    #[arg(short, long)]
    from: Option<String>,
    /// Copy only disk and settings
    #[arg(long)]
    fresh: bool,
    /// Start with an empty host-sized disk
    #[arg(long,requires="initrd",conflicts_with_all=["from","no_create","fresh"])]
    blank: bool,
    /// Boot a tools VM with the disk unmounted
    #[arg(long, group = "boot")]
    initrd: bool,
    /// Run the installed Linux workload without systemd
    #[arg(long, group = "boot")]
    linux: bool,
    /// Boot the installed systemd in the background
    #[arg(long, group = "boot")]
    systemd: bool,
    /// Start a firmware guest with Cloud Hypervisor
    #[arg(long, group = "boot")]
    uefi: bool,
    /// Start an x86-64 firmware guest with Hyper-V support and TPM 2.0
    #[arg(long, group = "boot")]
    windows: bool,
    #[arg(long,value_parser=["firecracker","cloud-hypervisor"])]
    backend: Option<String>,
    /// Give the VM a direct uplink
    #[arg(long)]
    online: bool,
    /// Run in the background and print the pod ID
    #[arg(short, long)]
    detach: bool,
    /// Allocate a terminal (Ctrl-P Ctrl-Q to detach)
    #[arg(short,long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    tty: Option<bool>,
    #[arg(last = true)]
    command: Vec<String>,
}

struct Api {
    path: PathBuf,
    namespace: String,
}
fn send(mut s: &UnixStream, v: &impl Serialize) -> Result<()> {
    let data = serde_cbor::to_vec(v)?;
    ensure!(data.len() <= 4 << 20, "request too large");
    s.write_all(&(data.len() as u32).to_be_bytes())?;
    s.write_all(&data)?;
    Ok(())
}
fn recv<T: serde::de::DeserializeOwned>(mut s: &UnixStream) -> Result<T> {
    let mut size = [0; 4];
    s.read_exact(&mut size).context("daemon disconnected")?;
    let len = u32::from_be_bytes(size) as usize;
    ensure!(len <= 64 << 20, "response too large");
    let mut data = vec![0; len];
    s.read_exact(&mut data)?;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reply<T> {
        Error { error: String },
        Ok(T),
    }
    match serde_cbor::from_slice(&data)? {
        Reply::Error { error } => bail!("{error}"),
        Reply::Ok(v) => Ok(v),
    }
}
impl Api {
    fn open(&self, op: &str, mut req: Value) -> Result<UnixStream> {
        req["version"] = json!(1);
        req["namespace"] = json!(self.namespace);
        req["op"] = json!(op);
        let s = UnixStream::connect(&self.path)
            .with_context(|| format!("connecting to {}", self.path.display()))?;
        send(&s, &req)?;
        Ok(s)
    }
    fn call(&self, op: &str, req: Value) -> Result<Value> {
        recv(&self.open(op, req)?)
    }
    fn mutate(&self, op: &str, target: &Value, mut fields: Value) -> Result<Value> {
        for key in ["generation", "pod", "vm", "metadata"] {
            if let Some(value) = target.get(key) {
                fields[key] = value.clone();
            }
        }
        self.call(op, fields)
    }
    fn process(&self, p: &Value, command: Option<Vec<String>>, tty: bool) -> Result<()> {
        let mut req = json!({"pod":p["pod"],"vm":0});
        let op = if let Some(args) = command {
            req["args"] = json!(args);
            req["tty"] = json!(tty);
            "exec"
        } else {
            "attach"
        };
        let s = self.open(op, req)?;
        let tty = if op == "attach" {
            match recv(&s)? {
                Frame::Attached(t) => t,
                Frame::Error(e) => bail!("{}", String::from_utf8_lossy(&e)),
                _ => bail!("expected workload attachment"),
            }
        } else {
            tty
        };
        let exit =
            terminal::interactive(s, tty, op == "attach" && (tty || io::stdin().is_terminal()))?;
        if exit.is_some() && op == "attach" && p["vms"][0]["config"]["stop_on_exit"] == true {
            // The supervisor records the exit and shuts down asynchronously.
            // Wait so a subsequent rm or run sees the completed transition.
            let watch = self.open("watch", json!({"pod":p["pod"]}))?;
            watch.set_read_timeout(Some(Duration::from_secs(60)))?;
            loop {
                let event: Value = recv(&watch)?;
                if event["status"]["state"] == "stopped" || event["deleted"] == true {
                    break;
                }
            }
        }
        std::process::exit(exit.unwrap_or(0))
    }
}

fn print_json(v: Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
fn main() -> Result<()> {
    let Cli {
        host,
        namespace,
        scope,
        op,
    } = Cli::parse();
    let path = if host == "unix" {
        "/run/pasiv.sock".into()
    } else {
        let path = host
            .strip_prefix("unix://")
            .context("Pasiv requires a local Unix socket")?;
        ensure!(path.starts_with('/'), "expected an absolute socket path");
        path.into()
    };
    let api = Api { path, namespace };
    if matches!(op, Op::Metrics { vm: None }) {
        return print_json(api.call("metrics", json!({}))?);
    }
    let mut c = Catalog::load(&api, scope)?;
    match op {
        Op::Scope { name, join } => c.scope(name, join),
        Op::Ls { filter, json } => c.list(filter, json),
        Op::Inspect { vm } => c.inspect(c.find(&vm)?),
        Op::Run(run) => c.run(run),
        Op::Cp {
            name,
            from,
            fresh,
            public,
            replace,
        } => c.copy(name, from, fresh, public, replace),
        Op::Import(args) => args.run(&mut c),
        Op::Export { image, path } => export::export(&api, &c.describe(c.find(&image)?), &path),
        Op::Attach { vm } => api.process(c.find(&vm)?, None, false),
        Op::Exec { vm, tty, command } => api.process(c.find(&vm)?, Some(command), tty),
        Op::Stop { vm, timeout } => {
            api.mutate("stop", c.find(&vm)?, json!({"timeout":timeout}))?;
            Ok(())
        }
        Op::Rm { ref vm }
        | Op::Kill { ref vm }
        | Op::Suspend { ref vm }
        | Op::Resume { ref vm } => {
            let action = match op {
                Op::Rm { .. } => "delete",
                Op::Kill { .. } => "kill",
                Op::Suspend { .. } => "suspend",
                _ => "resume",
            };
            api.mutate(action, c.find(vm)?, json!({}))?;
            Ok(())
        }
        Op::Metrics { vm: Some(ref vm) } | Op::Serial { ref vm } => {
            let req = json!({"pod":c.find(vm)?["pod"],"vm":0});
            if matches!(op, Op::Serial { .. }) {
                let data = api.call("serial", req)?;
                io::stdout()
                    .write_all(&serde_json::from_value::<Vec<u8>>(data["data"].clone())?)?;
                Ok(())
            } else {
                print_json(api.call("metrics", req)?)
            }
        }
        Op::Metrics { vm: None } => unreachable!(),
        Op::Network { vm, mode } => c.network(vm, mode == "online"),
        Op::Tunnel(args) => args.run(&c),
        Op::Disk(Disk::Trim { vm }) => {
            api.mutate("trim", c.find(&vm)?, json!({}))?;
            Ok(())
        }
    }
}
