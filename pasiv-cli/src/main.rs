use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufReader, IsTerminal, Read, Write},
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
mod inlet;
mod terminal;
use catalog::Catalog;

#[derive(Parser)]
#[command(version, about = "Run isolated virtual machines")]
struct Cli {
    /// Inlet HTTP(S) origin
    #[arg(long, env = "INLET_URL", default_value = "http://127.0.0.1:8080")]
    inlet_url: String,
    #[arg(long, env = "PASIV_NAMESPACE", default_value = "default")]
    namespace: String,
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Start browser login and print the private login link
    Login,
    /// Check login status and show the authenticated subject
    Session,
    /// Revoke the session or cancel pending login
    Logout,
    /// Boot an existing VM or create one from a VM or image
    Run(Run),
    /// Copy a pod and its existing checkpoint into a stopped pod
    #[command(visible_alias = "copy")]
    Cp {
        source: String,
        dest: String,
        /// Create the copy in this namespace (defaults to the source namespace)
        #[arg(long, value_name = "NAME")]
        to_namespace: Option<String>,
    },
    /// Freeze a stopped pod in place
    Freeze { pod: String },
    /// Build an image from an OCI archive, registry, raw file or HTTPS URL
    Import(import::Import),
    /// Export a stopped VM or frozen image as a sparse disk or state directory
    Export { vm: String, path: PathBuf },
    /// List VMs and images
    Ls {
        #[arg(value_parser = ["vm", "image"])]
        filter: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show a VM or image by name or ID
    Inspect { vm: String },
    /// Request graceful shutdown
    Stop { vm: String },
    /// Power off a pod by name or pod ID, or restart a VM by VM ID
    Kill { vm: String },
    /// Delete a stopped VM or image
    Rm { vm: String },
    /// Cold boot a stopped VM from its current disk
    Start { vm: String },
    /// Save or replace the running pod's checkpoint and continue running
    Checkpoint { vm: String },
    /// Discard the checkpoint without changing the current disk or runtime
    Discard { vm: String },
    /// Roll a stopped pod back to its checkpoint and run it
    Restore { vm: String },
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
    /// Set direct networking on a stopped VM
    Network {
        vm: String,
        #[arg(value_parser=["online","offline"])]
        mode: String,
    },
}

#[derive(Args)]
#[group(multiple = true)]
struct Run {
    name: String,
    /// Fail if the VM does not exist
    #[arg(long, conflicts_with = "from")]
    no_create: bool,
    /// Copy a VM or image, including any existing checkpoint
    #[arg(short, long)]
    from: Option<String>,
    /// Start with an empty host-sized disk
    #[arg(long,requires="initrd",conflicts_with_all=["from","no_create"])]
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

#[derive(Serialize, Deserialize)]
enum Frame {
    Data(Vec<u8>),
    Error(Vec<u8>),
    Eof,
    Attached(bool),
    Detach,
    Detached,
    Interrupt,
    Size(u16, u16),
    Exit(i32),
    ShellExit(i32),
}

struct Api {
    inlet: std::sync::Arc<inlet::Client>,
    namespace: String,
}
fn send(mut s: &UnixStream, v: &impl Serialize) -> Result<()> {
    let data = serde_cbor::to_vec(v)?;
    ensure!(data.len() <= 4 << 20, "request too large");
    s.write_all(&data)?;
    Ok(())
}
fn recv<T: serde::de::DeserializeOwned>(r: &mut BufReader<UnixStream>) -> Result<T> {
    recv_limited(r, 64 << 20)
}
fn recv_limited<T: serde::de::DeserializeOwned>(r: &mut impl Read, limit: u64) -> Result<T> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reply<T> {
        Error { error: String },
        Ok(T),
    }
    let mut decoder = serde_cbor::Deserializer::from_reader(r.take(limit));
    match Reply::deserialize(&mut decoder)? {
        Reply::Error { error } => bail!("{error}"),
        Reply::Ok(v) => Ok(v),
    }
}
impl Api {
    fn open(&self, op: &str, mut req: Value) -> Result<UnixStream> {
        req["version"] = json!(1);
        req["namespace"] = json!(self.namespace);
        req["op"] = json!(op);
        let s = self.inlet.stream()?;
        send(&s, &req)?;
        Ok(s)
    }
    fn call(&self, op: &str, req: Value) -> Result<Value> {
        recv(&mut BufReader::new(self.open(op, req)?))
    }
    fn create(&self, spec: &Value) -> Result<Value> {
        let vm = self.call("create", json!({"kind":"vm","spec":spec}))?;
        self.call("get", json!({"kind":"pod","id":vm["pod"]}))
    }
    fn mutate(&self, op: &str, target: &Value, mut fields: Value) -> Result<Value> {
        if op == "update" {
            fields["generation"] = target["generation"].clone();
        }
        let key = if target.get("vm").is_some() {
            "vm"
        } else if target.get("metadata").is_some() {
            "metadata"
        } else {
            "pod"
        };
        if matches!(op, "update" | "delete") {
            fields["kind"] = json!(key);
            fields["id"] = target[key].clone();
        } else {
            fields[key] = target[key].clone();
        }
        self.call(op, fields)
    }
    fn process(
        &self,
        (p, vm): (&Value, &Value),
        command: Option<Vec<String>>,
        tty: bool,
    ) -> Result<()> {
        let mut req = json!({"vm":vm["vm"]});
        let op = if let Some(args) = command {
            req["args"] = json!(args);
            req["tty"] = json!(tty);
            "exec"
        } else {
            "attach"
        };
        let mut s = BufReader::new(self.open(op, req)?);
        let tty = if op == "attach" {
            match recv(&mut s)? {
                Frame::Attached(t) => t,
                Frame::Error(e) => bail!("{}", String::from_utf8_lossy(&e)),
                _ => bail!("expected workload attachment"),
            }
        } else {
            tty
        };
        let exit =
            terminal::interactive(s, tty, op == "attach" && (tty || io::stdin().is_terminal()))?;
        if exit.is_some()
            && op == "attach"
            && vm["vm"] == p["vms"][0]["vm"]
            && vm["spec"]["stop_on_exit"] == true
        {
            // The supervisor records the exit and shuts down asynchronously.
            // Wait so a subsequent rm or run sees the completed transition.
            let mut watch =
                BufReader::new(self.open("get", json!({"kind":"pod","id":p["pod"],"watch":true}))?);
            loop {
                let event: Value = recv(&mut watch)?;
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
fn qualify(sub: &str, namespace: &str) -> Result<String> {
    ensure!(!namespace.trim().is_empty(), "empty namespace suffix");
    let namespace = format!("{sub}::{namespace}");
    ensure!(
        namespace.len() <= 255,
        "qualified namespace exceeds 255 bytes"
    );
    Ok(namespace)
}
fn main() -> Result<()> {
    let Cli {
        inlet_url,
        namespace,
        op,
    } = Cli::parse();
    let mut inlet = inlet::Client::new(&inlet_url)?;
    let Some(sub) = inlet.authenticate(&op)? else {
        return Ok(());
    };
    let namespace = qualify(&sub, &namespace)?;
    let api = Api {
        inlet: inlet.into(),
        namespace,
    };
    if matches!(op, Op::Metrics { vm: None }) {
        return print_json(api.call("metrics", json!({}))?);
    }
    if let Op::Cp {
        source,
        dest,
        to_namespace,
    } = op
    {
        let target = to_namespace
            .as_deref()
            .map(|name| qualify(&sub, name))
            .transpose()?;
        let c = Catalog::load(&api)?;
        let Some(namespace) = target.filter(|ns| ns != &api.namespace) else {
            return c.copy(source, dest, &c);
        };
        let target = Api {
            inlet: api.inlet.clone(),
            namespace,
        };
        return c.copy(source, dest, &Catalog::load(&target)?);
    }
    let c = Catalog::load(&api)?;
    match op {
        Op::Ls { filter, json } => c.list(filter, json),
        Op::Inspect { vm } => c.inspect(&vm),
        Op::Run(run) => c.run(run),
        Op::Freeze { pod } => c.freeze(&pod),
        Op::Import(args) => args.run(&c),
        Op::Export { vm, path } => export::export(&c, &vm, &path),
        Op::Attach { vm } => api.process(c.find_vm(&vm)?, None, false),
        Op::Exec { vm, tty, command } => api.process(c.find_vm(&vm)?, Some(command), tty),
        Op::Kill { vm } => c.kill(&vm),
        Op::Start { vm } => c.lifecycle("start", &vm),
        Op::Stop { vm } => c.lifecycle("stop", &vm),
        Op::Rm { vm } => c.lifecycle("delete", &vm),
        Op::Checkpoint { vm } => c.lifecycle("checkpoint", &vm),
        Op::Discard { vm } => c.lifecycle("discard", &vm),
        Op::Restore { vm } => c.lifecycle("restore", &vm),
        Op::Metrics { vm: Some(ref vm) } | Op::Serial { ref vm } => {
            let req = json!({"vm":c.find_vm(vm)?.1["vm"]});
            if matches!(op, Op::Serial { .. }) {
                let data = api.call("serial", req)?;
                io::stdout()
                    .write_all(&serde_json::from_value::<Vec<u8>>(data["data"].clone())?)?;
                Ok(())
            } else {
                print_json(api.call("metrics", req)?)
            }
        }
        Op::Login | Op::Session | Op::Logout | Op::Cp { .. } | Op::Metrics { vm: None } => {
            unreachable!()
        }
        Op::Network { vm, mode } => c.network(vm, mode == "online"),
    }
}
