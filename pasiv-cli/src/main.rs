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
mod error;
mod export;
mod import;
mod inlet;
mod terminal;
use catalog::Catalog;

#[derive(Parser)]
#[command(
    version,
    about = "Run isolated virtual machines",
    after_help = "Use POD/NAME to select a member for VM operations. POD alone selects the main VM."
)]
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
    /// Print the private login link and wait for browser approval
    Login,
    /// Revoke the current session
    Logout,
    /// Boot an existing pod or create one from another pod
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
    /// Create a frozen pod from an OCI archive, registry, raw file or HTTPS URL
    Import(import::Import),
    /// Export a stopped or frozen pod as a sparse disk or state directory
    Export { pod: String, path: PathBuf },
    /// List pods, frozen first
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show a pod or a specific member (POD/NAME)
    Inspect { pod: String },
    /// Request graceful shutdown
    Stop { pod: String },
    /// Power off a pod, or restart one member with POD/NAME
    Kill { pod: String },
    /// Delete a stopped or frozen pod
    Rm { pod: String },
    /// Cold boot a stopped pod from its current disk
    Start { pod: String },
    /// Save or replace the running pod's checkpoint and continue running
    Checkpoint { pod: String },
    /// Discard the checkpoint without changing the current disk or runtime
    Discard { pod: String },
    /// Roll a stopped pod back to its checkpoint and run it
    Restore { pod: String },
    /// Connect to the selected workload (Ctrl-P Ctrl-Q to detach)
    Attach { pod: String },
    /// Execute a command over vsock
    Exec {
        pod: String,
        /// Allocate a terminal
        #[arg(short, long)]
        tty: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Read host or VM usage
    Metrics { pod: Option<String> },
    /// Print the recent serial log
    Serial { pod: String },
    /// Set direct networking on a stopped VM
    Network {
        pod: String,
        #[arg(value_parser=["online","offline"])]
        mode: String,
    },
}

#[derive(Args)]
#[group(multiple = true)]
struct Run {
    pod: String,
    /// Append a named tools VM with a blank disk to an existing pod
    #[arg(long, value_name="NAME", conflicts_with_all=["from","no_create","linux","systemd","uefi","windows"])]
    sidecar: Option<String>,
    /// Fail if the pod does not exist
    #[arg(long, conflicts_with = "from")]
    no_create: bool,
    /// Copy a pod, including any existing checkpoint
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

#[derive(Clone)]
struct Api {
    inlet: std::sync::Arc<inlet::Client>,
    namespace: String,
}
fn send(mut s: &UnixStream, v: &impl Serialize) -> Result<()> {
    let data = serde_cbor::to_vec(v).context("Could not prepare the request")?;
    ensure!(data.len() <= 4 << 20, "The request exceeds the 4 MiB limit");
    s.write_all(&data)
        .map_err(|_| error::Disconnected("Lost the connection to Pasiv while sending data"))?;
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
    let mut input = r.take(limit);
    let reply = Reply::deserialize(&mut serde_cbor::Deserializer::from_reader(&mut input)).map_err(|e| {
        if input.limit() == 0 {
            return anyhow::anyhow!("The response from Pasiv exceeded the size limit of {} KiB", limit / 1024);
        }
        if e.is_eof() || e.is_io() {
            anyhow::Error::new(error::Disconnected("Lost the connection to Pasiv before the response was complete"))
        } else {
            anyhow::anyhow!("Pasiv sent an invalid response. Check that the CLI and server versions are compatible")
        }
    })?;
    match reply {
        Reply::Error { error } => Err(error::remote(&error)),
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
    fn attach(&self, vm: &Value) -> Result<(BufReader<UnixStream>, bool)> {
        let mut reader = BufReader::new(self.open("attach", json!({"vm":vm}))?);
        reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(15)))?;
        let tty = match recv(&mut reader)? {
            Frame::Attached(t) => t,
            Frame::Error(e) => return Err(error::remote(&String::from_utf8_lossy(&e))),
            _ => bail!("Pasiv did not confirm the attachment"),
        };
        reader.get_ref().set_read_timeout(None)?;
        Ok((reader, tty))
    }
    fn process(
        &self,
        (p, vm): (&Value, &Value),
        command: Option<Vec<String>>,
        tty: bool,
    ) -> Result<()> {
        let attached = command.is_none();
        let (reader, tty) = if let Some(args) = command {
            let req = json!({"vm":vm["vm"], "args":args, "tty":tty});
            (BufReader::new(self.open("exec", req)?), tty)
        } else {
            self.attach(&vm["vm"])?
        };
        let target = attached.then(|| (self.clone(), vm["vm"].clone()));
        let exit = terminal::interactive(reader, tty, target)?;
        if exit.is_some()
            && attached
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
    ensure!(
        !namespace.trim().is_empty(),
        "Choose a nonempty namespace with --namespace"
    );
    let namespace = format!("{sub}::{namespace}");
    ensure!(
        namespace.len() <= 255,
        "Choose a shorter namespace. The account and namespace together must fit in 255 bytes"
    );
    Ok(namespace)
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pasiv: {}", error::message(&err));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let Cli {
        inlet_url,
        namespace,
        op,
    } = Cli::parse();
    let inlet = inlet::Client::new(&inlet_url)?;
    let Some(sub) = inlet.authenticate(&op)? else {
        return Ok(());
    };
    let namespace = qualify(&sub, &namespace)?;
    let api = Api {
        inlet: inlet.into(),
        namespace,
    };
    if matches!(op, Op::Metrics { pod: None }) {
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
        Op::Ls { json } => c.list(json),
        Op::Inspect { pod } => c.inspect(&pod),
        Op::Run(run) => c.run(run),
        Op::Freeze { pod } => c.freeze(&pod),
        Op::Import(args) => args.run(&c),
        Op::Export { pod, path } => export::export(&c, &pod, &path),
        Op::Attach { pod } => api.process(c.find_vm(&pod)?, None, false),
        Op::Exec { pod, tty, command } => api.process(c.find_vm(&pod)?, Some(command), tty),
        Op::Kill { pod } => c.kill(&pod),
        Op::Start { pod } => c.lifecycle("start", &pod),
        Op::Stop { pod } => c.lifecycle("stop", &pod),
        Op::Rm { pod } => c.lifecycle("delete", &pod),
        Op::Checkpoint { pod } => c.lifecycle("checkpoint", &pod),
        Op::Discard { pod } => c.lifecycle("discard", &pod),
        Op::Restore { pod } => c.lifecycle("restore", &pod),
        Op::Metrics { pod: Some(ref pod) } | Op::Serial { ref pod } => {
            let req = json!({"vm":c.find_vm(pod)?.1["vm"]});
            if matches!(op, Op::Serial { .. }) {
                let data = api.call("serial", req)?;
                io::stdout().write_all(
                    &serde_json::from_value::<Vec<u8>>(data["data"].clone())
                        .context("Could not read the serial log from Pasiv")?,
                )?;
                Ok(())
            } else {
                print_json(api.call("metrics", req)?)
            }
        }
        Op::Login | Op::Logout | Op::Cp { .. } | Op::Metrics { pod: None } => {
            unreachable!()
        }
        Op::Network { pod, mode } => c.network(pod, mode == "online"),
    }
}
