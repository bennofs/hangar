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
mod checkpoint;
mod error;
mod export;
mod import;
mod terminal;
mod weirwall;
use catalog::Catalog;

#[derive(Parser)]
#[command(
    version,
    about = "Run isolated virtual machines",
    after_help = "Use POD/NAME to select a member for VM operations. POD alone selects the main VM."
)]
struct Cli {
    /// Weirwall origin (overrides weirwall_url in $XDG_CONFIG_HOME/pasiv/config.json)
    /// Defaults to http://127.0.0.1:8080 when local access is unavailable
    #[arg(long, env = "WEIRWALL_URL")]
    weirwall_url: Option<String>,
    /// Require a direct Pasiv socket (auto-try /run/pasiv.sock unless a Weirwall URL or token is set)
    #[arg(long, env = "PASIV_SOCKET")]
    socket: Option<PathBuf>,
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
    /// Change a VM's settings
    Update {
        pod: String,
        /// Allow the guest to request checkpoints of the whole pod (requires full checkpoints)
        #[arg(long, action=clap::ArgAction::Set, num_args=0..=1, require_equals=true, default_missing_value="true", required_unless_present="memory_mib")]
        guest_checkpoint: Option<bool>,
        /// Memory in MiB (0 = host capacity). Live on Firecracker, cold boot only on Cloud Hypervisor
        #[arg(long)]
        memory_mib: Option<u64>,
    },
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
        /// List pods from all accessible namespaces
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show a pod or a specific member (POD/NAME)
    Inspect { pod: String },
    /// Request graceful shutdown
    Stop { pod: String },
    /// Power off a pod, or restart one member with POD/NAME
    Kill { pod: String },
    /// Delete a stopped or frozen pod, or remove a sidecar with POD/NAME
    Rm { pod: String },
    /// Cold boot a stopped pod from its current disk
    Start {
        pod: String,
        /// Boot the tools initrd once
        #[arg(long, conflicts_with = "exec")]
        initrd: bool,
        /// Boot the installed filesystem once without its default command
        #[arg(long)]
        exec: bool,
    },
    /// Print the content hash of a stopped pod
    Hash { pod: String },
    /// Replace a stopped pod's contents if its hash still matches
    Replace {
        pod: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        if_hash: String,
    },
    /// Sync managed guests, save the pod checkpoint and continue running
    Checkpoint {
        pod: String,
        /// Temporarily reduce memory for full Firecracker checkpoints. Interruption can leave targets reduced.
        #[arg(long)]
        compact: bool,
    },
    /// Discard the checkpoint without changing the current disk or runtime
    Discard { pod: String },
    /// Roll a stopped pod back to its checkpoint and run it
    Restore { pod: String },
    /// Connect to the selected workload (Ctrl-P Ctrl-Q to detach)
    Attach { pod: String },
    /// Execute a command over vsock
    Exec {
        pod: String,
        /// Launch the primary workload and stop the pod when it exits
        #[arg(long)]
        main: bool,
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
    /// Append a named copy of a standalone VM from --from
    #[arg(long, value_name="NAME", requires="from", conflicts_with_all=["initrd","command"])]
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
    /// Enable or disable nested virtualization on x86-64
    #[arg(long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    nested: Option<bool>,
    /// Select what to save for this VM during a pod checkpoint
    #[arg(long,value_parser=["none","disk","full"])]
    checkpoint: Option<String>,
    /// Allow the guest to request checkpoints of the whole pod (off by default, requires --checkpoint full)
    #[arg(long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    guest_checkpoint: Option<bool>,
    /// Set guest memory in MiB (0 = host capacity)
    #[arg(long)]
    memory_mib: Option<u64>,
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
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Error(#[serde(with = "serde_bytes")] Vec<u8>),
    Eof,
    Attached(bool),
    Detach,
    Detached,
    Interrupt,
    Size(u16, u16),
    Exit(i32),
    ShellExit(i32),
}

enum Transport {
    Local {
        path: PathBuf,
        first: Mutex<Option<UnixStream>>,
    },
    Weirwall(weirwall::Client),
}

impl Transport {
    fn try_local(path: PathBuf) -> Option<Self> {
        // Use the probe for the first request. Later requests stay on this socket path.
        let stream = UnixStream::connect(&path).ok()?;
        Some(Self::Local {
            path,
            first: Mutex::new(Some(stream)),
        })
    }

    fn stream(&self) -> Result<UnixStream> {
        match self {
            Self::Weirwall(client) => client.stream(),
            Self::Local { path, first } => {
                if let Some(stream) = first.lock().unwrap().take() {
                    return Ok(stream);
                }
                UnixStream::connect(path)
                    .with_context(|| format!("Could not connect to {}", path.display()))
            }
        }
    }
}

#[derive(Clone)]
struct Api {
    transport: std::sync::Arc<Transport>,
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
enum Process {
    Attach,
    Exec {
        args: Vec<String>,
        tty: bool,
    },
    Main {
        args: Vec<String>,
        tty: bool,
        detach: bool,
    },
}

impl Api {
    fn open(&self, op: &str, mut req: Value) -> Result<UnixStream> {
        req["version"] = json!(1);
        req["namespace"] = json!(self.namespace);
        req["op"] = json!(op);
        let s = self.transport.stream()?;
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
    fn start(&self, pod: &Value, initrd: bool, exec: bool) -> Result<Value> {
        let options = if initrd {
            json!({"initrd":true})
        } else if exec {
            json!({"exec":true})
        } else {
            json!({})
        };
        self.mutate("start", pod, options)
    }
    fn attach(&self, vm: &Value) -> Result<(BufReader<UnixStream>, bool)> {
        Self::attachment(self.open("attach", json!({"vm":vm}))?)
    }
    fn attachment(stream: UnixStream) -> Result<(BufReader<UnixStream>, bool)> {
        let mut reader = BufReader::new(stream);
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
    fn process(&self, (p, vm): (&Value, &Value), process: Process) -> Result<()> {
        let attached = !matches!(process, Process::Exec { .. });
        let detach = matches!(process, Process::Main { detach: true, .. });
        let (mut reader, tty) = match process {
            Process::Attach => self.attach(&vm["vm"])?,
            Process::Exec { args, tty } | Process::Main { args, tty, .. } => {
                let req = json!({"vm":vm["vm"], "args":args, "tty":tty,"main":attached});
                let stream = self.open("exec", req)?;
                if attached {
                    Self::attachment(stream)?
                } else {
                    (BufReader::new(stream), tty)
                }
            }
        };
        if detach {
            send(reader.get_ref(), &Frame::Detach)?;
            loop {
                match recv(&mut reader)? {
                    Frame::Detached | Frame::Exit(_) | Frame::ShellExit(_) => return Ok(()),
                    Frame::Data(_) | Frame::Error(_) => continue,
                    _ => bail!("Pasiv did not confirm detachment"),
                }
            }
        }
        let target = attached.then(|| (self.clone(), vm["vm"].clone()));
        let exit = terminal::interactive(reader, tty, target)?;
        if exit.is_some() && attached && vm["vm"] == p["vms"][0]["vm"] {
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
fn qualify(sub: Option<&str>, namespace: &str) -> Result<String> {
    ensure!(
        !namespace.trim().is_empty(),
        "Choose a nonempty namespace with --namespace"
    );
    let namespace = match sub {
        Some(sub) => format!("{sub}::{namespace}"),
        None => namespace.to_owned(),
    };
    ensure!(
        namespace.len() <= 255,
        "Choose a shorter namespace. The namespace including any account prefix must fit in 255 bytes"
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    weirwall_url: Option<String>,
}

fn configured_weirwall_url() -> Result<Option<String>> {
    let Some(base) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        })
    else {
        return Ok(None);
    };
    let path = base.join("pasiv/config.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Could not read {}", path.display())),
    };
    let config: Config = serde_json::from_slice(&bytes)
        .with_context(|| format!("Invalid Pasiv configuration in {}", path.display()))?;
    Ok(config.weirwall_url)
}

fn run() -> Result<()> {
    let Cli {
        mut weirwall_url,
        socket,
        namespace,
        op,
    } = Cli::parse();
    let auth = matches!(op, Op::Login | Op::Logout);
    if weirwall_url.is_none() && (auth || socket.is_none()) {
        weirwall_url = configured_weirwall_url()?;
    }
    let local = if auth {
        None
    } else if let Some(path) = socket {
        Some(Transport::Local {
            path,
            first: Mutex::default(),
        })
    } else if weirwall_url.is_none() && std::env::var_os("WEIRWALL_TOKEN").is_none() {
        Transport::try_local("/run/pasiv.sock".into())
    } else {
        None
    };
    let (transport, sub) = if let Some(local) = local {
        (local, None)
    } else {
        let weirwall =
            weirwall::Client::new(weirwall_url.as_deref().unwrap_or("http://127.0.0.1:8080"))?;
        let Some(sub) = weirwall.authenticate(&op)? else {
            return Ok(());
        };
        (Transport::Weirwall(weirwall), Some(sub))
    };
    if let Op::Ls { all: true, json } = op {
        return catalog::list_all(
            Api {
                transport: transport.into(),
                namespace: String::new(),
            },
            json,
        );
    }
    let namespace = qualify(sub.as_deref(), &namespace)?;
    let api = Api {
        transport: transport.into(),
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
            .map(|name| qualify(sub.as_deref(), name))
            .transpose()?;
        let c = Catalog::load(&api)?;
        let Some(namespace) = target.filter(|ns| ns != &api.namespace) else {
            return c.copy(source, dest, &c);
        };
        let target = Api {
            transport: api.transport.clone(),
            namespace,
        };
        return c.copy(source, dest, &Catalog::load(&target)?);
    }
    let c = Catalog::load(&api)?;
    match op {
        Op::Ls { json, .. } => c.list(json),
        Op::Inspect { pod } => c.inspect(&pod),
        Op::Run(run) => c.run(run),
        Op::Freeze { pod } => c.freeze(&pod),
        Op::Import(args) => args.run(&c),
        Op::Export { pod, path } => export::export(&c, &pod, &path),
        Op::Attach { pod } => api.process(c.find_vm(&pod)?, Process::Attach),
        Op::Exec {
            pod,
            tty,
            command,
            main,
        } => {
            let process = if main {
                Process::Main {
                    args: command,
                    tty,
                    detach: false,
                }
            } else {
                Process::Exec { args: command, tty }
            };
            api.process(c.find_vm(&pod)?, process)
        }
        Op::Kill { pod } => c.kill(&pod),
        Op::Start { pod, initrd, exec } => {
            api.start(c.find(&pod)?, initrd, exec)?;
            Ok(())
        }
        Op::Hash { pod } => {
            let result = api.mutate("hash", c.find(&pod)?, json!({}))?;
            println!("{}", result["hash"].as_str().context("Missing pod hash")?);
            Ok(())
        }
        Op::Replace { pod, from, if_hash } => c.replace(&pod, &from, &if_hash),
        Op::Stop { pod } => c.lifecycle("stop", &pod),
        Op::Rm { pod } => c.remove(&pod),
        Op::Checkpoint { pod, compact } => api.checkpoint(c.find(&pod)?, compact),
        Op::Discard { pod } => c.lifecycle("discard", &pod),
        Op::Restore { pod } => c.lifecycle("restore", &pod),
        Op::Metrics { pod: Some(ref pod) } | Op::Serial { ref pod } => {
            let req = json!({"vm":c.find_vm(pod)?.1["vm"]});
            if matches!(op, Op::Serial { .. }) {
                #[derive(Deserialize)]
                struct Serial {
                    #[serde(with = "serde_bytes")]
                    data: Vec<u8>,
                }
                let serial: Serial = recv(&mut BufReader::new(api.open("serial", req)?))?;
                io::stdout().write_all(&serial.data)?;
                Ok(())
            } else {
                print_json(api.call("metrics", req)?)
            }
        }
        Op::Login | Op::Logout | Op::Cp { .. } | Op::Metrics { pod: None } => {
            unreachable!()
        }
        Op::Update {
            pod,
            guest_checkpoint,
            memory_mib,
        } => c.update(&pod, guest_checkpoint, memory_mib),
        Op::Network { pod, mode } => c.network(pod, mode == "online"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn local_probe_supplies_first_request_and_never_switches_servers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pasiv.sock");
        assert!(Transport::try_local(path.clone()).is_none());
        let listener = UnixListener::bind(&path).unwrap();
        let transport = Transport::try_local(path.clone()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        fs::remove_file(path).unwrap();
        let api = Api {
            transport: transport.into(),
            namespace: qualify(None, "default").unwrap(),
        };
        drop(api.open("metrics", json!({})).unwrap());
        let request: Value = serde_cbor::from_reader(BufReader::new(peer)).unwrap();
        assert_eq!(
            request,
            json!({"op":"metrics","version":1,"namespace":"default"})
        );
        assert!(api.transport.stream().is_err());
    }
}
