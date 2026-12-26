//! Persistent supervisor connections. `attach` turns a client stream into a
//! session for one VM: commands carry an `id` that their replies repeat, and
//! every state change arrives as an event.
//!
//! One thread per session reads commands. The supervisor's main loop runs
//! them in order. Only `kill` acts at once, since the main loop may be
//! waiting for the very VMM that should die.
use crate::{State, SupervisorOp, Vm, broker, coordination, ignore_not_found, reply, runtime_dir};
use anyhow::{Context, Result, ensure};
use pasiv_guest::{recv, send};
use rustix::event::{EventfdFlags, eventfd};
use rustix::net::SendFlags;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

const MAX_SESSIONS: usize = 16;
const MAX_QUEUED: usize = 64;

#[derive(Deserialize)]
struct Command {
    id: u64,
    #[serde(flatten)]
    op: SupervisorOp,
}

/// Where the replies to a command go.
pub enum Client {
    Once(UnixStream),
    Session(Arc<Session>, u64),
}

impl Client {
    pub fn reply(&self, result: Result<impl Serialize>) {
        #[derive(Serialize)]
        struct Reply<T> {
            id: u64,
            result: T,
        }
        match (self, result) {
            (Self::Once(s), Ok(value)) => drop(send(s, &value)),
            (Self::Once(s), Err(e)) => drop(reply(s, Err(e))),
            (Self::Session(s, id), Ok(result)) => s.send(&Reply { id: *id, result }),
            (Self::Session(s, id), Err(e)) => {
                s.send(&json!({"id":id,"error":format!("{e:#}")}));
            }
        }
    }

    /// A step of a command that will still get its reply.
    pub fn progress(&self, value: Value) {
        match self {
            Self::Once(s) => drop(send(s, &value)),
            Self::Session(s, id) => s.send(&json!({"id":id,"progress":value})),
        }
    }
}

pub struct Session {
    stream: UnixStream,
    // Keeps frames of the main loop and the reader thread apart.
    writing: Mutex<()>,
}

impl Session {
    // A reply may wait for the client up to the stream's write timeout.
    fn send(&self, value: &impl Serialize) {
        let _guard = self.writing.lock().unwrap();
        if send(&self.stream, value).is_err() {
            self.close();
        }
    }

    // Events must not let a slow client stall the VM. Without room for the
    // whole frame the client has lost track and needs to attach again.
    fn event(&self, frame: &[u8]) {
        let _guard = self.writing.lock().unwrap();
        let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        if rustix::net::send(&self.stream, frame, flags) != Ok(frame.len()) {
            self.close();
        }
    }

    fn close(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// Why the last guest ended, with its exit code or negated signal.
#[derive(Clone, PartialEq, Serialize)]
pub struct Ended {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<i32>,
}

#[derive(Default)]
struct Inner {
    sessions: Vec<Arc<Session>>,
    queue: VecDeque<(Client, SupervisorOp)>,
    // Set as soon as a kill starts. The clients follow once it was delivered.
    killing: bool,
    kills: Vec<Client>,
    ended: Option<Ended>,
    oom_kills: u64,
    seq: u64,
    shown: Option<(Value, Option<Ended>)>,
}

/// All sessions of one VM. Shared by the clones of its supervisor's `Vm`.
pub struct Hub {
    id: String,
    cgroup: PathBuf,
    pub wake: File,
    inner: Mutex<Inner>,
}

impl Hub {
    pub fn new(vm: &Vm) -> Result<Arc<Self>> {
        let flags = EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK;
        Ok(Arc::new(Self {
            id: vm.id.clone(),
            cgroup: broker::cgroup(vm),
            wake: eventfd(0, flags)?.into(),
            inner: Mutex::default(),
        }))
    }

    fn wake(&self) {
        let _ = (&self.wake).write_all(&1u64.to_ne_bytes());
    }

    pub fn clear_wake(&self) {
        let _ = (&self.wake).read(&mut [0; 8]);
    }

    pub fn attached(&self) -> bool {
        !self.inner.lock().unwrap().sessions.is_empty()
    }

    /// `prefix` holds commands that the client sent right after `attach`.
    pub fn attach(self: &Arc<Self>, stream: UnixStream, prefix: Vec<u8>) -> Result<()> {
        let session = Arc::new(Session {
            stream,
            writing: Mutex::default(),
        });
        let input = session.stream.try_clone()?;
        {
            let mut inner = self.inner.lock().unwrap();
            ensure!(inner.sessions.len() < MAX_SESSIONS, "too many sessions");
            if let Some(frame) = inner.frame()? {
                session.event(&frame);
            }
            inner.sessions.push(session.clone());
        }
        let hub = self.clone();
        let reader = session.clone();
        let started = thread::Builder::new().spawn(move || {
            let mut input = BufReader::new(Cursor::new(prefix).chain(input));
            // Commands that already arrived still run after a disconnect.
            while let Ok(value) = recv::<serde_cbor::Value>(&mut input) {
                hub.receive(&reader, value);
            }
            hub.detach(&reader);
        });
        if let Err(e) = started {
            self.detach(&session);
            return Err(e.into());
        }
        self.wake();
        Ok(())
    }

    fn detach(&self, session: &Arc<Session>) {
        let mut inner = self.inner.lock().unwrap();
        inner.sessions.retain(|s| !Arc::ptr_eq(s, session));
        drop(inner);
        self.wake();
    }

    fn receive(&self, session: &Arc<Session>, value: serde_cbor::Value) {
        let id = match &value {
            serde_cbor::Value::Map(fields) => {
                match fields.get(&serde_cbor::Value::Text("id".into())) {
                    Some(serde_cbor::Value::Integer(id)) => u64::try_from(*id).ok(),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(id) = id else {
            session.send(&json!({"error":"expected a command with an id"}));
            return session.close();
        };
        let client = Client::Session(session.clone(), id);
        let command = match serde_cbor::value::from_value::<Command>(value) {
            Ok(command) => command,
            Err(e) => return client.reply(Err::<(), _>(e.into())),
        };
        debug_assert_eq!(command.id, id);
        match command.op {
            SupervisorOp::Kill {} => self.kill(client),
            SupervisorOp::Attach {} | SupervisorOp::Export {} => {
                client.reply(Err::<(), _>(anyhow::anyhow!("needs its own connection")));
            }
            op => {
                let mut inner = self.inner.lock().unwrap();
                if inner.queue.len() >= MAX_QUEUED {
                    drop(inner);
                    return client.reply(Err::<(), _>(anyhow::anyhow!("too many commands")));
                }
                inner.queue.push_back((client, op));
                drop(inner);
                self.wake();
            }
        }
    }

    // Cancel what is queued, kill what runs and let the main loop clean up.
    fn kill(&self, client: Client) {
        let (cancelled, booting) = {
            let mut inner = self.inner.lock().unwrap();
            inner.killing = true;
            let booting = matches!(&inner.shown, Some((state, _))
                if *state == json!(State::Starting) || *state == json!(State::Restoring));
            (std::mem::take(&mut inner.queue), booting)
        };
        for (client, _) in cancelled {
            client.reply(Err::<(), _>(anyhow::anyhow!("VM was killed")));
        }
        match fs::write(self.cgroup.join("cgroup.kill"), "1") {
            Err(_) if booting => {
                // A boot can block before it has a VMM. Only the broker can
                // interrupt that. It replaces this process, which ends the
                // session.
                if let Err(e) = coordination::kill(&self.id) {
                    eprintln!("killing boot: {e:#}");
                }
            }
            _ => (), // The main loop stops the VM either way.
        }
        self.inner.lock().unwrap().kills.push(client);
        self.wake();
    }

    pub fn kill_pending(&self) -> bool {
        !self.inner.lock().unwrap().kills.is_empty()
    }

    pub fn finish_kills(&self) -> Vec<Client> {
        let mut inner = self.inner.lock().unwrap();
        inner.killing = false;
        std::mem::take(&mut inner.kills)
    }

    pub fn has_command(&self, allowed: impl Fn(&SupervisorOp) -> bool) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.queue.front().is_some_and(|(_, op)| allowed(op))
    }

    pub fn next_command(&self) -> Option<(Client, SupervisorOp)> {
        self.inner.lock().unwrap().queue.pop_front()
    }

    /// Record why the guest is about to end. The first reason counts.
    pub fn ending(&self, reason: &'static str, status: Option<i32>) {
        let mut inner = self.inner.lock().unwrap();
        // An idle sandbox already announced the end of its last guest.
        if matches!(&inner.shown, Some((state, _)) if state == "ready") {
            inner.ended = None;
        }
        inner.ended.get_or_insert(Ended { reason, status });
    }

    /// The VMM is gone. Its status tells why, unless that is already known.
    pub fn ended(&self, vm: &Vm, status: Option<i32>) {
        let kills = broker::oom_kills(vm);
        let before = std::mem::replace(&mut self.inner.lock().unwrap().oom_kills, kills);
        let reason = match status {
            Some(0) => "exited",
            _ if kills > before => "out_of_memory",
            // Only a sandbox's launcher learns the status.
            None => "exited",
            Some(_) => "crashed",
        };
        self.ending(reason, status);
    }

    /// Whether anyone asked to kill the guest, here or through the broker.
    pub fn killed(&self) -> bool {
        self.inner.lock().unwrap().killing || marker(&self.id).exists()
    }

    /// Tell every session about the VM's state unless it is unchanged.
    pub fn show(&self, vm: &Vm, ready: bool) {
        let state = vm.state;
        let active = ready || state == State::Stopped;
        if matches!(state, State::Starting | State::Restoring) {
            let _ = ignore_not_found(fs::remove_file(marker(&self.id)));
            self.inner.lock().unwrap().oom_kills = broker::oom_kills(vm);
        }
        let killed = active && self.killed();
        let mut inner = self.inner.lock().unwrap();
        if !active && state != State::Poweroff && state != State::Stopping {
            inner.ended = None;
        } else if killed && let Some(ended) = &mut inner.ended {
            *ended = Ended {
                reason: "killed",
                status: None,
            };
        }
        let state = if ready {
            json!("ready")
        } else {
            json!(state.public())
        };
        let ended = inner.ended.clone().filter(|_| active);
        let shown = Some((state, ended));
        if inner.shown == shown {
            return;
        }
        inner.shown = shown;
        inner.seq += 1;
        if let Ok(Some(frame)) = inner.frame() {
            for session in &inner.sessions {
                session.event(&frame);
            }
        }
    }
}

impl Inner {
    fn frame(&self) -> Result<Option<Vec<u8>>> {
        #[derive(Serialize)]
        struct Event<'a> {
            event: &'a str,
            seq: u64,
            state: &'a Value,
            #[serde(skip_serializing_if = "Option::is_none")]
            ended: &'a Option<Ended>,
        }
        let Some((state, ended)) = &self.shown else {
            return Ok(None);
        };
        Ok(Some(serde_cbor::to_vec(&Event {
            event: "state",
            seq: self.seq,
            state,
            ended,
        })?))
    }
}

fn marker(id: &str) -> PathBuf {
    runtime_dir().join(format!("{id}.killed"))
}

/// The supervisor only sees that the VMM died. Tell it that this was intended.
pub fn mark_killed(id: &str) -> Result<()> {
    fs::write(marker(id), "").context("recording kill")
}
