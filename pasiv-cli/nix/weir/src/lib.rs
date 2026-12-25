//! One operation per stream. Only a trusted coordinator can choose the
//! destination offset. The builder never receives a Weirwall credential.
use serde::Deserialize;
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::task::Poll;
use weirwall_weir::{Bytes, Connection, Context, Denial, Value, from_slice, to_vec};

const PAGE: u64 = 4096;
const SLOT_STEP: u64 = 2 << 20;
const CONTROL_BYTES: u64 = 2 << 20;
const MAX_SLOTS: u32 = 16;
type Fields = BTreeMap<Value, Value>;
type Result<T> = std::result::Result<T, Denial>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    namespace: String,
    client_namespace: Option<String>,
    #[serde(default)]
    initrd_builder: bool,
    owner: String,
    template: Option<String>,
    result_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pool {
    pool: String,
    slots: u32,
    preboot: Option<String>,
    #[serde(default)]
    vms: Option<Vec<String>>,
    #[serde(default)]
    retire: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    pool: String,
    slot: u32,
    vm: String,
    preboot: String,
    job: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    incarnation: Option<String>,
    action: String,
    vm: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishRequest {
    #[serde(default)]
    done: bool,
    offset: Option<u64>,
    length: Option<u64>,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn fields<const N: usize>(entries: [(&str, Value); N]) -> Fields {
    entries.into_iter().map(|(k, v)| (text(k), v)).collect()
}

fn malformed() -> Denial {
    Denial::new(502, "unexpected Pasiv reply")
}

fn map(v: &mut Value) -> Result<&mut Fields> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(malformed()),
    }
}

fn child<'a>(parent: &'a mut Fields, key: &str) -> Result<&'a mut Fields> {
    map(parent.get_mut(&text(key)).ok_or_else(malformed)?)
}

async fn reply(conn: &Connection<'_>) -> Result<Fields> {
    let bytes = conn.recv().await?.ok_or_else(malformed)?;
    let mut response: Fields = from_slice(&bytes).map_err(|_| malformed())?;
    if let Some(Value::Text(error)) = response.remove(&text("error")) {
        return Err(Denial::new(
            502,
            error.chars().take(1000).collect::<String>(),
        ));
    }
    Ok(response)
}

fn applied(vm: &mut Fields, generation: i128) -> Result<bool> {
    if vm.get(&text("deleted")) == Some(&Value::Bool(true)) {
        return Err(Denial::new(409, "VM deleted during update"));
    }
    if vm.get(&text("generation")) != Some(&Value::Integer(generation)) {
        return Err(Denial::new(409, "VM update superseded"));
    }
    let status = child(vm, "status")?;
    if let Some(Value::Map(errors)) = status.get(&text("errors"))
        && let Some((Value::Text(key), Value::Text(message))) = errors.first_key_value()
    {
        return Err(Denial::new(502, format!("{key}: {message}")));
    }
    Ok(status
        .get(&text("applied_generation"))
        .is_none_or(|n| *n == Value::Integer(generation)))
}

fn valid_vm_id(vm: &str) -> bool {
    !vm.is_empty()
        && vm.len() <= 24
        && vm
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn slot_size(base: u64, slot: u32) -> Result<u64> {
    base.checked_add(u64::from(slot).checked_mul(SLOT_STEP).ok_or_else(malformed)?)
        .ok_or_else(malformed)
}

struct Pasiv<'a> {
    ctx: &'a Context,
    cfg: Config,
}

impl Pasiv<'_> {
    fn request(&self, op: &str, args: Fields) -> Connection<'_> {
        self.request_in(&self.cfg.namespace, op, args)
    }

    fn request_in(&self, namespace: &str, op: &str, mut args: Fields) -> Connection<'_> {
        args.insert(text("namespace"), text(namespace));
        args.insert(text("version"), Value::Integer(1));
        args.insert(text("op"), text(op));
        let conn = self.ctx.open("pasiv");
        conn.send(to_vec(&args).unwrap());
        conn
    }

    async fn call(&self, op: &str, args: Fields) -> Result<Fields> {
        reply(&self.request(op, args)).await
    }

    async fn shared_seed(&self) -> Result<String> {
        let Some(ns) = self.cfg.client_namespace.as_deref() else {
            return Err(malformed());
        };
        let mut metadata = self
            .call("get_by_name", fields([("extension", text("pasiv/cli/v1")), ("name", text("nix/seed"))]))
            .await?;
        let data = child(child(&mut metadata, "spec")?, "data")?;
        if data.get(&text("state")) != Some(&text("ready")) {
            return Err(Denial::new(409, "shared Nix seed is not ready"));
        }
        let Some(Value::Text(seed)) = data.get(&text("vm")) else {
            return Err(malformed());
        };
        let Some(Value::Text(incarnation)) = data.get(&text("incarnation")) else {
            return Err(malformed());
        };
        let mut source = self
            .call_in(ns, "get", fields([("kind", text("vm")), ("id", text(seed))]))
            .await?;
        if source.get(&text("incarnation")) != Some(&text(incarnation))
            || child(&mut source, "status")?.get(&text("state")) != Some(&text("stopped"))
            || child(&mut source, "spec")?.get(&text("frozen")) != Some(&Value::Bool(true))
        {
            return Err(Denial::new(409, "shared Nix seed changed"));
        }
        let checkpoints = child(&mut source, "status")?.get(&text("checkpoints"));
        if !matches!(checkpoints, Some(Value::Array(list)) if list.iter().any(|c| matches!(c, Value::Map(m) if m.get(&text("kind")) == Some(&text("full"))))) {
            return Err(Denial::new(409, "shared Nix seed has no full checkpoint"));
        }
        let link = child(child(&mut source, "spec")?, "pmem_links")?;
        if child(link, "0")?.get(&text("vm")) != Some(&text(&self.cfg.owner))
            || child(link, "0")?.get(&text("volume")) != Some(&text("store"))
        {
            return Err(Denial::new(409, "shared Nix seed store link changed"));
        }
        Ok(seed.clone())
    }

    async fn call_in(&self, namespace: &str, op: &str, args: Fields) -> Result<Fields> {
        reply(&self.request_in(namespace, op, args)).await
    }

    async fn edit(&self, id: &str, change: impl Fn(&mut Fields) -> Result<()>) -> Result<()> {
        self.wait_applied(id, self.submit_edit(id, change).await?)
            .await
    }

    async fn submit_edit(
        &self,
        id: &str,
        change: impl Fn(&mut Fields) -> Result<()>,
    ) -> Result<Fields> {
        for _ in 0..16 {
            let mut args = fields([("kind", text("vm")), ("id", text(id))]);
            let mut info = self.call("get", args.clone()).await?;
            change(child(&mut info, "spec")?)?;
            for key in ["generation", "spec"] {
                args.insert(text(key), info.remove(&text(key)).ok_or_else(malformed)?);
            }
            match self.call("update", args).await {
                Err(e) if e.message.starts_with("expected generation ") => continue,
                result => return result,
            }
        }
        Err(Denial::new(409, "concurrent Pasiv volume updates"))
    }

    async fn wait_applied(&self, id: &str, mut vm: Fields) -> Result<()> {
        if !vm.contains_key(&text("status")) {
            return Ok(());
        }
        let Some(Value::Integer(generation)) = vm.get(&text("generation")).cloned() else {
            return Err(malformed());
        };
        if applied(&mut vm, generation)? {
            return Ok(());
        }
        let watch = self.request(
            "get",
            fields([
                ("kind", text("vm")),
                ("id", text(id)),
                ("watch", Value::Bool(true)),
            ]),
        );
        loop {
            let mut event = reply(&watch).await?;
            if applied(&mut event, generation)? {
                return Ok(());
            }
        }
    }

    // Keep the namespace and the sole editable grant in trusted configuration.
    // Only the exact Pasiv lookup error means the VM no longer exists.
    async fn client(
        &self,
        Client {
            action,
            vm,
            incarnation,
        }: Client,
    ) -> Result<()> {
        if !valid_vm_id(&vm)
            || vm == self.cfg.owner
            || self.cfg.template.as_deref() == Some(vm.as_str())
        {
            return Err(Denial::new(400, "invalid client VM"));
        }
        let ns = self
            .cfg
            .client_namespace
            .as_ref()
            .unwrap_or(&self.cfg.namespace);
        let mut response = fields([("owner", text(&self.cfg.owner))]);
        let state = match action.as_str() {
            "bind" | "unbind" => {
                let incarnation = incarnation.ok_or_else(malformed)?;
                let conn = self.ctx.open("pasiv");
                conn.send(
                    to_vec(&fields([
                        ("namespace", text(ns)),
                        ("version", Value::Integer(1)),
                        ("op", text(&action)),
                        ("vm", text(&vm)),
                        ("incarnation", text(&incarnation)),
                        ("client", text(&format!("pasiv-nix-{}", self.cfg.owner))),
                    ]))
                    .unwrap(),
                );
                reply(&conn).await?;
                action.clone()
            }
            "state" | "grant" | "identity" => {
                let conn = self.ctx.open("pasiv");
                conn.send(
                    to_vec(&fields([
                        ("namespace", text(ns)),
                        ("version", Value::Integer(1)),
                        ("op", text("get")),
                        ("kind", text("vm")),
                        ("id", text(&vm)),
                    ]))
                    .unwrap(),
                );
                let bytes = conn.recv().await?.ok_or_else(malformed)?;
                let mut info: Fields = from_slice(&bytes).map_err(|_| malformed())?;
                let state = client_state(&mut info, &vm)?;
                if action == "identity" {
                    let Some(Value::Text(incarnation)) = info.remove(&text("incarnation")) else {
                        return Err(malformed());
                    };
                    let Some(Value::Array(network)) =
                        child(&mut info, "status")?.get(&text("network"))
                    else {
                        return Err(malformed());
                    };
                    let Some(Value::Text(ip)) = network.get(2) else {
                        return Err(malformed());
                    };
                    response.insert(text("ip"), text(ip));
                    response.insert(text("incarnation"), text(&incarnation));
                }
                state
            }
            "revoke" => "revoked".to_string(),
            _ => return Err(Denial::new(400, "invalid client action")),
        };
        if action == "grant" && state == "deleted" {
            return Err(Denial::new(404, "unknown client VM"));
        }
        if matches!(action.as_str(), "grant" | "revoke") {
            self.edit(&self.cfg.owner, |spec| {
                let store = child(child(spec, "volumes")?, "store")?;
                let share = map(store
                    .entry(text("share"))
                    .or_insert_with(|| Value::Map(Fields::new())))?;
                if share.get(&text(&vm)).is_some_and(|x| *x != text("ro")) {
                    return Err(Denial::new(409, "conflicting store grant"));
                }
                if action == "grant" {
                    share.insert(text(&vm), text("ro"));
                } else {
                    share.remove(&text(&vm));
                }
                Ok(())
            })
            .await?;
        }
        response.insert(text("state"), text(&state));
        self.ctx.respond(to_vec(&response).unwrap());
        Ok(())
    }

    async fn stop_vm(&self, vm: &str) -> Result<()> {
        let args = fields([("kind", text("vm")), ("id", text(vm))]);
        let mut info = self.call("get", args.clone()).await?;
        if child(&mut info, "status")?.get(&text("state")) == Some(&text("stopped")) {
            return Ok(());
        }
        self.call("kill", fields([("vm", text(vm))])).await?;
        let mut watch = args;
        watch.insert(text("watch"), Value::Bool(true));
        let conn = self.request("get", watch);
        loop {
            let mut event = reply(&conn).await?;
            if event.get(&text("deleted")) == Some(&Value::Bool(true)) {
                return Err(Denial::new(409, "builder disappeared before cleanup"));
            }
            if child(&mut event, "status")?.get(&text("state")) == Some(&text("stopped")) {
                return Ok(());
            }
        }
    }

    async fn destroy(&self, vm: &str) -> Result<()> {
        if !valid_vm_id(vm)
            || vm == self.cfg.owner
            || self.cfg.template.as_deref() == Some(vm)
        {
            return Err(Denial::new(400, "invalid builder VM"));
        }
        let args = fields([("kind", text("vm")), ("id", text(vm))]);
        let conn = self.request("get", args.clone());
        let bytes = conn.recv().await?.ok_or_else(malformed)?;
        let mut info: Fields = from_slice(&bytes).map_err(|_| malformed())?;
        if let Some(error) = info.get(&text("error")) {
            if *error == text("unknown VM") && info.len() == 1 {
                return Ok(());
            }
            return Err(Denial::new(502, "builder VM lookup failed"));
        }
        if child(&mut info, "status")?.get(&text("state")) != Some(&text("stopped")) {
            self.stop_vm(vm).await?;
        }
        self.call("delete", args).await?;
        Ok(())
    }

    async fn is_checkpointed_builder(&self, vm: &str, volume: &str) -> Result<bool> {
        if !valid_vm_id(vm)
            || vm == self.cfg.owner
            || self.cfg.template.as_deref() == Some(vm)
        {
            return Ok(false);
        }
        let mut owner = self
            .call(
                "get",
                fields([("kind", text("vm")), ("id", text(&self.cfg.owner))]),
            )
            .await?;
        let granted = child(child(&mut owner, "spec")?, "volumes")
            .and_then(|v| child(v, volume))
            .and_then(|v| child(v, "share"))
            .is_ok_and(|share| share.get(&text(vm)) == Some(&text("rw")));
        if !granted {
            return Ok(false);
        }
        let conn = self.request("get", fields([("kind", text("vm")), ("id", text(vm))]));
        let bytes = conn.recv().await?.ok_or_else(malformed)?;
        let mut info: Fields = from_slice(&bytes).map_err(|_| malformed())?;
        if info.contains_key(&text("error")) {
            return Ok(false);
        }
        let status = child(&mut info, "status")?;
        if status.get(&text("state")) != Some(&text("stopped")) {
            self.stop_vm(vm).await?;
            info = self
                .call("get", fields([("kind", text("vm")), ("id", text(vm))]))
                .await?;
        }
        let status = child(&mut info, "status")?;
        let has_full = matches!(
            status.get(&text("checkpoints")),
            Some(Value::Array(list)) if list.iter().any(|c| matches!(c, Value::Map(m) if m.get(&text("kind")) == Some(&text("full"))))
        );
        let spec = child(&mut info, "spec")?;
        let configured = spec.get(&text("uplink")) == Some(&text("outbound"))
            && spec.get(&text("memory_mib")) == Some(&Value::Integer(0));
        Ok(has_full && configured)
    }

    async fn provision_builder(
        &self,
        seed: &str,
        volume: &str,
        size: u64,
        preboot: Option<&str>,
    ) -> Result<String> {
        if preboot.is_none() || !self.cfg.initrd_builder {
            return Err(malformed());
        }
        let ns = self.cfg.client_namespace.as_deref().ok_or_else(malformed)?;
        let mut created = self
            .call_in(
                ns,
                "copy",
                fields([
                    ("vm", text(seed)),
                    ("to_namespace", text(&self.cfg.namespace)),
                ]),
            )
            .await?;
        let Some(Value::Text(vm)) = created.remove(&text("vm")) else {
            return Err(malformed());
        };
        let setup = async {
            self.edit(&self.cfg.owner, |spec| {
                grant_builder(spec, &vm, volume, size)
            })
            .await?;
            self.edit(&vm, |spec| {
                // Keep only the seed's shared store PMEM attached. Restore at
                // the seed's 256 MiB layout and hotplug full host RAM on demand
                // (matching clients); result PMEM is hotplugged concurrently.
                spec.insert(text("memory_mib"), Value::Integer(0));
                spec.insert(text("pmems"), Value::Integer(1));
                spec.insert(text("uplink"), text("outbound"));
                Ok(())
            })
            .await?;
            Ok(())
        };
        if let Err(e) = setup.await {
            let _ = self.destroy(&vm).await;
            return Err(e);
        }
        Ok(vm)
    }

    async fn configure_pool(
        &self,
        Pool {
            pool,
            slots,
            preboot,
            vms,
            retire,
        }: Pool,
    ) -> Result<()> {
        let vms = vms.unwrap_or_default();
        let retire = retire.unwrap_or_default();
        let prefix = pool_prefix(&pool, slots)?;
        for vm in retire
            .iter()
            .chain(vms.iter().skip(slots as usize))
        {
            if !vm.is_empty() {
                self.destroy(vm).await?;
            }
        }
        // Check seed readiness before mutating owner so pre-seed retries do
        // not churn owner's generation every 2s.
        let mut seed = None;
        let mut owner = self
            .call(
                "get",
                fields([("kind", text("vm")), ("id", text(&self.cfg.owner))]),
            )
            .await?;
        let holders = slot_holders(child(&mut owner, "spec")?, &prefix, slots)?;
        let needs_provision = (0..slots).any(|i| {
            let existing = holders
                .get(&i)
                .map(String::as_str)
                .or_else(|| vms.get(i as usize).map(String::as_str))
                .unwrap_or("");
            existing.is_empty()
        });
        if needs_provision {
            seed = Some(self.shared_seed().await?);
        }
        let needs_detach = has_retired_links(child(&mut owner, "spec")?, &prefix, slots)?;
        if needs_detach {
            self.edit(&self.cfg.owner, |spec| {
                detach_retired_links(spec, &prefix, slots)
            })
            .await?;
        }
        self.edit(&self.cfg.owner, |spec| {
            resize_pool(spec, &prefix, slots, self.cfg.result_bytes)
        })
        .await?;

        let mut active = Vec::with_capacity(slots as usize);
        for i in 0..slots {
            let volume = format!("{prefix}{i}");
            let size = slot_size(self.cfg.result_bytes, i)?;
            let existing = holders
                .get(&i)
                .map(String::as_str)
                .or_else(|| vms.get(i as usize).map(String::as_str))
                .unwrap_or("");
            if !existing.is_empty() && self.is_checkpointed_builder(existing, &volume).await? {
                active.push(Value::Text(existing.to_owned()));
            } else {
                if !existing.is_empty() {
                    self.destroy(existing).await?;
                }
                let seed_id = match seed.as_deref() {
                    Some(s) => s,
                    None => seed.insert(self.shared_seed().await?),
                };
                let vm = self
                    .provision_builder(seed_id, &volume, size, preboot.as_deref())
                    .await?;
                active.push(Value::Text(vm));
            }
        }
        self.ctx.respond(
            to_vec(&fields([
                ("done", Value::Bool(true)),
                ("vms", Value::Array(active)),
            ]))
            .unwrap(),
        );
        Ok(())
    }

    async fn clone_range(&self, source: &str, dest: &str, offset: u64, length: u64) -> Result<()> {
        let local = |name| Value::Map(fields([("volume", text(name))]));
        self.call(
            "clone_range",
            fields([
                ("vm", text(&self.cfg.owner)),
                ("source", local(source)),
                ("destination", local(dest)),
                ("source_offset", Value::Integer(0)),
                ("destination_offset", Value::Integer(offset.into())),
                ("length", Value::Integer(length.into())),
            ]),
        )
        .await?;
        Ok(())
    }

    async fn exec_worker(&self, vm: &str, preboot: &str, job: &str) -> Result<()> {
        let conn = self.request(
            "vsock",
            fields([("vm", text(vm)), ("port", Value::Integer(1025))]),
        );
        let args = Value::Array(vec![
            text("/bin/sh"),
            text("-ec"),
            text(include_str!("../../preboot.sh")),
            text("preboot"),
            text("worker"),
            text(preboot),
            text(job),
        ]);
        conn.send(to_vec(&fields([(
            "Run",
            Value::Map(fields([("args", args), ("tty", Value::Bool(false))])),
        )]))
        .unwrap());
        conn.send(to_vec(&"Eof").unwrap());
        loop {
            let Some(bytes) = conn.recv().await? else {
                return Err(Denial::new(502, "builder exec disconnected"));
            };
            let mut frame: Fields = from_slice(&bytes).map_err(|_| malformed())?;
            if let Some(Value::Text(error)) = frame.remove(&text("error")) {
                return Err(Denial::new(502, error.chars().take(1000).collect::<String>()));
            }
            if let Some(Value::Integer(code)) = frame.remove(&text("Exit")) {
                return if code == 0 {
                    Ok(())
                } else {
                    Err(Denial::new(502, format!("builder exited with status {code}")))
                };
            }
            if let Some(Value::Bytes(log)) = frame.remove(&text("Error")) {
                self.ctx.respond(to_vec(&fields([("log", Value::Bytes(log))])).unwrap());
            } else if let Some(Value::Bytes(log)) = frame.remove(&text("Data")) {
                self.ctx.respond(to_vec(&fields([("log", Value::Bytes(log))])).unwrap());
            } else {
                return Err(malformed());
            }
        }
    }

    async fn detach_result_pmem(&self, vm: &str) -> Result<()> {
        self.edit(vm, |spec| {
            spec.insert(text("pmems"), Value::Integer(1));
            let mut links = match spec.get(&text("pmem_links")) {
                Some(Value::Map(links)) => links.clone(),
                _ => Fields::new(),
            };
            links.remove(&text("1"));
            spec.insert(text("pmem_links"), Value::Map(links));
            Ok(())
        })
        .await
    }

    async fn run_builder(&self, Start { pool, slot, vm, preboot, job }: Start) -> Result<()> {
        let prefix = pool_prefix(&pool, slot.checked_add(1).ok_or_else(malformed)?)?;
        let volume = format!("{prefix}{slot}");
        if !self.is_checkpointed_builder(&vm, &volume).await? {
            return Err(Denial::new(409, "builder VM is not ready for this slot"));
        }
        if preboot.is_empty() {
            return Err(Denial::new(400, "invalid builder assignment"));
        }
        validate_job(&job)?;
        if let Err(err) = self
            .call(
                "restore",
                fields([("vm", text(&vm)), ("reseed", Value::Bool(true))]),
            )
            .await
        {
            if err.message == "authorization denied" {
                // Match client fallback when the outer Weirwall gate predates
                // the optional `reseed` field on `restore`.
                self.call("restore", fields([("vm", text(&vm))]))
                    .await?;
            } else {
                return Err(err);
            }
        }
        self.ctx
            .respond(to_vec(&fields([("restored", Value::Bool(true))])).unwrap());

        let link = Value::Map(fields([
            ("vm", text(&self.cfg.owner)),
            ("volume", text(&volume)),
        ]));
        let mut attach = std::pin::pin!(self.edit(&vm, |spec| {
            let mut links = match spec.get(&text("pmem_links")) {
                Some(Value::Map(links)) => links.clone(),
                _ => Fields::new(),
            };
            links.insert(text("1"), link.clone());
            spec.insert(text("pmems"), Value::Integer(2));
            spec.insert(text("pmem_links"), Value::Map(links));
            Ok(())
        }));
        let mut execute = std::pin::pin!(self.exec_worker(&vm, &preboot, &job));
        let mut attached = None;
        let mut executed = None;
        let result = poll_fn(|cx| {
            if attached.is_none()
                && let Poll::Ready(res) = attach.as_mut().poll(cx)
            {
                if let Err(e) = res {
                    return Poll::Ready(Err(e));
                }
                attached = Some(());
            }
            if executed.is_none()
                && let Poll::Ready(res) = execute.as_mut().poll(cx)
            {
                executed = Some(res);
            }
            if attached.is_some() && executed.is_some() {
                Poll::Ready(executed.take().unwrap())
            } else {
                Poll::Pending
            }
        })
        .await;
        if let Err(e) = result {
            let _ = self.stop_vm(&vm).await;
            let _ = self.detach_result_pmem(&vm).await;
            return Err(e);
        }
        self.stop_vm(&vm).await?;
        self.detach_result_pmem(&vm).await?;
        self.ctx
            .respond(to_vec(&fields([("stopped", Value::Bool(true))])).unwrap());

        let finish_bytes = self.ctx.recv().await;
        let finish: FinishRequest =
            from_slice(&finish_bytes).map_err(|_| Denial::new(400, "invalid finish request"))?;
        if finish.done {
            return Ok(());
        }
        let Some(offset) = finish.offset else {
            return Err(Denial::new(400, "missing clone offset"));
        };
        let Some(length) = finish.length else {
            return Err(Denial::new(400, "missing clone length"));
        };
        validate_clone(offset, length, self.cfg.result_bytes)?;
        self.clone_range(&volume, "store", offset, length).await?;
        self.ctx
            .respond(to_vec(&fields([("done", Value::Bool(true))])).unwrap());
        Ok(())
    }

}

fn pool_prefix(pool: &str, slots: u32) -> Result<String> {
    if pool.len() != 26
        || !pool.bytes().all(|b| b.is_ascii_alphanumeric())
        || !(1..=MAX_SLOTS).contains(&slots)
    {
        return Err(Denial::new(400, "invalid result pool"));
    }
    Ok(format!("result-{pool}-"))
}

fn slot_holders(spec: &mut Fields, prefix: &str, slots: u32) -> Result<BTreeMap<u32, String>> {
    let mut holders = BTreeMap::new();
    let volumes = child(spec, "volumes")?;
    for (name, value) in volumes {
        let Value::Text(name) = name else { continue };
        let Some(suffix) = name.strip_prefix(prefix) else { continue };
        let Ok(slot) = suffix.parse::<u32>() else { continue };
        if slot >= slots { continue; }
        let Value::Map(volume) = value else { return Err(malformed()) };
        let Some(Value::Map(share)) = volume.get(&text("share")) else { continue };
        for (vm, access) in share {
            let (Value::Text(vm), Value::Text(access)) = (vm, access) else { return Err(malformed()) };
            if access == "rw" && holders.insert(slot, vm.clone()).is_some() {
                return Err(Denial::new(409, "multiple workers hold one result slot"));
            }
        }
    }
    Ok(holders)
}

fn has_retired_links(spec: &mut Fields, prefix: &str, slots: u32) -> Result<bool> {
    let Some(Value::Map(links)) = spec.get(&text("pmem_links")) else {
        return Ok(false);
    };
    for (slot_key, target) in links {
        let Value::Text(k) = slot_key else { continue };
        let Ok(idx) = k.parse::<u32>() else { continue };
        if idx == 0 {
            continue;
        }
        let Value::Map(m) = target else { continue };
        if let Some(Value::Text(vol)) = m.get(&text("volume"))
            && let Some(suffix) = vol.strip_prefix(prefix)
            && (suffix == "zero" || suffix.parse::<u32>().is_ok_and(|n| n >= slots))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn detach_retired_links(spec: &mut Fields, prefix: &str, slots: u32) -> Result<()> {
    let Some(Value::Map(links)) = spec.get_mut(&text("pmem_links")) else {
        return Ok(());
    };
    let mut drop_keys = Vec::new();
    for (slot_key, target) in links.iter() {
        let Value::Text(k) = slot_key else { continue };
        let Ok(idx) = k.parse::<u32>() else { continue };
        if idx == 0 {
            continue;
        }
        let Value::Map(m) = target else { continue };
        if let Some(Value::Text(vol)) = m.get(&text("volume"))
            && let Some(suffix) = vol.strip_prefix(prefix)
            && (suffix == "zero" || suffix.parse::<u32>().is_ok_and(|n| n >= slots))
        {
            drop_keys.push(slot_key.clone());
        }
    }
    for k in drop_keys {
        links.remove(&k);
    }
    Ok(())
}

fn idle_volume(volume: &mut Fields, size: u64) -> Result<()> {
    if volume.get(&text("size_bytes")) != Some(&Value::Integer(size.into()))
        || (volume.contains_key(&text("share")) && !child(volume, "share")?.is_empty())
    {
        return Err(Denial::new(409, "builder result volume busy or wrong size"));
    }
    Ok(())
}

fn resize_pool(spec: &mut Fields, prefix: &str, slots: u32, base_size: u64) -> Result<()> {
    let pmems = match spec.get(&text("pmems")) {
        Some(Value::Integer(n)) if *n >= 0 => *n as u32,
        _ => 1,
    };
    let volumes = child(spec, "volumes")?;
    let mut retire = Vec::new();
    for (name, volume) in volumes.iter_mut() {
        let Value::Text(key) = name else {
            return Err(malformed());
        };
        let Some(suffix) = key.strip_prefix(prefix) else {
            continue;
        };
        if suffix == "zero" {
            retire.push(name.clone());
            continue;
        }
        let idx = suffix.parse::<u32>().map_err(|_| malformed())?;
        if idx >= slots {
            idle_volume(map(volume)?, slot_size(base_size, idx)?)?;
            retire.push(name.clone());
        }
    }
    for key in retire {
        volumes.remove(&key);
    }
    for i in 0..slots {
        let size = slot_size(base_size, i)?;
        let name = format!("{prefix}{i}");
        volumes
            .entry(text(&name))
            .or_insert_with(|| Value::Map(fields([("size_bytes", Value::Integer(size.into()))])));
    }
    if pmems > slots {
        let links = map(spec
            .entry(text("pmem_links"))
            .or_insert_with(|| Value::Map(Fields::new())))?;
        for i in 0..slots {
            let key = text(&(i + 1).to_string());
            let target = Value::Map(fields([("volume", text(&format!("{prefix}{i}")))]));
            links.insert(key, target);
        }
    }
    Ok(())
}

fn grant_builder(spec: &mut Fields, vm: &str, volume: &str, size: u64) -> Result<()> {
    let volumes = child(spec, "volumes")?;
    let result = child(volumes, volume)?;
    idle_volume(result, size)?;
    result.insert(text("share"), Value::Map(fields([(vm, text("rw"))])));
    let store = child(volumes, "store")?;
    let share = map(store
        .entry(text("share"))
        .or_insert_with(|| Value::Map(Fields::new())))?;
    match share.get(&text(vm)) {
        None => {
            share.insert(text(vm), text("ro"));
        }
        Some(existing) if *existing == text("ro") => {}
        Some(_) => {
            return Err(Denial::new(409, "duplicate builder grant"));
        }
    }
    Ok(())
}

fn validate_clone(offset: u64, length: u64, max: u64) -> Result<()> {
    let max_data = max.saturating_sub(CONTROL_BYTES);
    if length < 2 * PAGE
        || length > max_data
        || !length.is_multiple_of(PAGE)
        || offset < 2 * PAGE
        || !offset.is_multiple_of(PAGE)
        || offset.checked_add(length).is_none()
    {
        return Err(Denial::new(400, "invalid clone range"));
    }
    Ok(())
}

fn validate_job(job: &str) -> Result<()> {
    if job.is_empty()
        || job.len() > 128 * 1024
        || !job
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(Denial::new(400, "invalid builder assignment"));
    }
    Ok(())
}

fn client_state(info: &mut Fields, vm: &str) -> Result<String> {
    if let Some(error) = info.get(&text("error")) {
        if *error == text("unknown VM") && info.len() == 1 {
            return Ok("deleted".into());
        }
        return Err(Denial::new(502, "client VM lookup failed"));
    }
    if info.get(&text("vm")) != Some(&text(vm)) {
        return Err(malformed());
    }
    let status = child(info, "status")?;
    let Some(Value::Text(state)) = status.get(&text("state")) else {
        return Err(malformed());
    };
    Ok(if state == "stopped"
        && status.get(&text("running")) == Some(&Value::Bool(false))
        && status.get(&text("checkpoint")) == Some(&text("none"))
    {
        "stopped"
    } else {
        "active"
    }
    .into())
}

pub async fn handle(ctx: &Context, input: Bytes) -> Result<()> {
    let cfg: Config = serde_cbor::value::from_value(ctx.env().configuration)
        .map_err(|_| Denial::new(500, "invalid Pasiv Nix configuration"))?;
    if let Ok(client) = from_slice::<Client>(&input) {
        return Pasiv { ctx, cfg }.client(client).await;
    }
    if let Ok(pool) = from_slice::<Pool>(&input) {
        return Pasiv { ctx, cfg }.configure_pool(pool).await;
    }
    let start: Start =
        from_slice(&input).map_err(|_| Denial::new(400, "expected a builder request"))?;
    Pasiv { ctx, cfg }.run_builder(start).await
}

weirwall_weir::export!(handle);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_wait_for_their_own_generation() {
        let mut vm = fields([
            ("generation", Value::Integer(3)),
            (
                "status",
                Value::Map(fields([("applied_generation", Value::Integer(2))])),
            ),
        ]);
        assert!(!applied(&mut vm, 3).unwrap());
        assert!(applied(&mut vm, 2).is_err());
        let status = child(&mut vm, "status").unwrap();
        status.insert(text("applied_generation"), Value::Integer(3));
        assert!(applied(&mut vm, 3).unwrap());
        child(&mut vm, "status")
            .unwrap()
            .insert(text("errors"), Value::Map(fields([("pmem", text("busy"))])));
        assert_eq!(applied(&mut vm, 3).unwrap_err().message, "pmem: busy");
        assert!(applied(&mut fields([("deleted", Value::Bool(true))]), 3).is_err());
    }

    #[test]
    fn client_lookup_fails_closed() {
        for error in ["unknown VM: backend", "permission denied", "timeout"] {
            assert!(client_state(&mut fields([("error", text(error))]), "vm").is_err());
        }
        assert_eq!(
            client_state(&mut fields([("error", text("unknown VM"))]), "vm").unwrap(),
            "deleted"
        );
        for (state, checkpoint, expected) in [
            ("paused", false, "active"),
            ("stopped", true, "active"),
            ("stopped", false, "stopped"),
        ] {
            let status = fields([
                ("state", text(state)),
                ("running", Value::Bool(false)),
                ("checkpoint", text(if checkpoint { "full" } else { "none" })),
            ]);
            let mut info = fields([("vm", text("vm")), ("status", Value::Map(status))]);
            assert_eq!(client_state(&mut info, "vm").unwrap(), expected);
        }
    }

    #[test]
    fn resize_attaches_unique_sized_result_pmems_and_retires_cleanly() {
        let clients = fields([("client", text("ro"))]);
        let store = fields([("id", text("store-id")), ("share", Value::Map(clients))]);
        let volumes = fields([("store", Value::Map(store.clone()))]);
        let mut spec = fields([
            ("pmems", Value::Integer(5)),
            ("volumes", Value::Map(volumes)),
            (
                "pmem_links",
                Value::Map(fields([("0", Value::Map(fields([("volume", text("store"))])))])),
            ),
        ]);
        let base = 16 << 20;

        resize_pool(&mut spec, "result-", 2, base).unwrap();
        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(
            child(vols, "result-0").unwrap().get(&text("size_bytes")),
            Some(&Value::Integer(base.into()))
        );
        assert_eq!(
            child(vols, "result-1").unwrap().get(&text("size_bytes")),
            Some(&Value::Integer((base + SLOT_STEP).into()))
        );
        let links = child(&mut spec, "pmem_links").unwrap();
        assert_eq!(
            links.get(&text("1")),
            Some(&Value::Map(fields([("volume", text("result-0"))])))
        );
        assert_eq!(
            links.get(&text("2")),
            Some(&Value::Map(fields([("volume", text("result-1"))])))
        );

        grant_builder(&mut spec, "a", "result-1", base + SLOT_STEP).unwrap();
        assert!(grant_builder(&mut spec, "b", "result-1", base + SLOT_STEP).is_err());
        assert!(resize_pool(&mut spec, "result-", 1, base).is_err());

        // Copying a shared seed already carries an "ro" store grant for the VM.
        child(child(&mut spec, "volumes").unwrap(), "result-1")
            .unwrap()
            .remove(&text("share"));
        grant_builder(&mut spec, "a", "result-1", base + SLOT_STEP).unwrap();
        child(child(&mut spec, "volumes").unwrap(), "result-1")
            .unwrap()
            .remove(&text("share"));
        child(child(&mut spec, "volumes").unwrap(), "store")
            .and_then(|v| child(v, "share"))
            .unwrap()
            .insert(text("a"), text("rw"));
        assert!(grant_builder(&mut spec, "a", "result-1", base + SLOT_STEP).is_err());

        // Simulate VM deletion clearing grants, then detach & retire slot 1.
        for volume in child(&mut spec, "volumes").unwrap().values_mut() {
            if let Ok(share) = child(map(volume).unwrap(), "share") {
                share.remove(&text("a"));
            }
        }
        assert!(has_retired_links(&mut spec, "result-", 1).unwrap());
        detach_retired_links(&mut spec, "result-", 1).unwrap();
        assert!(!has_retired_links(&mut spec, "result-", 1).unwrap());
        resize_pool(&mut spec, "result-", 1, base).unwrap();
        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(vols.len(), 2);
        assert!(vols.contains_key(&text("result-0")));
        assert!(!vols.contains_key(&text("result-1")));
    }

    #[test]
    fn reject_invalid_clone_ranges() {
        let max = 16 << 20;
        assert!(validate_clone(8192, 8192, max).is_ok());
        assert!(validate_clone(8192, max - CONTROL_BYTES, max).is_ok());
        for (off, len) in [
            (4096, 8192),
            (8192, 4096),
            (8192, 8193),
            (8192, max - CONTROL_BYTES + 4096),
            (u64::MAX - 4096, 8192),
        ] {
            assert!(validate_clone(off, len, max).is_err());
        }
    }
}
