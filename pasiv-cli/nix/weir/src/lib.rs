//! One operation per stream. Only a trusted coordinator can choose the
//! destination offset. The builder never receives a Weirwall credential.
use futures_util::future::{Either, select};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::pin::pin;
use weirwall_weir::{Bytes, Connection, Context, Denial, Value, from_slice, to_vec};

const PAGE: u64 = 4096;
const MAX_SLOTS: u32 = 16;
const MAX_PROVISIONS_PER_CALL: usize = 4;
const MAX_DESTROYS_PER_CALL: usize = 6;
type Fields = BTreeMap<Value, Value>;
type Result<T> = std::result::Result<T, Denial>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    namespace: String,
    client_namespace: Option<String>,
    owner: String,
    result_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pool {
    pool: String,
    slots: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    pool: String,
    slot: u32,
    vm: String,
    #[serde(default)]
    preboot: String,
    #[serde(default)]
    network: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attach {
    attach: String,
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
    #[serde(default)]
    source_offset: u64,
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

fn is_detach(item: &[u8]) -> bool {
    from_slice::<Value>(item).is_ok_and(|item| item == text("detach"))
}

fn valid_vm_id(vm: &str) -> bool {
    !vm.is_empty()
        && vm.len() <= 24
        && vm
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// How the coordinator can run a builder. Changing it needs a stopped VM.
#[derive(Clone, Copy)]
enum Mode {
    /// Reset a sandbox without network, over a session with the supervisor.
    Reset,
    /// Restore the VM for each job, without or with an uplink.
    Offline,
    Outbound,
}

impl Mode {
    fn uplink(self) -> Value {
        text(match self {
            Mode::Outbound => "outbound",
            _ => "none",
        })
    }

    fn is_set(self, spec: &Fields) -> bool {
        let resettable = !matches!(spec.get(&text("reset")), None | Some(Value::Null));
        spec.get(&text("uplink")) == Some(&self.uplink())
            && resettable == matches!(self, Mode::Reset)
    }

    fn apply(self, spec: &mut Fields) {
        spec.insert(text("uplink"), self.uplink());
        if let Mode::Reset = self {
            // No PMEM slot ever switches to another volume.
            spec.insert(text("reset"), Value::Map(Fields::new()));
        } else {
            spec.remove(&text("reset"));
        }
    }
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
        let spec = child(&mut source, "spec")?;
        if spec.get(&text("pmems")) != Some(&Value::Integer(2)) {
            return Err(Denial::new(409, "shared Nix seed PMEM layout changed"));
        }
        let result_vol = {
            let links = child(spec, "pmem_links")?;
            if child(links, "0")?.get(&text("vm")) != Some(&text(&self.cfg.owner))
                || child(links, "0")?.get(&text("volume")) != Some(&text("store"))
            {
                return Err(Denial::new(409, "shared Nix seed store link changed"));
            }
            let slot1 = links
                .get_mut(&text("1"))
                .and_then(|v| map(v).ok())
                .ok_or_else(|| Denial::new(409, "shared Nix seed missing result PMEM"))?;
            if slot1.contains_key(&text("vm")) {
                return Err(Denial::new(409, "shared Nix seed result PMEM must be local"));
            }
            let Some(Value::Text(name)) = slot1.get(&text("volume")) else {
                return Err(Denial::new(409, "shared Nix seed result link changed"));
            };
            name.clone()
        };
        let volumes = child(spec, "volumes")?;
        let Some(Value::Map(vol)) = volumes.get(&text(&result_vol)) else {
            return Err(Denial::new(409, "shared Nix seed missing result volume"));
        };
        if vol.get(&text("size_bytes")) != Some(&Value::Integer(self.cfg.result_bytes.into())) {
            return Err(Denial::new(409, "shared Nix seed result size changed"));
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
        if !valid_vm_id(&vm) || vm == self.cfg.owner {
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

    /// Connect the coordinator to the supervisor of a VM in the managed
    /// namespace. Pasiv binds the stream to that VM, so relay it unchanged
    /// until the coordinator sends `"detach"`. Weirwall doesn't report that a
    /// client has disconnected.
    async fn attach(&self, vm: &str) -> Result<()> {
        if !valid_vm_id(vm) {
            return Err(Denial::new(400, "invalid VM"));
        }
        let supervisor = self.request("attach", fields([("vm", text(vm))]));
        loop {
            match select(pin!(self.ctx.recv()), pin!(supervisor.recv())).await {
                Either::Left((data, _)) if is_detach(&data) => return Ok(()),
                Either::Left((data, _)) => supervisor.send(data),
                Either::Right((result, _)) => match result? {
                    Some(data) => self.ctx.respond(data),
                    None => return Ok(()),
                },
            }
        }
    }

    async fn kill_and_wait(&self, vm: &str) -> Result<Fields> {
        self.call("kill", fields([("vm", text(vm))])).await?;
        let conn = self.request(
            "get",
            fields([
                ("kind", text("vm")),
                ("id", text(vm)),
                ("watch", Value::Bool(true)),
            ]),
        );
        loop {
            let mut event = reply(&conn).await?;
            if event.get(&text("deleted")) == Some(&Value::Bool(true)) {
                return Err(Denial::new(409, "builder disappeared before cleanup"));
            }
            if child(&mut event, "status")?.get(&text("state")) == Some(&text("stopped")) {
                return Ok(event);
            }
        }
    }

    async fn stop_vm(&self, vm: &str) -> Result<Fields> {
        let info = self
            .call("get", fields([("kind", text("vm")), ("id", text(vm))]))
            .await?;
        let mut info = info;
        if child(&mut info, "status")?.get(&text("state")) == Some(&text("stopped")) {
            return Ok(info);
        }
        self.kill_and_wait(vm).await
    }

    async fn destroy(&self, vm: &str) -> Result<()> {
        if !valid_vm_id(vm) || vm == self.cfg.owner {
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
            self.kill_and_wait(vm).await?;
        }
        self.call("delete", args).await?;
        Ok(())
    }

    /// Stop the builder if needed and put it into the given mode.
    async fn is_checkpointed_builder(
        &self,
        vm: &str,
        volume: &str,
        granted: bool,
        desired: Mode,
    ) -> Result<bool> {
        if !granted || !valid_vm_id(vm) || vm == self.cfg.owner {
            return Ok(false);
        }
        let conn = self.request("get", fields([("kind", text("vm")), ("id", text(vm))]));
        let bytes = conn.recv().await?.ok_or_else(malformed)?;
        let mut info: Fields = from_slice(&bytes).map_err(|_| malformed())?;
        if info.contains_key(&text("error")) {
            return Ok(false);
        }
        if child(&mut info, "status")?.get(&text("state")) != Some(&text("stopped")) {
            info = self.kill_and_wait(vm).await?;
        }
        let status = child(&mut info, "status")?;
        let has_full = matches!(
            status.get(&text("checkpoints")),
            Some(Value::Array(list)) if list.iter().any(|c| matches!(c, Value::Map(m) if m.get(&text("kind")) == Some(&text("full"))))
        );
        let spec = child(&mut info, "spec")?;
        let uplink = spec.get(&text("uplink"));
        let expected_store = Value::Map(fields([
            ("vm", text(&self.cfg.owner)),
            ("volume", text("store")),
        ]));
        let expected_result = Value::Map(fields([
            ("vm", text(&self.cfg.owner)),
            ("volume", text(volume)),
        ]));
        let links_ok = matches!(
            spec.get(&text("pmem_links")),
            Some(Value::Map(links))
                if links.get(&text("0")) == Some(&expected_store)
                    && links.get(&text("1")) == Some(&expected_result)
        );
        let configured = (uplink == Some(&text("none")) || uplink == Some(&text("outbound")))
            && spec.get(&text("memory_mib")) == Some(&Value::Integer(0))
            && spec.get(&text("pmems")) == Some(&Value::Integer(2))
            && links_ok;
        if !(has_full && configured) {
            return Ok(false);
        }
        if !desired.is_set(spec) {
            self.set_mode(vm, desired).await?;
        }
        Ok(true)
    }

    async fn provision_builder(&self, seed: &str, volume: &str, size: u64) -> Result<String> {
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
                // Rebind the seed's pre-attached uncheckpointed PMEM slot 1 to
                // this builder's per-slot result volume and remove the seed's
                // placeholder local volume. Restore at the seed's 256 MiB
                // layout and hotplug full host RAM on demand.
                spec.insert(text("memory_mib"), Value::Integer(0));
                spec.insert(text("pmems"), Value::Integer(2));
                Mode::Reset.apply(spec);
                let old_local = {
                    let links = map(spec
                        .entry(text("pmem_links"))
                        .or_insert_with(|| Value::Map(Fields::new())))?;
                    let previous = links.get(&text("1")).and_then(|v| match v {
                        Value::Map(m) if !m.contains_key(&text("vm")) => match m.get(&text("volume")) {
                            Some(Value::Text(name)) => Some(name.clone()),
                            _ => None,
                        },
                        _ => None,
                    });
                    links.insert(
                        text("1"),
                        Value::Map(fields([
                            ("vm", text(&self.cfg.owner)),
                            ("volume", text(volume)),
                        ])),
                    );
                    previous
                };
                if let Some(old_name) = old_local
                    && old_name != "root"
                    && let Some(Value::Map(volumes)) = spec.get_mut(&text("volumes"))
                {
                    volumes.remove(&text(&old_name));
                }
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

    async fn configure_pool(&self, Pool { pool, slots }: Pool) -> Result<()> {
        let prefix = pool_prefix(&pool, slots)?;
        let mut owner = self
            .call(
                "get",
                fields([("kind", text("vm")), ("id", text(&self.cfg.owner))]),
            )
            .await?;
        let spec = child(&mut owner, "spec")?;
        let (holders, retired) = slot_holders(spec, &prefix, slots, self.cfg.result_bytes)?;
        let mut actions = 0usize;
        if !retired.is_empty() {
            for vm in retired {
                if actions >= MAX_DESTROYS_PER_CALL {
                    self.ctx
                        .respond(to_vec(&fields([("done", Value::Bool(false))])).unwrap());
                    return Ok(());
                }
                self.destroy(&vm).await?;
                actions += 1;
            }
            self.ctx
                .respond(to_vec(&fields([("done", Value::Bool(false))])).unwrap());
            return Ok(());
        }

        // Check seed readiness before mutating owner so pre-seed retries do
        // not churn owner's generation every 2s.
        let mut seed = None;
        if (0..slots).any(|i| !holders.contains_key(&i)) {
            seed = Some(self.shared_seed().await?);
        }
        let needs_detach = !retired_link_keys(spec, &prefix, slots, self.cfg.result_bytes).is_empty();
        if needs_detach {
            self.edit(&self.cfg.owner, |spec| {
                detach_retired_links(spec, &prefix, slots, self.cfg.result_bytes)
            })
            .await?;
        }
        if needs_resize(spec, &prefix, slots, self.cfg.result_bytes)? {
            self.edit(&self.cfg.owner, |spec| {
                resize_pool(spec, &prefix, slots, self.cfg.result_bytes)
            })
            .await?;
        }

        let mut active = Vec::with_capacity(slots as usize);
        let mut provisioned = 0usize;
        for i in 0..slots {
            let volume = format!("{prefix}{i}");
            let existing = holders.get(&i).map(String::as_str).unwrap_or("");
            if !existing.is_empty()
                && self
                    .is_checkpointed_builder(existing, &volume, true, Mode::Reset)
                    .await?
            {
                active.push(Value::Text(existing.to_owned()));
            } else {
                if provisioned >= MAX_PROVISIONS_PER_CALL {
                    self.ctx
                        .respond(to_vec(&fields([("done", Value::Bool(false))])).unwrap());
                    return Ok(());
                }
                if !existing.is_empty() {
                    self.destroy(existing).await?;
                }
                let seed_id = match seed.as_deref() {
                    Some(s) => s,
                    None => seed.insert(self.shared_seed().await?),
                };
                let vm = self
                    .provision_builder(seed_id, &volume, self.cfg.result_bytes)
                    .await?;
                provisioned += 1;
                active.push(Value::Text(vm));
            }
        }
        let devices = self.result_devices(slots).await?;
        self.ctx.respond(
            to_vec(&fields([
                ("done", Value::Bool(true)),
                ("owner", text(&self.cfg.owner)),
                ("vms", Value::Array(active)),
                ("devices", Value::Array(devices)),
            ]))
            .unwrap(),
        );
        Ok(())
    }

    // The coordinator can ask while Pasiv is still recording the owner's boot.
    async fn result_devices(&self, slots: u32) -> Result<Vec<Value>> {
        let watch = self.request(
            "get",
            fields([
                ("kind", text("vm")),
                ("id", text(&self.cfg.owner)),
                ("watch", Value::Bool(true)),
            ]),
        );
        loop {
            if let Some(devices) = attached_devices(&mut reply(&watch).await?, slots)? {
                return Ok(devices);
            }
        }
    }

    async fn clone_range(
        &self,
        source: &str,
        dest: &str,
        source_offset: u64,
        offset: u64,
        length: u64,
    ) -> Result<()> {
        let local = |name| Value::Map(fields([("volume", text(name))]));
        self.call(
            "clone_range",
            fields([
                ("vm", text(&self.cfg.owner)),
                ("source", local(source)),
                ("destination", local(dest)),
                ("source_offset", Value::Integer(source_offset.into())),
                ("destination_offset", Value::Integer(offset.into())),
                ("length", Value::Integer(length.into())),
            ]),
        )
        .await?;
        Ok(())
    }

    async fn wait_stopped(&self, vm: &str) -> Result<()> {
        let conn = self.request(
            "get",
            fields([
                ("kind", text("vm")),
                ("id", text(vm)),
                ("watch", Value::Bool(true)),
            ]),
        );
        loop {
            let mut event = reply(&conn).await?;
            if event.get(&text("deleted")) == Some(&Value::Bool(true)) {
                return Err(Denial::new(409, "builder disappeared during execution"));
            }
            if child(&mut event, "status")?.get(&text("state")) == Some(&text("stopped")) {
                return Ok(());
            }
        }
    }

    async fn set_mode(&self, vm: &str, mode: Mode) -> Result<()> {
        self.edit(vm, |spec| {
            mode.apply(spec);
            Ok(())
        })
        .await
    }

    /// Report a failed run once the builder is ready for the next one.
    async fn release_builder(&self, vm: &str, error: &str) -> Result<()> {
        self.stop_vm(vm).await?;
        self.set_mode(vm, Mode::Reset).await?;
        self.respond_released(error);
        Ok(())
    }

    fn respond_released(&self, error: &str) {
        self.ctx.respond(
            to_vec(&fields([
                ("released", Value::Bool(true)),
                ("error", text(error)),
            ]))
            .unwrap(),
        );
    }

    /// Restore a builder for one job that needs its own network setup. The
    /// coordinator resets the builders of other jobs through `attach`.
    async fn run_builder(
        &self,
        Start {
            pool,
            slot,
            vm,
            preboot,
            network,
        }: Start,
    ) -> Result<()> {
        let prefix = pool_prefix(&pool, slot.checked_add(1).ok_or_else(malformed)?)?;
        let volume = format!("{prefix}{slot}");
        let mut owner = self
            .call(
                "get",
                fields([("kind", text("vm")), ("id", text(&self.cfg.owner))]),
            )
            .await?;
        let granted = child(child(&mut owner, "spec")?, "volumes")
            .and_then(|v| child(v, &volume))
            .and_then(|v| child(v, "share"))
            .is_ok_and(|share| share.get(&text(&vm)) == Some(&text("rw")));
        if let Err(e) = validate_preboot(&preboot) {
            self.respond_released(&e.message);
            return Ok(());
        }
        let mode = if network { Mode::Outbound } else { Mode::Offline };
        if !self
            .is_checkpointed_builder(&vm, &volume, granted, mode)
            .await?
        {
            self.respond_released("builder VM is not ready for this slot");
            return Ok(());
        }
        if let Err(e) = self
            .call(
                "restore",
                fields([
                    ("vm", text(&vm)),
                    ("reseed", Value::Bool(true)),
                    ("data", text(&format!("run {preboot}"))),
                ]),
            )
            .await
        {
            return self.release_builder(&vm, &e.message).await;
        }
        self.ctx
            .respond(to_vec(&fields([("restored", Value::Bool(true))])).unwrap());

        if let Err(e) = self.wait_stopped(&vm).await {
            return self.release_builder(&vm, &e.message).await;
        }
        self.set_mode(&vm, Mode::Reset).await?;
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
        validate_clone(finish.source_offset, offset, length, self.cfg.result_bytes)?;
        self.clone_range(&volume, "store", finish.source_offset, offset, length)
            .await?;
        self.ctx
            .respond(to_vec(&fields([("done", Value::Bool(true))])).unwrap());
        Ok(())
    }

}

// PCI addresses of the owner's result PMEMs in slot order, or None while any
// of them is still attaching.
fn attached_devices(owner: &mut Fields, slots: u32) -> Result<Option<Vec<Value>>> {
    if owner.get(&text("deleted")) == Some(&Value::Bool(true)) {
        return Err(Denial::new(409, "Nix store VM was deleted"));
    }
    let links = child(child(owner, "status")?, "pmem_links")?;
    let mut devices = Vec::with_capacity(slots as usize);
    for slot in 1..=slots {
        let Some(link) = links.get_mut(&text(&slot.to_string())) else {
            return Ok(None);
        };
        let link = map(link)?;
        if link.get(&text("state")) != Some(&text("attached")) {
            return Ok(None);
        }
        let Some(pci @ Value::Text(_)) = link.get(&text("pci")) else {
            return Err(Denial::new(502, "result PMEM has no PCI address"));
        };
        devices.push(pci.clone());
    }
    Ok(Some(devices))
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

fn slot_holders(
    spec: &Fields,
    prefix: &str,
    slots: u32,
    base_size: u64,
) -> Result<(BTreeMap<u32, String>, Vec<String>)> {
    let mut holders = BTreeMap::new();
    let mut retired = Vec::new();
    let Some(Value::Map(volumes)) = spec.get(&text("volumes")) else {
        return Err(malformed());
    };
    for (name, value) in volumes {
        let Value::Text(name) = name else { continue };
        let Some(suffix) = name.strip_prefix(prefix) else {
            continue;
        };
        if suffix == "zero" {
            continue;
        }
        let Ok(slot) = suffix.parse::<u32>() else {
            continue;
        };
        let Value::Map(volume) = value else {
            return Err(malformed());
        };
        let wrong_size = volume.get(&text("size_bytes")) != Some(&Value::Integer(base_size.into()));
        let Some(Value::Map(share)) = volume.get(&text("share")) else {
            continue;
        };
        for (vm, access) in share {
            let (Value::Text(vm), Value::Text(access)) = (vm, access) else {
                return Err(malformed());
            };
            if access != "rw" {
                continue;
            }
            if slot >= slots || wrong_size {
                retired.push(vm.clone());
            } else if holders.insert(slot, vm.clone()).is_some() {
                return Err(Denial::new(409, "multiple workers hold one result slot"));
            }
        }
    }
    Ok((holders, retired))
}

fn retired_link_keys(spec: &Fields, prefix: &str, slots: u32, base_size: u64) -> Vec<Value> {
    let Some(Value::Map(links)) = spec.get(&text("pmem_links")) else {
        return Vec::new();
    };
    let volumes = match spec.get(&text("volumes")) {
        Some(Value::Map(m)) => Some(m),
        _ => None,
    };
    let mut drop_keys = Vec::new();
    for (slot_key, target) in links {
        let Value::Text(k) = slot_key else { continue };
        let Ok(idx) = k.parse::<u32>() else { continue };
        if idx == 0 {
            continue;
        }
        let Value::Map(m) = target else { continue };
        if let Some(Value::Text(vol)) = m.get(&text("volume"))
            && let Some(suffix) = vol.strip_prefix(prefix)
        {
            let wrong_size = volumes
                .and_then(|vols| vols.get(&text(vol)))
                .and_then(|v| match v {
                    Value::Map(m) => Some(m.get(&text("size_bytes")) != Some(&Value::Integer(base_size.into()))),
                    _ => None,
                })
                .unwrap_or(false);
            if suffix == "zero" || suffix.parse::<u32>().is_ok_and(|n| n >= slots) || wrong_size {
                drop_keys.push(slot_key.clone());
            }
        }
    }
    drop_keys
}

fn detach_retired_links(spec: &mut Fields, prefix: &str, slots: u32, base_size: u64) -> Result<()> {
    let drop_keys = retired_link_keys(spec, prefix, slots, base_size);
    if drop_keys.is_empty() {
        return Ok(());
    }
    let Some(Value::Map(links)) = spec.get_mut(&text("pmem_links")) else {
        return Ok(());
    };
    for k in drop_keys {
        links.remove(&k);
    }
    Ok(())
}

fn volume_is_idle(volume: &mut Fields) -> Result<()> {
    if volume.contains_key(&text("share")) && !child(volume, "share")?.is_empty() {
        return Err(Denial::new(409, "builder result volume busy"));
    }
    Ok(())
}

fn idle_volume(volume: &mut Fields, size: u64) -> Result<()> {
    if volume.get(&text("size_bytes")) != Some(&Value::Integer(size.into())) {
        return Err(Denial::new(409, "builder result volume busy or wrong size"));
    }
    volume_is_idle(volume)
}

fn needs_resize(spec: &Fields, prefix: &str, slots: u32, base_size: u64) -> Result<bool> {
    let pmems = match spec.get(&text("pmems")) {
        Some(Value::Integer(n)) if *n >= 0 => *n as u32,
        _ => 1,
    };
    if pmems <= slots {
        return Ok(true);
    }
    let Some(Value::Map(volumes)) = spec.get(&text("volumes")) else {
        return Err(malformed());
    };
    for name in volumes.keys() {
        let Value::Text(key) = name else {
            return Err(malformed());
        };
        let Some(suffix) = key.strip_prefix(prefix) else {
            continue;
        };
        if suffix == "zero" {
            return Ok(true);
        }
        let idx = suffix.parse::<u32>().map_err(|_| malformed())?;
        if idx >= slots {
            return Ok(true);
        }
    }
    let links = match spec.get(&text("pmem_links")) {
        Some(Value::Map(m)) => Some(m),
        _ => None,
    };
    for i in 0..slots {
        let vol_name = format!("{prefix}{i}");
        let Some(Value::Map(vol)) = volumes.get(&text(&vol_name)) else {
            return Ok(true);
        };
        if vol.get(&text("size_bytes")) != Some(&Value::Integer(base_size.into())) {
            return Ok(true);
        }
        let expected_link = Value::Map(fields([("volume", text(&vol_name))]));
        if links.and_then(|m| m.get(&text(&(i + 1).to_string()))) != Some(&expected_link) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn resize_pool(spec: &mut Fields, prefix: &str, slots: u32, base_size: u64) -> Result<()> {
    let pmems = match spec.get(&text("pmems")) {
        Some(Value::Integer(n)) if *n >= 0 => *n as u32,
        _ => 1,
    };
    if pmems <= slots {
        spec.insert(text("pmems"), Value::Integer((slots + 1).into()));
    }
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
        let vol = map(volume)?;
        let wrong_size = vol.get(&text("size_bytes")) != Some(&Value::Integer(base_size.into()));
        if idx >= slots || wrong_size {
            volume_is_idle(vol)?;
            retire.push(name.clone());
        }
    }
    for key in retire {
        volumes.remove(&key);
    }
    for i in 0..slots {
        let name = format!("{prefix}{i}");
        volumes.entry(text(&name)).or_insert_with(|| {
            Value::Map(fields([("size_bytes", Value::Integer(base_size.into()))]))
        });
    }
    let links = map(spec
        .entry(text("pmem_links"))
        .or_insert_with(|| Value::Map(Fields::new())))?;
    for i in 0..slots {
        let key = text(&(i + 1).to_string());
        let target = Value::Map(fields([("volume", text(&format!("{prefix}{i}")))]));
        links.insert(key, target);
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

fn validate_clone(source_offset: u64, offset: u64, length: u64, max: u64) -> Result<()> {
    if length < 2 * PAGE
        || length > max
        || !length.is_multiple_of(PAGE)
        || !source_offset.is_multiple_of(PAGE)
        || source_offset.checked_add(length).is_none_or(|end| end > max)
        || offset < 2 * PAGE
        || !offset.is_multiple_of(PAGE)
        || offset.checked_add(length).is_none()
    {
        return Err(Denial::new(400, "invalid clone range"));
    }
    Ok(())
}

fn validate_preboot(preboot: &str) -> Result<()> {
    if preboot.is_empty()
        || preboot.len() > 512
        || !preboot.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(Denial::new(400, "invalid preboot descriptor"));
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
    if let Ok(Attach { attach }) = from_slice::<Attach>(&input) {
        return Pasiv { ctx, cfg }.attach(&attach).await;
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
    fn only_the_detach_item_ends_a_session() {
        assert!(is_detach(&to_vec(&text("detach")).unwrap()));
        let command = fields([("id", Value::Integer(1)), ("op", text("detach"))]);
        assert!(!is_detach(&to_vec(&command).unwrap()));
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
    fn resize_attaches_uniform_sized_result_pmems_and_retires_cleanly() {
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
            Some(&Value::Integer(base.into()))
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

        grant_builder(&mut spec, "a", "result-1", base).unwrap();
        assert!(grant_builder(&mut spec, "b", "result-1", base).is_err());
        assert!(resize_pool(&mut spec, "result-", 1, base).is_err());

        // Copying a shared seed already carries an "ro" store grant for the VM.
        child(child(&mut spec, "volumes").unwrap(), "result-1")
            .unwrap()
            .remove(&text("share"));
        grant_builder(&mut spec, "a", "result-1", base).unwrap();
        child(child(&mut spec, "volumes").unwrap(), "result-1")
            .unwrap()
            .remove(&text("share"));
        child(child(&mut spec, "volumes").unwrap(), "store")
            .and_then(|v| child(v, "share"))
            .unwrap()
            .insert(text("a"), text("rw"));
        assert!(grant_builder(&mut spec, "a", "result-1", base).is_err());

        // Simulate VM deletion clearing grants, then detach & retire slot 1.
        for volume in child(&mut spec, "volumes").unwrap().values_mut() {
            if let Ok(share) = child(map(volume).unwrap(), "share") {
                share.remove(&text("a"));
            }
        }
        assert!(!retired_link_keys(&spec, "result-", 1, base).is_empty());
        detach_retired_links(&mut spec, "result-", 1, base).unwrap();
        assert!(retired_link_keys(&spec, "result-", 1, base).is_empty());
        resize_pool(&mut spec, "result-", 1, base).unwrap();
        assert!(!needs_resize(&spec, "result-", 1, base).unwrap());
        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(vols.len(), 2);
        assert!(vols.contains_key(&text("result-0")));
        assert!(!vols.contains_key(&text("result-1")));

        // Upgrading to a larger uniform result size detaches and replaces old volumes.
        let bigger = 256 << 20;
        assert!(!retired_link_keys(&spec, "result-", 1, bigger).is_empty());
        detach_retired_links(&mut spec, "result-", 1, bigger).unwrap();
        assert!(needs_resize(&spec, "result-", 1, bigger).unwrap());
        resize_pool(&mut spec, "result-", 1, bigger).unwrap();
        assert!(!needs_resize(&spec, "result-", 1, bigger).unwrap());
        assert_eq!(
            child(child(&mut spec, "volumes").unwrap(), "result-0")
                .unwrap()
                .get(&text("size_bytes")),
            Some(&Value::Integer(bigger.into()))
        );

        // Upgrading an owner VM with pmems <= slots raises pmems and links slots.
        let mut small_owner = fields([
            ("pmems", Value::Integer(1)),
            (
                "volumes",
                Value::Map(fields([("store", Value::Map(store))])),
            ),
            (
                "pmem_links",
                Value::Map(fields([("0", Value::Map(fields([("volume", text("store"))])))])),
            ),
        ]);
        assert!(needs_resize(&small_owner, "result-", 2, base).unwrap());
        resize_pool(&mut small_owner, "result-", 2, base).unwrap();
        assert_eq!(small_owner.get(&text("pmems")), Some(&Value::Integer(3)));
        assert!(!needs_resize(&small_owner, "result-", 2, base).unwrap());
    }

    #[test]
    fn slot_holders_tracks_active_and_retired_and_rejects_duplicate_rw() {
        let base = 256 << 20;
        let volumes = fields([
            (
                "result-0",
                Value::Map(fields([
                    ("size_bytes", Value::Integer(base.into())),
                    (
                        "share",
                        Value::Map(fields([("vm0", text("rw")), ("reader", text("ro"))])),
                    ),
                ])),
            ),
            (
                "result-1",
                Value::Map(fields([
                    ("size_bytes", Value::Integer((16 << 20).into())),
                    ("share", Value::Map(fields([("stalevm", text("rw"))]))),
                ])),
            ),
            (
                "result-2",
                Value::Map(fields([
                    ("size_bytes", Value::Integer(base.into())),
                    ("share", Value::Map(fields([("oldvm", text("rw"))]))),
                ])),
            ),
        ]);
        let mut spec = fields([("volumes", Value::Map(volumes))]);
        let (active, mut retired) = slot_holders(&spec, "result-", 2, base).unwrap();
        retired.sort();
        assert_eq!(active.get(&0).map(String::as_str), Some("vm0"));
        assert!(!active.contains_key(&1));
        assert_eq!(retired, vec!["oldvm", "stalevm"]);

        child(child(&mut spec, "volumes").unwrap(), "result-0")
            .and_then(|v| child(v, "share"))
            .unwrap()
            .insert(text("vm1"), text("rw"));
        assert!(slot_holders(&spec, "result-", 2, base).is_err());
    }

    #[test]
    fn result_devices_follow_slot_order_once_attached() {
        let link = |state, pci| {
            Value::Map(fields([("state", text(state)), ("pci", pci)]))
        };
        let owner = |second| {
            let links = fields([
                ("0", link("attached", text("0000:00:09.0"))),
                ("1", link("attached", text("0000:00:07.0"))),
                ("2", second),
            ]);
            fields([("status", Value::Map(fields([("pmem_links", Value::Map(links))])))])
        };
        assert_eq!(
            attached_devices(&mut owner(link("attached", text("0000:00:06.0"))), 2).unwrap(),
            Some(vec![text("0000:00:07.0"), text("0000:00:06.0")])
        );
        assert_eq!(attached_devices(&mut owner(link("attaching", Value::Null)), 2).unwrap(), None);
        assert_eq!(
            attached_devices(&mut owner(link("attached", text("0000:00:06.0"))), 3).unwrap(),
            None
        );
        // An attached device never gains an address later.
        assert!(attached_devices(&mut owner(link("attached", Value::Null)), 2).is_err());
        assert!(attached_devices(&mut fields([("deleted", Value::Bool(true))]), 1).is_err());
    }

    #[test]
    fn reject_invalid_clone_ranges() {
        let max = 16 << 20;
        assert!(validate_clone(0, 8192, 8192, max).is_ok());
        assert!(validate_clone(4096, 8192, max - 4096, max).is_ok());
        for (src, off, len) in [
            (1, 8192, 8192),
            (max, 8192, 8192),
            (4096, 8192, max),
            (0, 4096, 8192),
            (0, 8192, 4096),
            (0, 8192, 8193),
            (0, 8192, max + 4096),
            (0, u64::MAX - 4096, 8192),
        ] {
            assert!(validate_clone(src, off, len, max).is_err());
        }
    }

    #[test]
    fn reject_invalid_preboot() {
        assert!(validate_preboot("0 4096 4096 8192 16384 /nix/store/abc 0123").is_ok());
        assert!(validate_preboot("").is_err());
        assert!(validate_preboot("bad\nline").is_err());
        assert!(validate_preboot(&"a".repeat(513)).is_err());
    }

    #[test]
    fn builder_modes_replace_each_other() {
        let mut spec = fields([("uplink", text("none")), ("reset", Value::Null)]);
        assert!(Mode::Offline.is_set(&spec) && !Mode::Reset.is_set(&spec));
        for mode in [Mode::Reset, Mode::Outbound, Mode::Offline] {
            mode.apply(&mut spec);
            assert!(mode.is_set(&spec));
            assert_eq!(spec.contains_key(&text("reset")), matches!(mode, Mode::Reset));
        }
    }

    #[test]
    fn start_request_network_defaults_false() {
        let base = to_vec(&fields([
            ("pool", text("pool")),
            ("slot", Value::Integer(0)),
            ("vm", text("00001")),
            ("preboot", text("desc")),
        ]))
        .unwrap();
        assert!(!from_slice::<Start>(&base).unwrap().network);

        let with_net = to_vec(&fields([
            ("pool", text("pool")),
            ("slot", Value::Integer(0)),
            ("vm", text("00001")),
            ("preboot", text("desc")),
            ("network", Value::Bool(true)),
        ]))
        .unwrap();
        assert!(from_slice::<Start>(&with_net).unwrap().network);
    }
}
