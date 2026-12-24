//! One operation per stream. Only a trusted coordinator can choose the
//! destination offset. The builder never receives a Weirwall credential.
use serde::Deserialize;
use std::collections::BTreeMap;
use weirwall_weir::{Bytes, Connection, Context, Denial, Value, from_slice, to_vec};

const PAGE: u64 = 4096;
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    pool: String,
    slot: u32,
    preboot: Option<String>,
    job: Option<String>,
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
struct Destination {
    offset: u64,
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

struct Pasiv<'a> {
    ctx: &'a Context,
    cfg: Config,
}

impl Pasiv<'_> {
    fn request(&self, op: &str, mut args: Fields) -> Connection<'_> {
        args.insert(text("namespace"), text(&self.cfg.namespace));
        args.insert(text("version"), Value::Integer(1));
        args.insert(text("op"), text(op));
        let conn = self.ctx.open("pasiv");
        conn.send(to_vec(&args).unwrap());
        conn
    }

    async fn call(&self, op: &str, args: Fields) -> Result<Fields> {
        reply(&self.request(op, args)).await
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
        // Several builders can change the owner's grants concurrently. Reapply
        // just our change to a fresh spec on a generation conflict.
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
        if vm.is_empty()
            || vm.len() > 24
            || !vm
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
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

    // Only the coordinator synchronizes edits across independent Wasm
    // instances. Worker logs cannot issue these control frames.
    async fn lock_owner(&self) -> Result<()> {
        self.ctx
            .respond(to_vec(&fields([("lock", Value::Bool(true))])).unwrap());
        if !matches!(from_slice::<bool>(&self.ctx.recv().await), Ok(true)) {
            return Err(malformed());
        }
        Ok(())
    }

    fn unlock_owner(&self) {
        self.ctx
            .respond(to_vec(&fields([("unlock", Value::Bool(true))])).unwrap());
    }

    async fn destroy(&self, vm: &str, lock_owner: bool) -> Result<()> {
        let args = fields([("kind", text("vm")), ("id", text(vm))]);
        let mut info = self.call("get", args.clone()).await?;
        if child(&mut info, "status")?.get(&text("state")) != Some(&text("stopped")) {
            self.call("kill", fields([("vm", text(vm))])).await?;
            // Kill acknowledges the signal before the supervisor releases the volume.
            let mut watch = args.clone();
            watch.insert(text("watch"), Value::Bool(true));
            let conn = self.request("get", watch);
            loop {
                let mut event = reply(&conn).await?;
                if event.get(&text("deleted")) == Some(&Value::Bool(true)) {
                    return Err(Denial::new(409, "builder disappeared before cleanup"));
                }
                if child(&mut event, "status")?.get(&text("state")) == Some(&text("stopped")) {
                    break;
                }
            }
        }
        if lock_owner {
            self.lock_owner().await?;
        }
        self.call("delete", args).await?;
        Ok(())
    }

    async fn execute(
        &self,
        vm: &str,
        volume: &str,
        job: Option<String>,
        preboot: Option<String>,
    ) -> Result<u64> {
        let link = |name| {
            Value::Map(fields([
                ("vm", text(&self.cfg.owner)),
                ("volume", text(name)),
            ]))
        };
        self.edit(vm, |spec| {
            spec.insert(text("pmems"), Value::Integer(2));
            spec.insert(
                text("pmem_links"),
                Value::Map(fields([("0", link("store")), ("1", link(volume))])),
            );
            Ok(())
        })
        .await?;
        self.call(
            "start",
            fields([
                ("vm", text(vm)),
                (
                    if self.cfg.initrd_builder {
                        "initrd"
                    } else {
                        "exec"
                    },
                    Value::Bool(true),
                ),
            ]),
        )
        .await?;
        let mut waiting = job.is_none();
        let args = Value::Array(if let Some(descriptor) = preboot {
            vec![
                text("/bin/sh"),
                text("-ec"),
                text(include_str!("../../preboot.sh")),
                text("preboot"),
                text("worker"),
                Value::Text(descriptor),
                Value::Text(job.unwrap_or_default()),
            ]
        } else if self.cfg.initrd_builder {
            vec![
                text("/bin/sh"),
                text("-ec"),
                text(r#"mount -t ext4 /dev/vda /mnt; exec /mnt/bin/pasiv-nix-boot builder "$1""#),
                text("sh"),
                Value::Text(job.unwrap_or_default()),
            ]
        } else {
            vec![
                text("/usr/local/bin/pasiv-nix-builder"),
                Value::Text(job.ok_or_else(malformed)?),
            ]
        });
        let conn = self.request(
            "vsock",
            fields([("vm", text(vm)), ("port", Value::Integer(1025))]),
        );
        let run = fields([("args", args), ("tty", Value::Bool(false))]);
        conn.send(to_vec(&fields([("Run", Value::Map(run))])).unwrap());
        if !waiting {
            conn.send(to_vec(&"Eof").unwrap());
        }
        let mut output = Vec::new();
        loop {
            let mut frame = reply(&conn).await?;
            if let Some(Value::Integer(code)) = frame.remove(&text("Exit")) {
                if code != 0 {
                    return Err(Denial::new(
                        502,
                        format!("Pasiv worker exited with status {code}"),
                    ));
                }
                if waiting {
                    return Err(malformed());
                }
                return length(&output, self.cfg.result_bytes);
            } else if let Some(Value::Bytes(log)) = frame.remove(&text("Error")) {
                self.ctx
                    .respond(to_vec(&fields([("log", Value::Bytes(log))])).unwrap());
            } else if let Some(Value::Bytes(chunk)) = frame.remove(&text("Data")) {
                if waiting {
                    if chunk != b"!" {
                        return Err(malformed());
                    }
                    waiting = false;
                    self.ctx
                        .respond(to_vec(&fields([("ready", Value::Bool(true))])).unwrap());
                    let job: Option<String> =
                        from_slice(&self.ctx.recv().await).map_err(|_| malformed())?;
                    let Some(job) = job else {
                        return Err(Denial::new(409, "unused standby builder"));
                    };
                    validate_job(&job)?;
                    let mut data = job.into_bytes();
                    data.push(b'\n');
                    conn.send(to_vec(&fields([("Data", Value::Bytes(data))])).unwrap());
                    conn.send(to_vec(&"Eof").unwrap());
                } else if output.len() + chunk.len() <= 128 {
                    output.extend(chunk);
                } else {
                    return Err(malformed());
                }
            } else {
                return Err(malformed());
            }
        }
    }

    async fn publish(&self, volume: &str, length: u64) -> Result<()> {
        self.ctx
            .respond(to_vec(&fields([("length", Value::Integer(length.into()))])).unwrap());
        let offset = destination(&self.ctx.recv().await, length)?;
        self.clone_range(volume, "store", offset, length).await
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

    async fn build(
        &self,
        Start {
            job,
            preboot,
            pool,
            slot,
        }: Start,
    ) -> Result<()> {
        let prefix = pool_prefix(&pool, slot.checked_add(1).ok_or_else(malformed)?)?;
        let volume = format!("{prefix}{slot}");
        // A worker can dirty arbitrary offsets, even on failure. Replace the
        // entire slot with holes from a private sparse volume before granting it.
        self.clone_range(&format!("{prefix}zero"), &volume, 0, self.cfg.result_bytes)
            .await?;
        let mut copy = if let Some(template) = &self.cfg.template {
            self.call("copy", fields([("vm", text(template))])).await?
        } else {
            if preboot.is_none() || !self.cfg.initrd_builder {
                return Err(malformed());
            }
            let spec = fields([
                ("mode", text("linux")),
                ("init_args", Value::Array(vec![text("container")])),
                ("uplink", text("outbound")),
                (
                    "volumes",
                    Value::Map(fields([("root", Value::Map(Fields::new()))])),
                ),
                ("disk", Value::Map(fields([("volume", text("root"))]))),
            ]);
            self.call(
                "create",
                fields([("kind", text("vm")), ("spec", Value::Map(spec))]),
            )
            .await?
        };
        let Some(Value::Text(vm)) = copy.remove(&text("vm")) else {
            return Err(malformed());
        };
        let owner = &self.cfg.owner;
        self.lock_owner().await?;
        let grant = match self
            .submit_edit(owner, |spec| {
                grant_builder(spec, &vm, &volume, self.cfg.result_bytes)
            })
            .await
        {
            Ok(grant) => grant,
            Err(e) => {
                self.destroy(&vm, false).await?;
                return Err(e);
            }
        };
        // Once accepted, even a failed reconciliation needs grant cleanup.
        let result = async {
            let applied = self.wait_applied(owner, grant).await;
            self.unlock_owner();
            applied?;
            self.execute(&vm, &volume, job, preboot).await
        }
        .await;
        // Pasiv deletes the stopped VM and revokes all its shares in
        // one transaction. Never edit a share by that reusable ID again.
        self.destroy(&vm, true).await?;
        self.unlock_owner();
        match result {
            Ok(n) => self.publish(&volume, n).await?,
            Err(e) => {
                // Execution failed, but deletion is confirmed and no clone
                // started. A transport or publication error stays quarantined.
                self.ctx.respond(
                    to_vec(&fields([
                        ("released", Value::Bool(true)),
                        ("error", text(&e.message)),
                    ]))
                    .unwrap(),
                );
                return Ok(());
            }
        }
        self.ctx
            .respond(to_vec(&fields([("done", Value::Bool(true))])).unwrap());
        Ok(())
    }
}

fn pool_prefix(pool: &str, slots: u32) -> Result<String> {
    if pool.len() != 26
        || !pool.bytes().all(|b| b.is_ascii_alphanumeric())
        || !(1..=2048).contains(&slots)
    {
        return Err(Denial::new(400, "invalid result pool"));
    }
    Ok(format!("result-{pool}-"))
}

fn idle_volume(volume: &mut Fields, size: u64) -> Result<()> {
    if volume.get(&text("size_bytes")) != Some(&Value::Integer(size.into()))
        || (volume.contains_key(&text("share")) && !child(volume, "share")?.is_empty())
    {
        return Err(Denial::new(409, "builder result volume busy or wrong size"));
    }
    Ok(())
}

fn resize_pool(spec: &mut Fields, prefix: &str, slots: u32, size: u64) -> Result<()> {
    let volumes = child(spec, "volumes")?;
    let mut retire = Vec::new();
    for (name, volume) in volumes.iter_mut() {
        let Value::Text(key) = name else {
            return Err(malformed());
        };
        let Some(suffix) = key.strip_prefix(prefix) else {
            continue;
        };
        idle_volume(map(volume)?, size)?;
        if suffix != "zero" && suffix.parse::<u32>().map_err(|_| malformed())? >= slots {
            retire.push(name.clone());
        }
    }
    for key in retire {
        volumes.remove(&key);
    }
    for suffix in (0..slots).map(|i| i.to_string()).chain(["zero".to_owned()]) {
        volumes
            .entry(text(&format!("{prefix}{suffix}")))
            .or_insert_with(|| Value::Map(fields([("size_bytes", Value::Integer(size.into()))])));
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
    if share.contains_key(&text(vm)) {
        return Err(Denial::new(409, "duplicate builder grant"));
    }
    share.insert(text(vm), text("ro"));
    Ok(())
}

fn length(bytes: &[u8], max: u64) -> Result<u64> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|n| (2 * PAGE..=max).contains(n) && n.is_multiple_of(PAGE))
        .ok_or_else(|| Denial::new(502, "invalid worker result length"))
}

fn destination(bytes: &[u8], length: u64) -> Result<u64> {
    let err = || Denial::new(400, "invalid store reservation");
    let Destination { offset } = from_slice(bytes).map_err(|_| err())?;
    if offset < 2 * PAGE || !offset.is_multiple_of(PAGE) || offset.checked_add(length).is_none() {
        return Err(err());
    }
    Ok(offset)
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
    if let Ok(Pool { pool, slots }) = from_slice::<Pool>(&input) {
        let prefix = pool_prefix(&pool, slots)?;
        let pasiv = Pasiv { ctx, cfg };
        pasiv
            .edit(&pasiv.cfg.owner, |spec| {
                resize_pool(spec, &prefix, slots, pasiv.cfg.result_bytes)
            })
            .await?;
        ctx.respond(to_vec(&fields([("done", Value::Bool(true))])).unwrap());
        return Ok(());
    }
    let err = || Denial::new(400, "expected a base64 job");
    let start: Start = from_slice(&input).map_err(|_| err())?;
    if let Some(job) = &start.job {
        validate_job(job)?;
    } else if start.preboot.is_none() || !cfg.initrd_builder {
        return Err(err());
    }
    Pasiv { ctx, cfg }.build(start).await
}

fn validate_job(job: &str) -> Result<()> {
    if job.is_empty()
        || job.len() > 128 * 1024
        || !job
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err(Denial::new(400, "expected a base64 job"));
    }
    Ok(())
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
    fn only_release_the_current_builders_grants() {
        let clients = fields([("client", text("ro"))]);
        let store = fields([("id", text("store-id")), ("share", Value::Map(clients))]);
        let volumes = fields([("store", Value::Map(store.clone()))]);
        let mut spec = fields([("volumes", Value::Map(volumes))]);
        let size = 1 << 30;

        resize_pool(&mut spec, "result-", 2, size).unwrap();
        grant_builder(&mut spec, "a", "result-1", size).unwrap();
        assert!(grant_builder(&mut spec, "b", "result-1", size).is_err());
        assert!(resize_pool(&mut spec, "result-", 1, size).is_err());

        // Model the catalog's atomic share removal on VM deletion. The
        // allocator can reuse "a" while the first result is being cloned.
        let deleted = |spec: &mut Fields| {
            for volume in child(spec, "volumes").unwrap().values_mut() {
                if let Ok(share) = child(map(volume).unwrap(), "share") {
                    share.remove(&text("a"));
                }
            }
        };
        deleted(&mut spec);
        grant_builder(&mut spec, "a", "result-0", size).unwrap();

        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(
            child(child(vols, "store").unwrap(), "share").unwrap(),
            &fields([("client", text("ro")), ("a", text("ro"))])
        );
        assert_eq!(
            child(child(vols, "result-0").unwrap(), "share").unwrap(),
            &fields([("a", text("rw"))])
        );
        deleted(&mut spec);
        resize_pool(&mut spec, "result-", 1, size).unwrap();
        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(vols.len(), 3);
        assert!(vols.contains_key(&text("result-zero")));
        assert!(!vols.contains_key(&text("result-1")));
        assert_eq!(vols[&text("store")], Value::Map(store));
    }

    #[test]
    fn reject_invalid_lengths_and_arbitrary_clone_requests() {
        assert_eq!(length(b"8192\n", 8192), Ok(8192));
        for n in ["4096", "8193", "16384", "-8192", "8192 0"] {
            assert!(length(n.as_bytes(), 12288).is_err());
        }
        let reserve = |offset: u64| {
            destination(
                &to_vec(&fields([("offset", Value::Integer(offset.into()))])).unwrap(),
                8192,
            )
        };
        assert_eq!(reserve(8192), Ok(8192));
        for offset in [0, PAGE, 8193, u64::MAX - PAGE + 1] {
            assert!(reserve(offset).is_err());
        }
        let extra = fields([
            ("offset", Value::Integer(8192)),
            ("destination", text("root")),
        ]);
        assert!(destination(&to_vec(&extra).unwrap(), 8192).is_err());
        let job = fields([("job", text("e30")), ("vm", text("owner"))]);
        assert!(from_slice::<Start>(&to_vec(&job).unwrap()).is_err());
    }
}
