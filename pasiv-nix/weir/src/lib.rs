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
    owner: String,
    template: String,
    result_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    job: String,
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
                result => return result.map(|_| ()),
            }
        }
        Err(Denial::new(409, "concurrent Pasiv volume updates"))
    }

    async fn destroy(&self, vm: &str) -> Result<()> {
        let args = fields([("kind", text("vm")), ("id", text(vm))]);
        let mut info = self.call("get", args.clone()).await?;
        if child(&mut info, "status")?.get(&text("state")) != Some(&text("stopped")) {
            self.call("kill", fields([("vm", text(vm))])).await?;
        }
        self.call("delete", args).await?;
        Ok(())
    }

    async fn execute(&self, vm: &str, volume: &str, job: String) -> Result<u64> {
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
            fields([("vm", text(vm)), ("exec", Value::Bool(true))]),
        )
        .await?;
        let args = Value::Array(vec![
            text("/usr/local/bin/pasiv-nix"),
            text("worker"),
            Value::Text(job),
        ]);
        let conn = self.request(
            "exec",
            fields([
                ("vm", text(vm)),
                ("main", Value::Bool(false)),
                ("args", args),
            ]),
        );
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
                return length(&output, self.cfg.result_bytes);
            } else if let Some(Value::Bytes(log)) = frame.remove(&text("Error")) {
                self.ctx
                    .respond(to_vec(&fields([("log", Value::Bytes(log))])).unwrap());
            } else if let Some(Value::Bytes(chunk)) = frame.remove(&text("Data"))
                && output.len() + chunk.len() <= 128
            {
                output.extend(chunk);
            } else {
                return Err(malformed());
            }
        }
    }

    async fn publish(&self, volume: &str, length: u64) -> Result<()> {
        self.ctx
            .respond(to_vec(&fields([("length", Value::Integer(length.into()))])).unwrap());
        let offset = destination(&self.ctx.recv().await, length)?;
        let local = |name| Value::Map(fields([("volume", text(name))]));
        self.call(
            "clone_range",
            fields([
                ("vm", text(&self.cfg.owner)),
                ("source", local(volume)),
                ("destination", local("store")),
                ("source_offset", Value::Integer(0)),
                ("destination_offset", Value::Integer(offset.into())),
                ("length", Value::Integer(length.into())),
            ]),
        )
        .await?;
        Ok(())
    }

    async fn build(&self, job: String) -> Result<()> {
        let mut copy = self
            .call("copy", fields([("vm", text(&self.cfg.template))]))
            .await?;
        let Some(Value::Text(vm)) = copy.remove(&text("vm")) else {
            return Err(malformed());
        };
        let volume = format!("result-{vm}");
        let update = |action| {
            self.edit(&self.cfg.owner, {
                let vm = &vm;
                let volume = &volume;
                move |spec| grants(spec, vm, volume, self.cfg.result_bytes, action)
            })
        };
        if let Err(e) = update(Action::Grant).await {
            self.destroy(&vm).await?;
            return Err(e);
        }
        let result = self.execute(&vm, &volume, job).await;
        // Never clone a volume with a live writer. Revoke before disclosing
        // length and wait for an explicit reservation by the coordinator.
        self.destroy(&vm).await?;
        let published = async {
            let n = result?;
            update(Action::Revoke).await?;
            self.publish(&volume, n).await
        }
        .await;
        update(Action::Remove).await?;
        published?;
        self.ctx
            .respond(to_vec(&fields([("done", Value::Bool(true))])).unwrap());
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Action {
    Grant,
    Revoke,
    Remove,
}

fn grants(spec: &mut Fields, vm: &str, volume: &str, size: u64, action: Action) -> Result<()> {
    let volumes = child(spec, "volumes")?;
    let store = child(volumes, "store")?;
    let share = map(store
        .entry(text("share"))
        .or_insert_with(|| Value::Map(Fields::new())))?;
    match action {
        Action::Grant => {
            if share.insert(text(vm), text("ro")).is_some() || volumes.contains_key(&text(volume)) {
                return Err(Denial::new(409, "duplicate builder grant"));
            }
            volumes.insert(
                text(volume),
                Value::Map(fields([
                    ("size_bytes", Value::Integer(size.into())),
                    ("share", Value::Map(fields([(vm, text("rw"))]))),
                ])),
            );
        }
        Action::Revoke => {
            share.remove(&text(vm));
            child(volumes, volume)?.remove(&text("share"));
        }
        Action::Remove => {
            share.remove(&text(vm));
            volumes.remove(&text(volume));
        }
    }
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

pub async fn handle(ctx: &Context, input: Bytes) -> Result<()> {
    let cfg: Config = serde_cbor::value::from_value(ctx.env().configuration)
        .map_err(|_| Denial::new(500, "invalid Pasiv Nix configuration"))?;
    let err = || Denial::new(400, "expected a base64 job");
    let Start { job } = from_slice(&input).map_err(|_| err())?;
    if job.is_empty()
        || job.len() > 128 * 1024
        || !job
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err(err());
    }
    Pasiv { ctx, cfg }.build(job).await
}

weirwall_weir::export!(handle);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_release_the_current_builders_grants() {
        let clients = fields([("client", text("ro"))]);
        let store = fields([("share", Value::Map(clients))]);
        let volumes = fields([("store", Value::Map(store))]);
        let mut spec = fields([("volumes", Value::Map(volumes))]);
        let original = spec.clone();
        let size = 1 << 30;

        grants(&mut spec, "a", "result-a", size, Action::Grant).unwrap();
        grants(&mut spec, "b", "result-b", size, Action::Grant).unwrap();
        assert!(grants(&mut spec, "a", "result-a", size, Action::Grant).is_err());
        grants(&mut spec, "a", "result-a", size, Action::Revoke).unwrap();
        let vols = child(&mut spec, "volumes").unwrap();
        assert_eq!(
            child(child(vols, "store").unwrap(), "share").unwrap(),
            &fields([("client", text("ro")), ("b", text("ro"))])
        );
        assert!(
            !child(vols, "result-a")
                .unwrap()
                .contains_key(&text("share"))
        );
        assert_eq!(
            child(child(vols, "result-b").unwrap(), "share").unwrap(),
            &fields([("b", text("rw"))])
        );
        grants(&mut spec, "a", "result-a", size, Action::Remove).unwrap();
        // Direct removal is the cleanup path after a failed build.
        grants(&mut spec, "b", "result-b", size, Action::Remove).unwrap();
        assert_eq!(spec, original);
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
