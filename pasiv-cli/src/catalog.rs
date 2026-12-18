use super::*;
use std::collections::BTreeMap;

const KEY: &str = "pasiv/cli/v1";

const NAME: &str = "name/";

pub struct Catalog<'a> {
    pub api: &'a Api,
    global: Value,
    pods: Vec<Value>,
    records: BTreeMap<String, Value>,
    names: BTreeMap<String, Value>,
}

fn kind(p: &Value) -> &'static str {
    if p["spec"]["frozen"] == true {
        "image"
    } else {
        "vm"
    }
}
fn id(p: &Value) -> &str {
    p["pod"].as_str().unwrap()
}
fn validate(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid name {name:?}"
    );
    ensure!(
        name.len() != 24 || !name.bytes().all(|b| b.is_ascii_hexdigit()),
        "names cannot look like IDs"
    );
    Ok(())
}
impl<'a> Catalog<'a> {
    pub fn load(api: &'a Api) -> Result<Self> {
        let mut state = api.call("get", json!({"kind":"namespace","id":""}))?;
        let global = state["global"].take();
        let pods: Vec<Value> = serde_json::from_value(state["pods"].take())?;
        let mut records = BTreeMap::new();
        let mut names = BTreeMap::new();
        let objects: Vec<Value> = serde_json::from_value(state["metadata"].take())?;
        for object in objects {
            if object["extension"] != KEY {
                continue;
            }
            if object["name"].is_null() {
                if let Some(pod) = object["spec"]["owner"]["pod"].as_str() {
                    records.insert(pod.to_owned(), object["spec"]["data"].clone());
                }
                continue;
            }
            let Some(key) = object["name"].as_str() else {
                continue;
            };
            if key.starts_with(NAME) {
                let owner = object["spec"]["owner"]["pod"]
                    .as_str()
                    .context("missing CLI name owner")?;
                names.insert(owner.into(), object);
            }
        }
        Ok(Self {
            api,
            global,
            pods,
            records,
            names,
        })
    }

    fn record(&self, p: &Value) -> &Value {
        self.records.get(id(p)).unwrap_or(&Value::Null)
    }
    fn name(&self, p: &Value) -> Option<&str> {
        let key = self.names.get(id(p))?["name"].as_str()?;
        key.strip_prefix(NAME)
    }
    fn resolve(&self, target: &str) -> Result<Option<(&Value, Option<&Value>)>> {
        let (k, name) = match target.split_once('/') {
            None => (None, target),
            Some((k @ ("vm" | "image"), name)) if !name.contains('/') => (Some(k), name),
            _ => bail!("invalid target {target}"),
        };
        for p in &self.pods {
            if k.is_some_and(|k| kind(p) != k) {
                continue;
            }
            if id(p) == name || self.name(p) == Some(name) {
                return Ok(Some((p, None)));
            }
            if let Some(vm) = p["vms"]
                .as_array()
                .context("missing VMs")?
                .iter()
                .find(|v| v["vm"] == name)
            {
                return Ok(Some((p, Some(vm))));
            }
        }
        Ok(None)
    }
    fn lookup(&self, target: &str) -> Result<Option<&Value>> {
        match self.resolve(target)? {
            Some((_, Some(_))) => bail!("expected a pod name or pod ID"),
            Some((p, None)) => Ok(Some(p)),
            None => Ok(None),
        }
    }
    pub fn find_vm(&self, target: &str) -> Result<(&Value, &Value)> {
        let (p, vm) = self
            .resolve(target)?
            .with_context(|| format!("{target} not found"))?;
        Ok((p, vm.unwrap_or(&p["vms"][0])))
    }
    pub fn kill(&self, target: &str) -> Result<()> {
        let (p, vm) = self
            .resolve(target)?
            .with_context(|| format!("{target} not found"))?;
        self.api.mutate("kill", vm.unwrap_or(p), json!({}))?;
        Ok(())
    }
    pub fn find(&self, target: &str) -> Result<&Value> {
        self.lookup(target)?
            .with_context(|| format!("{target} not found"))
    }
    pub fn describe(&self, p: &Value) -> Value {
        let m = &p["vms"][0];
        let cfg = &m["spec"];
        let status = &m["status"];
        let mut v = p.clone();
        let image = kind(p) == "image";
        v["id"] = p["pod"].clone();
        v["frozen"] = p["spec"]["frozen"].clone();
        v["kind"] = json!(kind(p));
        v["name"] = json!(self.name(p));
        v["state"] = if image {
            json!("frozen")
        } else {
            p["status"]["state"].clone()
        };
        v["memory"] = self.global["memory_mib"].clone();
        v["cpus"] = self.global["cpus"].clone();
        v["backend"] = cfg["backend"].clone();
        v["mode"] = cfg["mode"].clone();
        v["command"] = cfg["args"].clone();
        v["online"] = cfg["uplink"].clone();
        v["addresses"] = status["network"].clone();
        v["running"] = status["running"].clone();
        v["exit"] = status["exit"].clone();
        v["checkpoint"] = p["status"]["checkpoint"].clone();
        if image {
            v["restore"] = cfg.clone();
            v["restore"]["command"] = cfg["args"].clone();
            v["restore"]["online"] = cfg["uplink"].clone();
            for mode in ["initrd", "systemd", "uefi", "windows"] {
                v["restore"][mode] = json!(cfg["mode"] == mode);
            }
            for key in ["digest", "fs", "size"] {
                v[key] = self.record(p)["details"][key].clone();
            }
            v["raw"] = json!(v["fs"].is_null());
        }
        v
    }
    pub fn inspect(&self, target: &str) -> Result<()> {
        let (p, selected) = self
            .resolve(target)?
            .with_context(|| format!("{target} not found"))?;
        let vm = selected.unwrap_or(&p["vms"][0]);
        let mut info = selected.cloned().unwrap_or_else(|| self.describe(p));
        let sample = self.api.call("metrics", json!({"vm":vm["vm"]}))?;
        info["disk_bytes"] = sample["disk_bytes"].clone();
        info["disk_capacity_bytes"] = sample["capacity_bytes"].clone();
        print_json(info)
    }
    pub fn list(&self, filter: Option<String>, json: bool) -> Result<()> {
        let rows = self
            .pods
            .iter()
            .filter(|p| filter.as_deref().is_none_or(|k| kind(p) == k))
            .map(|p| self.describe(p))
            .collect();
        list(rows, json)
    }
    pub fn destination(&self, name: &str) -> Result<String> {
        let name = name.strip_prefix("image/").unwrap_or(name);
        validate(name)?;
        if let Some(p) = self.lookup(name)? {
            ensure!(kind(p) == "image", "{name} already exists");
        }
        Ok(name.into())
    }
    fn bind_name(&self, p: &Value, name: &str, details: Value) -> Result<()> {
        let owner = json!({"pod":id(p)});
        // Keep details on the pod when a replacement takes over its name.
        self.api.call(
            "create",
            json!({"kind":"metadata","spec":{"extension":KEY,"owner":owner,"data":{"details":details}}}),
        )?;
        if let Some(old) = self.lookup(name)? {
            let binding = &self.names[id(old)];
            let mut spec = binding["spec"].clone();
            spec["owner"] = owner;
            self.api.mutate("update", binding, json!({"spec":spec}))?;
        } else {
            self.api.call(
                "create",
                json!({"kind":"metadata","spec":{"extension":KEY,"owner":owner,"data":{},"name":format!("{NAME}{name}")}}),
            )?;
        }
        Ok(())
    }
    fn freeze_pod(&self, p: &Value) -> Result<Value> {
        let mut spec = p["spec"].clone();
        spec["frozen"] = json!(true);
        self.api.mutate("update", p, json!({"spec":spec}))
    }
    pub fn freeze(&self, target: &str) -> Result<()> {
        self.freeze_pod(self.find(target)?)?;
        Ok(())
    }
    pub fn publish_image(&self, p: &Value, name: String, details: Value) -> Result<()> {
        let result = self
            .freeze_pod(p)
            .and_then(|image| self.bind_name(&image, &name, details));
        self.finish_publication(p, result)
    }
    fn finish_publication(&self, p: &Value, result: Result<()>) -> Result<()> {
        if let Err(e) = result {
            if let Err(cleanup) = self.api.mutate("delete", p, json!({})) {
                eprintln!("could not delete {}: {cleanup:#}", id(p));
            }
            return Err(e);
        }
        Ok(())
    }
    pub fn lifecycle(&self, op: &str, target: &str) -> Result<()> {
        self.api.mutate(op, self.find(target)?, json!({}))?;
        Ok(())
    }
    pub fn copy(&self, from: String, name: String, target: &Catalog) -> Result<()> {
        let name = name.strip_prefix("vm/").unwrap_or(&name);
        validate(name)?;
        ensure!(target.lookup(name)?.is_none(), "{name} already exists");
        let mut args = json!({});
        if target.api.namespace != self.api.namespace {
            args["to_namespace"] = json!(target.api.namespace);
        }
        let p = self.api.mutate("copy", self.find(&from)?, args)?;
        target.finish_publication(&p, target.bind_name(&p, name, json!({})))?;
        println!("{}", id(&p));
        Ok(())
    }
    pub fn network(&self, target: String, online: bool) -> Result<()> {
        let (p, vm) = self.find_vm(&target)?;
        ensure!(kind(p) == "vm", "expected VM");
        let mut config = vm["spec"].clone();
        config["uplink"] = json!(online);
        self.api.mutate("update", vm, json!({"spec":config}))?;
        Ok(())
    }
    pub fn run(&self, r: Run) -> Result<()> {
        let name = r.name.strip_prefix("vm/").unwrap_or(&r.name);
        let existing = self.lookup(name)?;
        let new = existing.is_none();
        let source = if let Some(p) = existing {
            ensure!(kind(p) == "vm", "cannot start an image");
            ensure!(
                r.from.is_none() && !r.blank,
                "cannot replace an existing VM"
            );
            ensure!(p["status"]["state"] == "stopped", "VM must be stopped");
            Some(p)
        } else {
            validate(name)?;
            ensure!(!r.no_create, "VM not found");
            if r.blank {
                None
            } else if let Some(ref from) = r.from {
                Some(self.find(from)?)
            } else {
                Some(
                    self.lookup("image/default")?
                        .context("no default image, use --from or --initrd --blank")?,
                )
            }
        };
        let mut cfg = source.map_or_else(
            || {
                json!({
                    "mode":"initrd","backend":"firecracker","args":[],"tty":false,
                    "interfaces":5,"uplink":false,"stop_on_exit":false
                })
            },
            |p| p["vms"][0]["spec"].clone(),
        );
        let mode = if r.initrd {
            Some("initrd")
        } else if r.linux || (r.tty == Some(true) && cfg["mode"] == "systemd" && !r.systemd) {
            Some("container")
        } else if r.systemd {
            Some("systemd")
        } else if r.uefi {
            Some("uefi")
        } else if r.windows {
            Some("windows")
        } else {
            None
        };
        if let Some(mode) = mode
            && cfg["mode"] != mode
        {
            cfg["mode"] = json!(mode);
            cfg["args"] = json!([]);
            cfg["tty"] = json!(false);
        }
        let firmware = matches!(cfg["mode"].as_str(), Some("uefi" | "windows"));
        let managed = !firmware && cfg["mode"] != "systemd";
        if let Some(backend) = r.backend {
            cfg["backend"] = json!(backend);
        } else if firmware {
            cfg["backend"] = json!("cloud-hypervisor");
        }
        ensure!(
            !firmware || cfg["backend"] == "cloud-hypervisor",
            "firmware requires cloud-hypervisor"
        );
        ensure!(
            managed || (r.command.is_empty() && (!firmware || r.tty != Some(true))),
            "this boot mode has no main process"
        );
        if !r.command.is_empty() {
            cfg["args"] = json!(r.command);
        }
        let shell = cfg["mode"] == "initrd" && cfg["args"] == json!([]) && !r.detach;
        if shell {
            cfg["args"] = json!(["/bin/sh"]);
        }
        if managed
            && let Some(tty) = r
                .tty
                .or_else(|| (shell && io::stdin().is_terminal()).then_some(true))
        {
            cfg["tty"] = json!(tty);
        }
        if r.online {
            cfg["uplink"] = json!(true);
        }
        let foreground = managed && !r.detach;
        cfg["stop_on_exit"] = json!(foreground);
        let p = match source {
            None => self.api.create(&cfg)?,
            Some(p) if new => self.api.mutate("copy", p, json!({}))?,
            Some(p) => p.clone(),
        };
        let vm = &p["vms"][0];
        // A copy belongs to its own pod, even when its machine settings match.
        if let Some(pod) = vm["spec"].get("pod") {
            cfg["pod"] = pod.clone();
        } else if let Some(spec) = cfg.as_object_mut() {
            spec.remove("pod");
        }
        if cfg != vm["spec"]
            && let Err(e) = self.api.mutate("update", vm, json!({"spec":cfg}))
        {
            if new {
                self.api.mutate("delete", &p, json!({}))?;
            }
            return Err(e);
        }
        if new {
            self.finish_publication(&p, self.bind_name(&p, name, json!({})))?;
        }
        let p = self.api.mutate("start", &p, json!({}))?;
        if foreground {
            self.api.process((&p, &p["vms"][0]), None, false)
        } else {
            println!("{}", id(&p));
            Ok(())
        }
    }
}
fn list(mut rows: Vec<Value>, json: bool) -> Result<()> {
    fn sort_key(row: &Value) -> (u8, &str, &str) {
        (
            u8::from(row["kind"] == "vm"),
            row["name"].as_str().unwrap_or_default(),
            row["id"].as_str().unwrap_or_default(),
        )
    }
    rows.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    let names: Vec<_> = rows
        .iter()
        .map(|r| {
            let name = r["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| r["id"].as_str())
                .unwrap_or("-");
            format!("{}/{name}", r["kind"].as_str().unwrap_or("-"))
        })
        .collect();
    let width = names.iter().map(String::len).max().unwrap_or(0).max(4);
    println!(
        "{:<width$}  {:<8}  {:<10}  {:>10}  {:>4}",
        "NAME", "STATE", "CHECKPOINT", "MEMORY", "CPUS"
    );
    for (row, name) in rows.iter().zip(names) {
        let memory = match row["memory"].as_u64() {
            Some(m) if m % 1024 == 0 => format!("{} GiB", m / 1024),
            Some(m) => format!("{m} MiB"),
            None => "-".into(),
        };
        let cpus = row["cpus"]
            .as_u64()
            .map_or_else(|| "-".into(), |n| n.to_string());
        println!(
            "{name:<width$}  {:<8}  {:<10}  {memory:>10}  {cpus:>4}",
            row["state"].as_str().unwrap_or("-"),
            if row["checkpoint"] == true {
                "yes"
            } else {
                "-"
            }
        );
    }
    Ok(())
}
