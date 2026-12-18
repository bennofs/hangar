use super::*;
use std::collections::BTreeMap;

const KEY: &str = "pasiv/cli/v1";

const SCOPE: &str = "scope/";
const NAME: &str = "name/";

pub struct Catalog<'a> {
    pub api: &'a Api,
    global: Value,
    pods: Vec<Value>,
    scopes: BTreeMap<String, Value>,
    records: BTreeMap<String, Value>,
    names: BTreeMap<String, Value>,
    selected: String,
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
    pub fn load(api: &'a Api, selected: String) -> Result<Self> {
        let mut state = api.call("get", json!({"kind":"namespace","id":""}))?;
        let global = state["global"].take();
        let pods: Vec<Value> = serde_json::from_value(state["pods"].take())?;
        let mut scopes = BTreeMap::from([
            ("default".into(), Value::Null),
            ("global".into(), Value::Null),
        ]);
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
            if let Some(scope) = key.strip_prefix(SCOPE) {
                scopes.insert(scope.into(), object);
            } else if key.starts_with(NAME) {
                let owner = object["spec"]["owner"]["pod"]
                    .as_str()
                    .context("missing CLI name owner")?;
                names.insert(owner.into(), object);
            }
        }
        ensure!(scopes.contains_key(&selected), "unknown scope {selected}");
        Ok(Self {
            api,
            global,
            pods,
            scopes,
            records,
            names,
            selected,
        })
    }

    fn save_scope(&self, name: &str, online: bool) -> Result<()> {
        let mut fields = json!({"spec":{"extension":KEY,"name":format!("{SCOPE}{name}"),"owner":"global","data":{"online":online}}});
        if let Some(object) = self.scopes.get(name).filter(|v| !v.is_null()) {
            self.api.mutate("update", object, fields)?;
        } else {
            fields["kind"] = json!("metadata");
            self.api.call("create", fields)?;
        }
        Ok(())
    }
    pub fn scope(&mut self, name: String, join: bool) -> Result<()> {
        validate(&name)?;
        ensure!(
            !matches!(name.as_str(), "vm" | "image" | "scope"),
            "reserved scope"
        );
        if self.scopes.contains_key(&name) {
            return Ok(());
        }
        ensure!(!join, "unknown scope {name}");
        self.save_scope(&name, false)
    }
    fn record(&self, p: &Value) -> &Value {
        self.records.get(id(p)).unwrap_or(&Value::Null)
    }
    fn scope_of(&self, p: &Value) -> &str {
        self.record(p)["scope"].as_str().unwrap_or("default")
    }
    fn name(&self, p: &Value) -> Option<&str> {
        let key = self.names.get(id(p))?["name"].as_str()?;
        key.strip_prefix(NAME)?
            .strip_prefix(self.scope_of(p))?
            .strip_prefix('/')
    }
    fn resolve(&self, target: &str) -> Result<Option<(&Value, Option<&Value>)>> {
        let parts: Vec<_> = target.split('/').collect();
        let (scope, k, name) = match parts.as_slice() {
            [name] => (&*self.selected, None, *name),
            [k @ ("vm" | "image"), name] => (&*self.selected, Some(*k), *name),
            [scope, name] => (*scope, None, *name),
            [scope, k @ ("vm" | "image"), name] => (*scope, Some(*k), *name),
            _ => bail!("invalid target {target}"),
        };
        ensure!(self.scopes.contains_key(scope), "unknown scope {scope}");
        for p in &self.pods {
            if self.scope_of(p) != scope || k.is_some_and(|k| kind(p) != k) {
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
        v["scope"] = json!(self.scope_of(p));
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
            v["public"] = json!(self.scope_of(p) == "global");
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
        let mut rows = vec![];
        let scope = match filter.as_deref() {
            Some("vm" | "image" | "scope") | None => &self.selected,
            Some(s) => s.strip_prefix("scope/").unwrap_or(s),
        };
        ensure!(self.scopes.contains_key(scope), "unknown scope {scope}");
        for (name, object) in &self.scopes {
            let online = object["spec"]["data"]["online"] == true;
            rows.push(
                json!({"kind":"scope","name":name,"selected":*name==self.selected,"online":online}),
            );
        }
        rows.extend(
            self.pods
                .iter()
                .filter(|p| self.scope_of(p) == scope)
                .map(|p| self.describe(p)),
        );
        list(rows, filter, json)
    }
    pub fn destination(&mut self, name: &str, public: bool, replace: bool) -> Result<String> {
        if public {
            self.selected = "global".into()
        }
        let name = name.strip_prefix("image/").unwrap_or(name);
        validate(name)?;
        if let Some(p) = self.lookup(name)? {
            ensure!(replace && kind(p) == "image", "{name} already exists");
        }
        Ok(name.into())
    }
    fn bind_name(&self, p: &Value, name: &str, details: Value) -> Result<()> {
        let owner = json!({"pod":id(p)});
        // Keep details on the pod when a replacement takes over its name.
        self.api.call(
            "create",
            json!({"kind":"metadata","spec":{"extension":KEY,"owner":owner,"data":{"scope":self.selected,"details":details}}}),
        )?;
        if let Some(old) = self.lookup(name)? {
            let binding = &self.names[id(old)];
            let mut spec = binding["spec"].clone();
            spec["owner"] = owner;
            self.api.mutate("update", binding, json!({"spec":spec}))?;
        } else {
            self.api.call(
                "create",
                json!({"kind":"metadata","spec":{"extension":KEY,"owner":owner,"data":{},"name":format!("{NAME}{}/{name}", self.selected)}}),
            )?;
        }
        Ok(())
    }
    pub fn publish_image(&self, p: &Value, name: String, details: Value) -> Result<()> {
        let mut spec = p["spec"].clone();
        spec["frozen"] = json!(true);
        let result = self
            .api
            .mutate("update", p, json!({"spec":spec}))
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
    pub fn copy(&self, name: String, from: String) -> Result<()> {
        let name = name.strip_prefix("vm/").unwrap_or(&name);
        validate(name)?;
        ensure!(self.selected != "global", "global only contains images");
        ensure!(self.lookup(name)?.is_none(), "{name} already exists");
        let p = self.api.mutate("copy", self.find(&from)?, json!({}))?;
        self.finish_publication(&p, self.bind_name(&p, name, json!({})))?;
        println!("{}", id(&p));
        Ok(())
    }
    pub fn publish(
        &mut self,
        name: String,
        from: String,
        public: bool,
        replace: bool,
    ) -> Result<()> {
        let src = self.find(&from)?.clone();
        let name = self.destination(&name, public, replace)?;
        let details = self.record(&src)["details"].clone();
        let p = self.api.mutate("copy", &src, json!({}))?;
        self.publish_image(&p, name, details)?;
        println!("{}", id(&p));
        Ok(())
    }
    pub fn network(&mut self, target: String, online: bool) -> Result<()> {
        if target == "scope" || target.starts_with("scope/") {
            let name = target.strip_prefix("scope/").unwrap_or(&self.selected);
            ensure!(self.scopes.contains_key(name), "unknown scope");
            return self.save_scope(name, online);
        }
        let (p, vm) = self.find_vm(&target)?;
        ensure!(kind(p) == "vm", "expected VM");
        let mut config = vm["spec"].clone();
        config["uplink"] = json!(online);
        self.api.mutate("update", vm, json!({"spec":config}))?;
        Ok(())
    }
    pub fn run(&mut self, r: Run) -> Result<()> {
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
            ensure!(self.selected != "global", "global only contains images");
            if r.blank {
                None
            } else if let Some(ref from) = r.from {
                Some(self.find(from)?)
            } else {
                Some(
                    self.lookup("image/default")?
                        .or(self.lookup("global/image/default")?)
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
        if r.online || (new && self.scopes[&self.selected]["spec"]["data"]["online"] == true) {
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
fn list(mut rows: Vec<Value>, filter: Option<String>, json: bool) -> Result<()> {
    match filter.as_deref() {
        Some(kind @ ("vm" | "image" | "scope")) => rows.retain(|r| r["kind"] == kind),
        Some(_) => rows.retain(|r| r["kind"] != "scope"),
        None => {}
    }
    fn sort_key(row: &Value) -> (u8, &str, &str) {
        let rank = match row["kind"].as_str() {
            Some("scope") => 0,
            Some("image") => 1,
            Some("vm") => 2,
            _ => 3,
        };
        (
            rank,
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
