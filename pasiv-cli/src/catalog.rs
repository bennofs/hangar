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

fn configure_vm(spec: &mut Value, enabled: Option<bool>, memory_mib: Option<u64>) -> Result<()> {
    if let Some(mib) = memory_mib {
        spec["memory_mib"] = json!(mib);
    }
    if let Some(enabled) = enabled {
        spec["guest_checkpoint"] = json!(enabled);
    }
    ensure!(
        spec["guest_checkpoint"] != true || spec["checkpoint"] == "full",
        "--guest-checkpoint requires --checkpoint full"
    );
    Ok(())
}

fn frozen(p: &Value) -> bool {
    p["spec"]["frozen"] == true
}
fn id(p: &Value) -> &str {
    p["pod"].as_str().unwrap()
}
fn not_found(target: &str) -> String {
    format!("{target} not found. Check the name and namespace with pasiv ls")
}
fn validate(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "Invalid name {name:?}. Use 1 to 128 letters, digits, dots, underscores or hyphens"
    );
    ensure!(
        name.len() != 24 || !name.bytes().all(|b| b.is_ascii_hexdigit()),
        "Choose a name other than 24 hexadecimal digits, which Pasiv reserves for IDs"
    );
    Ok(())
}
impl<'a> Catalog<'a> {
    pub fn load(api: &'a Api) -> Result<Self> {
        let mut state = api
            .call("get", json!({"kind":"namespace","id":""}))
            .context("Could not load the pod list")?;
        ensure!(state.is_object(), "Pasiv returned an invalid pod list");
        let global = state["global"].take();
        let mut pods: Vec<Value> = serde_json::from_value(state["pods"].take())
            .context("Could not read the pod list from Pasiv")?;
        let mut records = BTreeMap::new();
        let mut names = BTreeMap::new();
        let objects: Vec<Value> = serde_json::from_value(state["metadata"].take())
            .context("Could not read pod names from Pasiv")?;
        for object in objects {
            if object["extension"] != KEY {
                continue;
            }
            if object["name"].is_null() {
                if let Some(pod) = object["spec"]["owner"]["pod"].as_str() {
                    records.insert(pod.to_owned(), object);
                }
                continue;
            }
            let Some(key) = object["name"].as_str() else {
                continue;
            };
            if key.starts_with(NAME) {
                let owner = object["spec"]["owner"]["pod"]
                    .as_str()
                    .context("Pasiv returned a name without a matching pod")?;
                names.insert(owner.into(), object);
            }
        }
        // Copies preserve member order but receive new VM IDs.
        for pod in &mut pods {
            ensure!(pod["pod"].is_string(), "Pasiv returned a pod without an ID");
            let names = records.get(id(pod)).map(|r| &r["spec"]["data"]["vm_names"]);
            for (index, vm) in pod["vms"]
                .as_array_mut()
                .context("Pasiv did not return the list of VMs for this pod")?
                .iter_mut()
                .enumerate()
            {
                ensure!(vm.is_object(), "Pasiv returned an invalid VM description");
                vm["name"] = if index == 0 {
                    json!("main")
                } else {
                    names
                        .and_then(|m| m[index.to_string()].as_str())
                        .map_or_else(|| json!(format!("sidecar-{index}")), |n| json!(n))
                };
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
        self.records
            .get(id(p))
            .map(|r| &r["spec"]["data"])
            .unwrap_or(&Value::Null)
    }
    fn name(&self, p: &Value) -> Option<&str> {
        let key = self.names.get(id(p))?["name"].as_str()?;
        key.strip_prefix(NAME)
    }
    fn resolve(&self, target: &str) -> Result<Option<(&Value, Option<&Value>)>> {
        let Some((pod, member)) = target.split_once('/') else {
            return Ok(self.lookup(target)?.map(|p| (p, None)));
        };
        let p = self.find(pod)?;
        let vm = p["vms"]
            .as_array()
            .context("Pasiv did not return the list of VMs for this pod")?
            .iter()
            .find(|vm| vm["name"] == member)
            .with_context(|| not_found(target))?;
        Ok(Some((p, Some(vm))))
    }
    fn lookup(&self, target: &str) -> Result<Option<&Value>> {
        ensure!(!target.contains('/'), "expected a pod name or pod ID");
        Ok(self
            .pods
            .iter()
            .find(|p| id(p) == target || self.name(p) == Some(target)))
    }
    fn add_sidecar(
        &self,
        p: &Value,
        name: &str,
        copy: &Value,
        vm: &Value,
        foreground: bool,
    ) -> Result<()> {
        let mut cfg = vm["spec"].clone();
        cfg["pod"] = p["pod"].clone();
        let vm = match self.api.mutate("update", vm, json!({"spec":cfg})) {
            Ok(vm) => vm,
            Err(e) => return self.finish_publication(copy, Err(e)),
        };
        let pod = self.api.call("get", json!({"kind":"pod","id":id(p)}))?;
        let index = pod["vms"]
            .as_array()
            .context("Pasiv did not return the list of VMs for this pod")?
            .iter()
            .position(|v| v["vm"] == vm["vm"])
            .context("Pasiv did not return the newly created sidecar")?;
        let mut data = self.record(p).clone();
        data["vm_names"][index.to_string()] = json!(name);
        let saved = self.save_record(p, data);
        saved
            .with_context(|| format!("sidecar created as sidecar-{index}, could not save name"))?;
        if pod["status"]["state"] == "running" && foreground {
            self.api.process((&pod, &vm), Process::Attach)
        } else {
            println!("{}", id(p));
            Ok(())
        }
    }
    pub fn find_vm(&self, target: &str) -> Result<(&Value, &Value)> {
        let (p, vm) = self.resolve(target)?.with_context(|| not_found(target))?;
        Ok((p, vm.unwrap_or(&p["vms"][0])))
    }
    pub fn remove(&self, target: &str) -> Result<()> {
        let (p, member) = self.resolve(target)?.with_context(|| not_found(target))?;
        let Some(vm) = member else {
            return self.lifecycle("delete", target);
        };
        ensure!(
            vm["vm"] != p["vms"][0]["vm"],
            "Delete the whole pod to remove its main VM"
        );
        self.api.mutate("delete", vm, json!({}))?;
        let mut data = self.record(p).clone();
        if data["vm_names"].is_object() {
            // Pasiv compacts the remaining members in order.
            let mut names = json!({});
            for (i, remaining) in p["vms"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|v| v["vm"] != vm["vm"])
                .enumerate()
                .skip(1)
            {
                names[i.to_string()] = remaining["name"].clone();
            }
            data["vm_names"] = names;
            self.save_record(p, data)
                .context("Sidecar deleted, but could not update member names")?;
        }
        Ok(())
    }
    pub fn kill(&self, target: &str) -> Result<()> {
        let (p, vm) = self.resolve(target)?.with_context(|| not_found(target))?;
        self.api.mutate("kill", vm.unwrap_or(p), json!({}))?;
        Ok(())
    }
    pub fn find(&self, target: &str) -> Result<&Value> {
        self.lookup(target)?.with_context(|| not_found(target))
    }
    pub fn describe(&self, p: &Value) -> Value {
        let m = &p["vms"][0];
        let cfg = &m["spec"];
        let status = &m["status"];
        let mut v = p.clone();
        let frozen = frozen(p);
        v["id"] = p["pod"].clone();
        v["frozen"] = json!(frozen);
        v["kind"] = json!("pod");
        v["name"] = json!(self.name(p));
        v["source"] = self.record(p)["source"].clone();
        v["state"] = if frozen {
            json!("frozen")
        } else {
            p["status"]["state"].clone()
        };
        v["memory"] = if status["running"] == true {
            status["memory_mib"].clone()
        } else if cfg["memory_mib"].as_u64().unwrap_or_default() == 0 {
            self.global["memory_mib"].clone()
        } else {
            cfg["memory_mib"].clone()
        };
        v["cpus"] = self.global["cpus"].clone();
        v["backend"] = cfg["backend"].clone();
        v["mode"] = cfg["mode"].clone();
        v["boot"] = status["boot"].clone();
        v["command"] = self.record(p)["details"]["command"].clone();
        v["online"] = cfg["uplink"].clone();
        v["addresses"] = status["network"].clone();
        v["running"] = status["running"].clone();
        v["exit"] = status["exit"].clone();
        v["checkpoint"] = p["status"]["checkpoint"].clone();
        if frozen {
            v["restore"] = cfg.clone();
            v["restore"]["command"] = v["command"].clone();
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
        let (p, selected) = self.resolve(target)?.with_context(|| not_found(target))?;
        let vm = selected.unwrap_or(&p["vms"][0]);
        let mut info = selected.cloned().unwrap_or_else(|| self.describe(p));
        let sample = self.api.call("metrics", json!({"vm":vm["vm"]}))?;
        info["disk_bytes"] = sample["disk_bytes"].clone();
        info["disk_capacity_bytes"] = sample["capacity_bytes"].clone();
        print_json(info)
    }
    pub fn list(&self, json: bool) -> Result<()> {
        list(
            self.pods.iter().map(|p| self.describe(p)).collect(),
            json,
            false,
        )
    }
    pub fn destination(&self, name: &str) -> Result<String> {
        validate(name)?;
        if let Some(p) = self.lookup(name)? {
            ensure!(frozen(p), "{name} already exists");
        }
        Ok(name.into())
    }
    fn create_record(&self, p: &Value, data: Value) -> Result<()> {
        self.api.call(
            "create",
            json!({"kind":"metadata","spec":{"extension":KEY,"owner":{"pod":id(p)},"data":data}}),
        )?;
        Ok(())
    }
    fn save_record(&self, p: &Value, data: Value) -> Result<()> {
        if let Some(record) = self.records.get(id(p)) {
            let mut spec = record["spec"].clone();
            spec["data"] = data;
            self.api.mutate("update", record, json!({"spec":spec}))?;
            Ok(())
        } else {
            self.create_record(p, data)
        }
    }
    pub fn replace(&self, target: &str, from: &str, hash: &str) -> Result<()> {
        let p = self.find(target)?;
        let source = self.find(from)?;
        self.api
            .mutate("replace", p, json!({"from":id(source),"if_hash":hash}))?;
        self.save_record(p, self.copy_record(source, from))
            .context("Pod replaced, but could not save its source and member names")
    }
    fn copy_record(&self, source: &Value, from: &str) -> Value {
        let mut data = json!({"source":from});
        if let Some(names) = self.record(source).get("vm_names") {
            data["vm_names"] = names.clone();
        }
        data
    }
    fn bind_name(&self, p: &Value, name: &str, data: Value) -> Result<()> {
        let owner = json!({"pod":id(p)});
        self.create_record(p, data)?;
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
    pub fn finish_import(&self, p: &Value, name: String, details: Value) -> Result<()> {
        let result = self
            .freeze_pod(p)
            .and_then(|pod| self.bind_name(&pod, &name, json!({"details":details})));
        self.finish_publication(p, result)
    }
    fn finish_publication(&self, p: &Value, result: Result<()>) -> Result<()> {
        if let Err(e) = result {
            if let Err(cleanup) = self.api.mutate("delete", p, json!({})) {
                eprintln!(
                    "pasiv: Could not delete {}: {}",
                    id(p),
                    error::message(&cleanup)
                );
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
        let name = name.as_str();
        validate(name)?;
        ensure!(target.lookup(name)?.is_none(), "{name} already exists");
        let mut args = json!({});
        if target.api.namespace != self.api.namespace {
            args["to_namespace"] = json!(target.api.namespace);
        }
        let source = self.find(&from)?;
        let p = self.api.mutate("copy", source, args)?;
        target.finish_publication(
            &p,
            target.bind_name(&p, name, self.copy_record(source, &from)),
        )?;
        println!("{}", id(&p));
        Ok(())
    }
    pub fn update(
        &self,
        target: &str,
        enabled: Option<bool>,
        memory_mib: Option<u64>,
    ) -> Result<()> {
        let (p, vm) = self.find_vm(target)?;
        ensure!(!frozen(p), "cannot change a frozen pod");
        let mut spec = vm["spec"].clone();
        configure_vm(&mut spec, enabled, memory_mib)?;
        self.api.mutate("update", vm, json!({"spec":spec}))?;
        Ok(())
    }
    pub fn network(&self, target: String, online: bool) -> Result<()> {
        let (p, vm) = self.find_vm(&target)?;
        ensure!(!frozen(p), "cannot change networking on a frozen pod");
        let mut config = vm["spec"].clone();
        config["uplink"] = json!(online);
        self.api.mutate("update", vm, json!({"spec":config}))?;
        Ok(())
    }
    pub fn run(&self, r: Run) -> Result<()> {
        let name = r.pod.as_str();
        let existing = self.lookup(name)?;
        let new = existing.is_none() || r.sidecar.is_some();
        ensure!(
            new || r.exportable.is_none(),
            "--exportable can only be set when creating a VM"
        );
        let source = if let Some(sidecar) = &r.sidecar {
            validate(sidecar)?;
            let p = existing.with_context(|| not_found(name))?;
            ensure!(!frozen(p), "cannot add a sidecar to a frozen pod");
            let members = p["vms"].as_array().context("Missing pod members")?;
            ensure!(
                !members.iter().any(|v| v["name"] == *sidecar),
                "member {sidecar} already exists"
            );
            let source = self.find(
                r.from
                    .as_deref()
                    .context("Choose a sidecar image with --from")?,
            )?;
            ensure!(
                source["vms"].as_array().is_some_and(|v| v.len() == 1),
                "A sidecar source must have exactly one VM"
            );
            Some(source)
        } else if let Some(p) = existing {
            ensure!(
                !frozen(p),
                "Cannot start a frozen pod. Use pasiv run NEW_NAME --from {name} to make a copy"
            );
            ensure!(!r.blank, "cannot replace an existing pod");
            if let Some(from) = &r.from {
                ensure!(
                    self.record(p)["source"].as_str() == Some(from.as_str()),
                    "existing pod has a different source"
                );
            }
            if p["status"]["state"] == "running" && (r.from.is_some() || !r.command.is_empty()) {
                ensure!(
                    !r.initrd
                        && !r.no_command
                        && !r.linux
                        && !r.systemd
                        && !r.uefi
                        && !r.windows
                        && r.backend.is_none()
                        && r.nested.is_none()
                        && r.checkpoint.is_none()
                        && r.guest_checkpoint.is_none()
                        && r.memory_mib.is_none()
                        && !r.online
                        && (r.tty.is_none() || !r.command.is_empty()),
                    "cannot reconfigure a running pod"
                );
                if r.command.is_empty() {
                    println!("{}", id(p));
                    return Ok(());
                }
                ensure!(!r.detach, "Cannot detach a secondary command in a running pod");
                return self.api.process(
                    (p, &p["vms"][0]),
                    Process::Exec {
                        args: r.command,
                        tty: r.tty.unwrap_or(true),
                    },
                );
            }
            ensure!(
                p["status"]["state"] == "stopped",
                "Stop the pod with pasiv stop {name} before running it again"
            );
            Some(p)
        } else {
            validate(name)?;
            ensure!(!r.no_create, not_found(name));
            if r.blank {
                None
            } else if let Some(ref from) = r.from {
                Some(self.find(from)?)
            } else {
                Some(
                    self.lookup("default")?
                        .filter(|p| frozen(p))
                        .context("no frozen default pod, use --from or --initrd --blank")?,
                )
            }
        };
        let mut cfg = source.map_or_else(
            || {
                json!({
                    "mode":"container","backend":"firecracker","nested":false,"checkpoint":"full","tty":false,
                    "interfaces":10,"uplink":false,"guest_checkpoint":false,"exportable":true
                })
            },
            |p| p["vms"][0]["spec"].clone(),
        );
        let mode = if r.linux {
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
            cfg["tty"] = json!(false);
        }
        let firmware = matches!(cfg["mode"].as_str(), Some("uefi" | "windows"));
        let temporary = r.initrd
            || r.no_command
            || !r.command.is_empty()
            || (r.sidecar.is_none()
                && r.tty == Some(true)
                && cfg["mode"] == "systemd"
                && !r.systemd);
        let managed = temporary || (!firmware && cfg["mode"] != "systemd");
        if let Some(nested) = r.nested {
            cfg["nested"] = json!(nested);
        }
        if let Some(exportable) = r.exportable {
            cfg["exportable"] = json!(exportable);
        }
        if let Some(policy) = &r.checkpoint {
            cfg["checkpoint"] = json!(policy);
        }
        configure_vm(&mut cfg, r.guest_checkpoint, r.memory_mib)?;
        if let Some(backend) = r.backend {
            cfg["backend"] = json!(backend);
        } else if firmware {
            cfg["backend"] = json!("cloud-hypervisor");
        }
        ensure!(
            !firmware || cfg["backend"] == "cloud-hypervisor",
            "Firmware boot requires --backend cloud-hypervisor"
        );
        ensure!(
            (!(r.uefi || r.windows || r.systemd) || r.command.is_empty())
                && (managed || r.tty != Some(true)),
            "This boot mode does not support a foreground command or terminal"
        );
        let detach = r.detach || r.no_command;
        let shell = temporary && r.command.is_empty() && !detach;
        let command = if shell {
            vec!["/bin/sh".into()]
        } else {
            r.command
        };
        let tty = r.tty.unwrap_or(true);
        if managed && !temporary && !(r.no_create && detach && r.tty.is_none()) {
            cfg["tty"] = json!(tty);
        }
        if r.online {
            cfg["uplink"] = json!(true);
        }
        let foreground = managed && !detach;
        let p = match source {
            None => self.api.create(&cfg)?,
            Some(p) if new => self.api.mutate("copy", p, json!({}))?,
            Some(p) => p.clone(),
        };
        let vm = &p["vms"][0];
        // Keep the destination VM's identity and extension data when applying settings.
        for key in ["pod", "extensions"] {
            if let Some(value) = vm["spec"].get(key) {
                cfg[key] = value.clone();
            } else if let Some(spec) = cfg.as_object_mut() {
                spec.remove(key);
            }
        }
        let updated;
        let vm = if cfg != vm["spec"] {
            updated = match self.api.mutate("update", vm, json!({"spec":cfg})) {
                Ok(vm) => vm,
                Err(e) if new => return self.finish_publication(&p, Err(e)),
                Err(e) => return Err(e),
            };
            &updated
        } else {
            vm
        };
        if let Some(sidecar) = &r.sidecar {
            return self.add_sidecar(existing.unwrap(), sidecar, &p, vm, foreground);
        }
        if new {
            let data = source.map_or_else(
                || json!({}),
                |src| self.copy_record(src, r.from.as_deref().unwrap_or("default")),
            );
            self.finish_publication(&p, self.bind_name(&p, name, data))?;
        }
        let p = self.api.start(&p, r.initrd, temporary && !r.initrd)?;
        if foreground || !command.is_empty() {
            let process = if command.is_empty() {
                Process::Attach
            } else {
                Process::Main {
                    args: command,
                    tty,
                    detach,
                }
            };
            self.api.process((&p, &p["vms"][0]), process)?;
        }
        println!("{}", id(&p));
        Ok(())
    }
}
pub fn list_all(mut api: Api, json: bool) -> Result<()> {
    let namespaces: Vec<String> = serde_json::from_value(api.call("list_namespaces", json!({}))?)
        .context("Could not read the namespace list from Pasiv")?;
    let mut rows = Vec::new();
    for namespace in namespaces {
        api.namespace = namespace;
        let catalog = Catalog::load(&api)
            .with_context(|| format!("Could not list namespace {}", api.namespace))?;
        for pod in &catalog.pods {
            let mut row = catalog.describe(pod);
            row["namespace"] = json!(api.namespace);
            rows.push(row);
        }
    }
    list(rows, json, true)
}

fn list(mut rows: Vec<Value>, json: bool, all: bool) -> Result<()> {
    fn sort_key(row: &Value) -> (bool, &str, &str, &str) {
        (
            row["frozen"] != true,
            row["namespace"].as_str().unwrap_or_default(),
            row["name"].as_str().unwrap_or_default(),
            row["id"].as_str().unwrap_or_default(),
        )
    }
    rows.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    let namespace_width = rows
        .iter()
        .filter_map(|row| row["namespace"].as_str())
        .map(str::len)
        .max()
        .unwrap_or(0)
        .max("NAMESPACE".len());
    if all {
        print!("{:<namespace_width$}  ", "NAMESPACE");
    }
    let names: Vec<_> = rows
        .iter()
        .map(|r| {
            r["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| r["id"].as_str())
                .unwrap_or("-")
        })
        .collect();
    let width = names
        .iter()
        .map(|name| name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!(
        "{:<width$}  {:<8}  {:<10}  {:>10}  {:>4}",
        "NAME", "STATE", "CHECKPOINT", "MEMORY", "CPUS"
    );
    for (row, name) in rows.iter().zip(names) {
        if all {
            print!("{:<namespace_width$}  ", row["namespace"].as_str().unwrap());
        }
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
