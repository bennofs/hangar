use super::*;
use std::collections::BTreeMap;

const KEY: &str = "pasiv/cli/v1";

const NAME: &str = "name/";

pub struct Catalog<'a> {
    pub api: &'a Api,
    global: Value,
    vms: Vec<Value>,
    records: BTreeMap<String, Value>,
    names: BTreeMap<String, Value>,
}

pub(super) fn configure_vm(
    spec: &mut Value,
    enabled: Option<bool>,
    memory_mib: Option<u64>,
    pmems: Option<u8>,
    interfaces: Option<u8>,
) {
    if let Some(count) = interfaces {
        spec["interfaces"] = json!(count);
    }
    if let Some(count) = pmems {
        spec["pmems"] = json!(count);
    }
    if let Some(mib) = memory_mib {
        spec["memory_mib"] = json!(mib);
    }
    if let Some(enabled) = enabled {
        spec["guest_checkpoint"] = json!(enabled);
    }
}

// Preserve the CLI's workload names while the server sees only a Linux boot.
fn workload_mode(cfg: &Value) -> &str {
    match cfg["mode"].as_str() {
        Some("linux") if cfg["init_args"][0] == "systemd" => "systemd",
        Some("linux") => "container",
        mode => mode.unwrap_or_default(),
    }
}

fn frozen(vm: &Value) -> bool {
    vm["spec"]["frozen"] == true
}
fn id(vm: &Value) -> &str {
    vm["vm"].as_str().unwrap()
}
fn not_found(target: &str) -> String {
    format!("{target} not found. Check the name and namespace with pasiv ls")
}
fn validate(name: &str, global: &Value) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "Invalid name {name:?}. Use 1 to 128 letters, digits, dots, underscores or hyphens"
    );
    ensure!(
        global["vm_id_width"].as_u64() != Some(name.len() as u64)
            || !name.bytes().all(|b| b.is_ascii_hexdigit()),
        "Choose a name that cannot be mistaken for a VM ID"
    );
    Ok(())
}
impl<'a> Catalog<'a> {
    pub fn load(api: &'a Api) -> Result<Self> {
        let mut state = api
            .call("get", json!({"kind":"namespace","id":""}))
            .context("Could not load the VM list")?;
        ensure!(state.is_object(), "Pasiv returned an invalid VM list");
        let global = state["global"].take();
        let vms: Vec<Value> = serde_json::from_value(state["vms"].take())
            .context("Could not read the VM list from Pasiv")?;
        let mut records = BTreeMap::new();
        let mut names = BTreeMap::new();
        let objects: Vec<Value> = serde_json::from_value(state["metadata"].take())
            .context("Could not read VM names from Pasiv")?;
        for object in objects {
            if object["extension"] != KEY {
                continue;
            }
            if object["name"].is_null() {
                if let Some(vm) = object["spec"]["owner"]["vm"].as_str() {
                    records.insert(vm.to_owned(), object);
                }
                continue;
            }
            let Some(key) = object["name"].as_str() else {
                continue;
            };
            if key.starts_with(NAME) {
                let owner = object["spec"]["owner"]["vm"]
                    .as_str()
                    .context("Pasiv returned a name without a matching VM")?;
                names.insert(owner.into(), object);
            }
        }
        ensure!(
            vms.iter().all(|vm| vm["vm"].is_string()),
            "Pasiv returned a VM without an ID"
        );
        Ok(Self {
            api,
            global,
            vms,
            records,
            names,
        })
    }

    pub(super) fn record(&self, vm: &Value) -> &Value {
        self.records
            .get(id(vm))
            .map(|r| &r["spec"]["data"])
            .unwrap_or(&Value::Null)
    }
    fn name(&self, vm: &Value) -> Option<&str> {
        let key = self.names.get(id(vm))?["name"].as_str()?;
        key.strip_prefix(NAME)
    }
    pub(super) fn lookup(&self, target: &str) -> Result<Option<&Value>> {
        ensure!(!target.contains('/'), "expected a VM name or VM ID");
        let mut matches = self
            .vms
            .iter()
            .filter(|vm| id(vm) == target || self.name(vm) == Some(target));
        let found = matches.next();
        ensure!(
            matches.next().is_none(),
            "Ambiguous VM name and ID {target}"
        );
        Ok(found)
    }
    pub fn find(&self, target: &str) -> Result<&Value> {
        self.lookup(target)?.with_context(|| not_found(target))
    }
    pub fn describe(&self, vm: &Value) -> Value {
        let cfg = &vm["spec"];
        let status = &vm["status"];
        let mut v = vm.clone();
        let frozen = frozen(vm);
        v["id"] = vm["vm"].clone();
        v["frozen"] = json!(frozen);
        v["kind"] = json!("vm");
        v["name"] = json!(self.name(vm));
        v["source"] = self.record(vm)["source"].clone();
        v["state"] = if frozen {
            json!("frozen")
        } else {
            status["state"].clone()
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
        v["mode"] = json!(workload_mode(cfg));
        v["boot"] = status["boot"].clone();
        v["command"] = self.record(vm)["details"]["command"].clone();
        v["uplink"] = cfg["uplink"].clone();
        v["addresses"] = status["network"].clone();
        v["running"] = status["running"].clone();
        v["exit"] = status["exit"].clone();
        let checkpoints = &status["checkpoints"];
        let latest = checkpoints.as_array().and_then(|entries| entries.last());
        v["checkpoint"] = latest.map_or(json!("none"), |c| c["kind"].clone());
        v["checkpoint_id"] = latest.map_or(Value::Null, |c| c["id"].clone());
        v["checkpoints"] = checkpoints.clone();
        if frozen {
            v["restore"] = cfg.clone();
            v["restore"]["command"] = v["command"].clone();
            for mode in ["initrd", "systemd", "uefi", "windows"] {
                v["restore"][mode] = json!(workload_mode(cfg) == mode);
            }
            for key in ["digest", "fs", "size"] {
                v[key] = self.record(vm)["details"][key].clone();
            }
            v["raw"] = json!(v["fs"].is_null());
        }
        v
    }
    pub fn inspect(&self, target: &str) -> Result<()> {
        let vm = self.find(target)?;
        let mut info = self.describe(vm);
        // Live disk usage may be unavailable while a VM is frozen or changing state.
        let sample = match self.api.call("metrics", json!({"vm":vm["vm"]})) {
            Err(e) if matches!(e.to_string().as_str(), "CPU frozen" | "VM is busy") => Value::Null,
            result => result?,
        };
        info["disk_bytes"] = sample["disk_bytes"].clone();
        info["disk_capacity_bytes"] = sample["capacity_bytes"].clone();
        print_json(info)
    }
    pub fn list(&self, json: bool) -> Result<()> {
        list(
            self.vms.iter().map(|vm| self.describe(vm)).collect(),
            json,
            false,
        )
    }
    pub fn destination(&self, name: &str) -> Result<String> {
        validate(name, &self.global)?;
        ensure!(self.lookup(name)?.is_none(), "{name} already exists");
        Ok(name.into())
    }
    fn create_record(&self, vm: &Value, data: Value) -> Result<()> {
        self.api.call(
            "create",
            json!({"kind":"metadata","spec":{"extension":KEY,"owner":{"vm":id(vm)},"data":data}}),
        )?;
        Ok(())
    }
    fn save_record(&self, vm: &Value, data: Value) -> Result<()> {
        if let Some(record) = self.records.get(id(vm)) {
            let mut spec = record["spec"].clone();
            spec["data"] = data;
            self.api.mutate("update", record, json!({"spec":spec}))?;
            Ok(())
        } else {
            self.create_record(vm, data)
        }
    }
    pub fn replace(&self, target: &str, from: &str, hash: &str) -> Result<()> {
        let vm = self.find(target)?;
        let source = self.find(from)?;
        self.api
            .mutate("replace", vm, json!({"from":id(source),"if_hash":hash}))?;
        self.save_record(vm, json!({"source":from}))
            .context("VM replaced, but could not save its source")
    }
    pub(super) fn reserve_name(&self, vm: &Value, name: &str, data: Value) -> Result<Value> {
        self.api.call(
            "create",
            json!({"kind":"metadata","spec":{"extension":KEY,"owner":{"vm":id(vm)},"data":data,"name":format!("{NAME}{name}")}}),
        )
    }

    pub(super) fn bind_name(&self, vm: &Value, name: &str, data: Value) -> Result<()> {
        let owner = json!({"vm":id(vm)});
        self.create_record(vm, data)?;
        if let Some(old) = self.lookup(name)? {
            let binding = &self.names[id(old)];
            let mut spec = binding["spec"].clone();
            spec["owner"] = owner;
            self.api.mutate("update", binding, json!({"spec":spec}))?;
        } else {
            self.reserve_name(vm, name, json!({}))?;
        }
        Ok(())
    }
    pub(super) fn freeze_vm(&self, vm: &Value) -> Result<Value> {
        let mut spec = vm["spec"].clone();
        spec["frozen"] = json!(true);
        self.api.mutate("update", vm, json!({"spec":spec}))
    }
    pub fn freeze(&self, target: &str) -> Result<()> {
        self.freeze_vm(self.find(target)?)?;
        Ok(())
    }
    pub fn finish_import(&self, vm: &Value, name: String, details: Value) -> Result<()> {
        let result = self
            .freeze_vm(vm)
            .and_then(|vm| self.bind_name(&vm, &name, json!({"details":details})));
        self.finish_publication(vm, result)
    }
    fn finish_publication(&self, vm: &Value, result: Result<()>) -> Result<()> {
        if let Err(e) = result {
            if let Err(cleanup) = self.api.mutate("delete", vm, json!({})) {
                eprintln!(
                    "pasiv: Could not delete {}: {}",
                    id(vm),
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
        validate(name, &self.global)?;
        ensure!(target.lookup(name)?.is_none(), "{name} already exists");
        let mut args = json!({});
        if target.api.namespace != self.api.namespace {
            args["to_namespace"] = json!(target.api.namespace);
        }
        let source = self.find(&from)?;
        let vm = self.api.mutate("copy", source, args)?;
        target.finish_publication(&vm, target.bind_name(&vm, name, json!({"source":from})))?;
        println!("{}", id(&vm));
        Ok(())
    }
    pub fn edit(&self, target: &str, change: impl FnOnce(&mut Value) -> Result<()>) -> Result<()> {
        let vm = self.find(target)?;
        ensure!(!frozen(vm), "cannot change a frozen VM");
        let mut spec = vm["spec"].clone();
        change(&mut spec)?;
        self.api.mutate("update", vm, json!({"spec":spec}))?;
        Ok(())
    }
    pub fn network(&self, target: &str, mode: Uplink) -> Result<()> {
        let vm = self.find(target)?;
        ensure!(!frozen(vm), "cannot change networking on a frozen VM");
        let mut spec = vm["spec"].clone();
        spec["uplink"] = json!(mode);
        self.api.mutate("update", vm, json!({"spec":spec}))?;
        Ok(())
    }
    pub fn link(
        &self,
        target: &str,
        local: Endpoint,
        peer: Option<(String, Endpoint)>,
    ) -> Result<()> {
        let vm = self.find(target)?;
        ensure!(!frozen(vm), "cannot change networking on a frozen VM");
        let mut spec = vm["spec"].clone();
        let key = match local.vlan {
            Some(tag) => format!("{}.{tag}", local.interface),
            None => local.interface.to_string(),
        };
        if let Some((peer, remote)) = peer {
            ensure!(
                local.interface != 0 || spec["uplink"] == "none",
                "Disable the uplink before linking interface 0"
            );
            let mut link = json!({"vm":peer,"interface":remote.interface});
            if let Some(vlan) = remote.vlan {
                link["vlan"] = json!(vlan);
            }
            spec["links"][key] = link;
        } else if let Some(links) = spec["links"].as_object_mut() {
            links.remove(&key);
        }
        self.api.mutate("update", vm, json!({"spec":spec}))?;
        Ok(())
    }
    pub fn run(&self, r: Run) -> Result<()> {
        let name = r.vm.as_str();
        let existing = self.lookup(name)?;
        let new = existing.is_none();
        ensure!(
            new || r.exportable.is_none(),
            "--exportable can only be set when creating a VM"
        );
        let source = if let Some(vm) = existing {
            ensure!(
                !frozen(vm),
                "Cannot start a frozen VM. Use pasiv run NEW_NAME --from {name} to make a copy"
            );
            ensure!(!r.blank, "cannot replace an existing VM");
            if let Some(from) = &r.from {
                ensure!(
                    self.record(vm)["source"].as_str() == Some(from.as_str()),
                    "existing VM has a different source"
                );
            }
            if vm["status"]["state"] == "running" && (r.from.is_some() || !r.command.is_empty()) {
                ensure!(
                    !r.initrd
                        && !r.no_command
                        && !r.linux
                        && !r.systemd
                        && !r.uefi
                        && !r.windows
                        && r.backend.is_none()
                        && r.nested.is_none()
                        && r.guest_checkpoint.is_none()
                        && r.memory_mib.is_none()
                        && r.pmems.is_none()
                        && r.interfaces.is_none()
                        && r.uplink.is_none()
                        && (r.tty.is_none() || !r.command.is_empty()),
                    "cannot reconfigure a running VM"
                );
                if r.command.is_empty() {
                    println!("{}", id(vm));
                    return Ok(());
                }
                ensure!(
                    !r.detach,
                    "Cannot detach a secondary command in a running VM"
                );
                return self.api.process(
                    vm,
                    Guest::Run(Job {
                        args: r.command,
                        tty: r.tty.unwrap_or(true),
                    }),
                    false,
                );
            }
            ensure!(
                vm["status"]["state"] == "stopped",
                "Stop the VM with pasiv stop {name} before running it again"
            );
            Some(vm)
        } else {
            validate(name, &self.global)?;
            ensure!(!r.no_create, not_found(name));
            if r.blank {
                None
            } else if let Some(ref from) = r.from {
                Some(self.find(from)?)
            } else {
                Some(
                    self.lookup("default")?
                        .filter(|vm| frozen(vm))
                        .context("no frozen default VM, use --from or --initrd --blank")?,
                )
            }
        };
        let mut cfg = source.map_or_else(
            || {
                json!({
                    "mode":"linux","init_args":["container"],"backend":"firecracker","nested":false,"tty":false,
                    "volumes":{"root":{}},"disk":{"volume":"root"},"pmems":0,"pmem_links":{},
                    "interfaces":2,"uplink":"none","links":{},"frozen":false,"guest_checkpoint":false,"exportable":true
                })
            },
            |vm| vm["spec"].clone(),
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
        if let Some(mode) = mode {
            if workload_mode(&cfg) != mode {
                cfg["tty"] = json!(false);
            }
            if matches!(mode, "container" | "systemd") {
                cfg["mode"] = json!("linux");
                cfg["init_args"] = json!([mode]);
            } else {
                cfg["mode"] = json!(mode);
                cfg.as_object_mut().unwrap().remove("init_args");
            }
        } else if cfg["mode"] == "linux" && cfg["init_args"].is_null() {
            cfg["init_args"] = json!(["container"]);
        }
        let firmware = matches!(cfg["mode"].as_str(), Some("uefi" | "windows"));
        let temporary = r.initrd
            || r.no_command
            || !r.command.is_empty()
            || (r.tty == Some(true) && workload_mode(&cfg) == "systemd" && !r.systemd);
        let managed = temporary || (!firmware && workload_mode(&cfg) != "systemd");
        if let Some(nested) = r.nested {
            cfg["nested"] = json!(nested);
        }
        if let Some(exportable) = r.exportable {
            cfg["exportable"] = json!(exportable);
        }
        configure_vm(
            &mut cfg,
            r.guest_checkpoint,
            r.memory_mib,
            r.pmems,
            r.interfaces,
        );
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
        if let Some(mode) = r.uplink {
            cfg["uplink"] = json!(mode);
        }
        let foreground = managed && !detach;
        let vm = match source {
            None => self.api.create(&cfg)?,
            Some(vm) if new => self.api.mutate("copy", vm, json!({}))?,
            Some(vm) => vm.clone(),
        };
        // Keep the destination's volumes, links, frozen state and extensions.
        for key in [
            "frozen",
            "links",
            "volumes",
            "disk",
            "pmem_links",
            "extensions",
        ] {
            if let Some(value) = vm["spec"].get(key) {
                cfg[key] = value.clone();
            } else if let Some(spec) = cfg.as_object_mut() {
                spec.remove(key);
            }
        }
        if cfg != vm["spec"]
            && let Err(e) = self.api.mutate("update", &vm, json!({"spec":cfg}))
        {
            if new {
                return self.finish_publication(&vm, Err(e));
            }
            return Err(e);
        }
        if new {
            let data = source.map_or_else(
                || json!({}),
                |_| json!({"source":r.from.as_deref().unwrap_or("default")}),
            );
            self.finish_publication(&vm, self.bind_name(&vm, name, data))?;
        }
        let vm = self.api.start(&vm, r.initrd, temporary && !r.initrd)?;
        if foreground || !command.is_empty() {
            let process = if command.is_empty() {
                Guest::Attach
            } else {
                Guest::Main(Job { args: command, tty })
            };
            self.api.process(&vm, process, detach)?;
        }
        println!("{}", id(&vm));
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
        for vm in &catalog.vms {
            let mut row = catalog.describe(vm);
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
            row["checkpoint"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}
