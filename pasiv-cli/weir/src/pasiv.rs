//! Wire types copied from pasiv/server/src/main.rs at
//! hangar revision 83cfe59324c165276cf920171c95b185f82f8a5d.
//! Only visibility changed. Keep protocol updates explicit.
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Backend {
    #[default]
    Firecracker,
    CloudHypervisor,
}
#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum BootMode {
    #[default]
    Initrd,
    Container,
    Systemd,
    Uefi,
    Windows,
}
type Link = [(String, u8); 2];

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodSpec {
    frozen: bool,
    pub links: Vec<Link>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Machine {
    backend: Backend,
    mode: BootMode,
    args: Vec<String>,
    tty: bool,
    stop_on_exit: bool,
    copy_ram: bool,
    uplink: bool,
    #[serde(default = "five")]
    interfaces: u8,
    #[serde(skip)]
    cpus: u16,
    #[serde(skip)]
    memory: u64,
}
fn five() -> u8 {
    5
}
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Owner {
    #[default]
    Global,
    Pod(String),
    Vm(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataSpec {
    pub owner: Owner,
    data: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Spec {
    Pod(PodSpec),
    Metadata(MetadataSpec),
    Vm(Machine),
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub namespace: String,
    pub version: u8,
    pub op: String,
    #[serde(default)]
    fresh: bool,
    #[serde(default)]
    watch: bool,
    metadata: Option<String>,
    name: Option<String>,
    extension: Option<String>,
    pub spec: Option<Spec>,
    pod: Option<String>,
    vm: Option<String>,
    generation: Option<u64>,
    args: Option<Vec<String>>,
    tty: Option<bool>,
}
