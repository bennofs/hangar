//! Public wire types from pasiv/server/src/main.rs.
//! Use Weirwall’s re-export of serde_cbor::Value.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use weirwall_weir::Value;

#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    #[serde(default)]
    pub namespace: String,
    pub version: u8,
    #[serde(flatten)]
    pub op: Operation,
}

// Metrics can address either the namespace or a supervised VM.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Operation {
    Broker(BrokerOp),
    Supervisor(SupervisorOp),
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Namespace,
    Vm,
    Metadata,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum BrokerOp {
    Bind {
        vm: String,
        incarnation: String,
        client: String,
    },
    Unbind {
        vm: String,
        incarnation: String,
        client: String,
    },
    ListBindings {
        client: String,
    },
    ListNamespaces {
        prefix: Option<String>,
    },
    Get {
        kind: Kind,
        id: String,
        #[serde(default)]
        watch: bool,
    },
    GetByName {
        extension: String,
        name: String,
        #[serde(default)]
        watch: bool,
    },
    Create {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        spec: weirwall_weir::Value,
    },
    Update {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
        generation: u64,
        spec: weirwall_weir::Value,
    },
    Delete {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
    },
    Metrics {},
    Replace {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        vm: String,
        from: String,
        if_hash: String,
    },
    Copy {
        vm: String,
        #[serde(
            default,
            deserialize_with = "destination",
            skip_serializing_if = "Option::is_none"
        )]
        to_namespace: Option<String>,
    },
    Vsock {
        vm: String,
        port: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckpointVolumeRef {
    #[serde(
        default,
        deserialize_with = "destination",
        skip_serializing_if = "Option::is_none"
    )]
    vm: Option<String>,
    volume: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalVolumeRef {
    volume: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SupervisorOp {
    Sync {
        vm: String,
    },
    Metrics {
        vm: String,
    },
    Serial {
        vm: String,
    },
    Export {
        vm: String,
    },
    Start {
        vm: String,
        #[serde(default)]
        initrd: bool,
        #[serde(default)]
        exec: bool,
    },
    Restore {
        vm: String,
        #[serde(
            default,
            deserialize_with = "destination",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reseed: bool,
        #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
        data: Option<Vec<u8>>,
    },
    // Later commands on this stream carry no VM or namespace. Pasiv applies
    // them to this VM, so only the first item needs authorization.
    Attach {
        vm: String,
    },
    Reset {
        vm: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reseed: bool,
        #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
        data: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pmem_links: BTreeMap<String, Value>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        prepare: bool,
    },
    Stop {
        vm: String,
    },
    Kill {
        vm: String,
    },
    Restart {
        vm: String,
    },
    Pause {
        vm: String,
    },
    Resume {
        vm: String,
    },
    CloneRange {
        vm: String,
        source: LocalVolumeRef,
        destination: LocalVolumeRef,
        source_offset: u64,
        destination_offset: u64,
        length: u64,
    },
    Hash {
        vm: String,
    },
    Checkpoint {
        vm: String,
        #[serde(default)]
        kind: CheckpointKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        volumes: Option<Vec<CheckpointVolumeRef>>,
    },
    Discard {
        vm: String,
        #[serde(
            default,
            deserialize_with = "destination",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
        #[serde(default)]
        kind: DiscardKind,
    },
}

fn destination<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CheckpointKind {
    #[default]
    Full,
    Disk,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DiscardKind {
    #[default]
    All,
    Ram,
}
