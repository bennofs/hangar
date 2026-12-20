//! Public wire types from pasiv/server/src/api.rs, Git blob
//! 29bcdc799834704b9b3cbb29b98dce2cc52f1cbf.
//! Use Weirwall’s re-export of serde_cbor::Value.
use serde::{Deserialize, Serialize};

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
    Pod,
    Vm,
    Metadata,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum BrokerOp {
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
    Exec {
        vm: String,
        args: Vec<String>,
        main: bool,
        #[serde(default)]
        tty: bool,
    },
    Attach {
        vm: String,
    },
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
        pod: String,
        #[serde(default)]
        initrd: bool,
        #[serde(default)]
        exec: bool,
    },
    Restore {
        pod: String,
    },
    Stop {
        pod: String,
    },
    Kill(KillTarget),
    Hash {
        pod: String,
    },
    Replace {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        pod: String,
        from: String,
        if_hash: String,
    },
    Copy {
        pod: String,
        #[serde(
            default,
            deserialize_with = "destination",
            skip_serializing_if = "Option::is_none"
        )]
        to_namespace: Option<String>,
    },
    Checkpoint {
        pod: String,
    },
    Discard {
        pod: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum KillTarget {
    Pod { pod: String },
    Vm { vm: String },
}

fn destination<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
