//! Public wire types from pasiv/server/src/request.rs, Git blob
//! 7c8c01adc588ad10e13d6e553aa6fa4da97e2fbe.
//! Use Inlet’s re-export of serde_cbor::Value.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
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
        kind: Kind,
        spec: inlet_weir::Value,
    },
    Update {
        kind: Kind,
        id: String,
        generation: u64,
        spec: inlet_weir::Value,
    },
    Delete {
        kind: Kind,
        id: String,
    },
    Metrics {},
    Exec {
        vm: String,
        args: Vec<String>,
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
    Metrics {
        vm: String,
    },
    Serial {
        vm: String,
    },
    Start {
        pod: String,
    },
    Resume {
        pod: String,
    },
    Stop {
        pod: String,
    },
    Kill(KillTarget),
    Copy {
        pod: String,
        #[serde(default)]
        fresh: bool,
    },
    Suspend {
        pod: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum KillTarget {
    Pod { pod: String },
    Vm { vm: String },
}
