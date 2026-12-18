use super::{Machine, MetadataSpec, PodSpec};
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

impl Kind {
    pub fn validate_id(self, id: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            matches!(self, Self::Namespace) == id.is_empty(),
            "only namespace requires an empty id"
        );
        Ok(())
    }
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
        spec: serde_cbor::Value,
    },
    Update {
        kind: Kind,
        id: String,
        generation: u64,
        spec: serde_cbor::Value,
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

pub(crate) enum Lookup {
    Id(Kind, String),
    Named { extension: String, name: String },
}

pub(crate) enum MetadataOp {
    Create(MetadataSpec),
    Update {
        id: String,
        generation: u64,
        spec: MetadataSpec,
    },
    Delete {
        metadata: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SupervisorOp {
    Metrics { vm: String },
    Serial { vm: String },
    Start { pod: String },
    Restore { pod: String },
    Stop { pod: String },
    Kill(KillTarget),
    Copy { pod: String },
    Checkpoint { pod: String },
    Discard { pod: String },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum KillTarget {
    Pod { pod: String },
    Vm { vm: String },
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Replacement {
    Pod {
        generation: u64,
        spec: PodSpec,
    },
    Vm {
        vm: String,
        generation: u64,
        spec: Machine,
    },
}

// Only the private pod socket accepts prepared definition changes.
#[derive(Serialize, Deserialize)]
pub(crate) enum PodCommand {
    Control(SupervisorOp),
    Add(Machine),
    Replace(Replacement),
    Remove,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn wire(mut fields: Value) -> Vec<u8> {
        fields["namespace"] = json!("test");
        fields["version"] = json!(1);
        serde_cbor::to_vec(&fields).unwrap()
    }

    #[test]
    fn flat_requests_round_trip() {
        for fields in [
            json!({"op":"get","kind":"namespace","id":""}),
            json!({"op":"get_by_name","extension":"app","name":"key","watch":true}),
            json!({"op":"get","kind":"vm","id":"v"}),
            json!({"op":"create","kind":"vm","spec":{}}),
            json!({"op":"create","kind":"vm","spec":{"pod":"p"}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"app","owner":{"vm":"v"},"data":null}}),
            json!({"op":"update","kind":"metadata","id":"m","generation":1,"spec":{"extension":"app","owner":"global","data":0}}),
            json!({"op":"update","kind":"pod","id":"p","generation":1,"spec":{"links":[],"frozen":false}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"tty":true}}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"kill","pod":"p"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"copy","pod":"p"}),
            json!({"op":"checkpoint","pod":"p"}),
            json!({"op":"restore","pod":"p"}),
            json!({"op":"discard","pod":"p"}),
            json!({"op":"exec","vm":"v","args":["sh"]}),
            json!({"op":"delete","kind":"metadata","id":"m"}),
            json!({"op":"delete","kind":"pod","id":"p"}),
        ] {
            let req: Request = serde_cbor::from_slice(&wire(fields.clone()))
                .unwrap_or_else(|e| panic!("{fields}: {e}"));
            let bytes = serde_cbor::to_vec(&req).unwrap();
            let map: Value = serde_cbor::from_slice(&bytes).unwrap();
            for (key, value) in fields.as_object().unwrap() {
                if key == "spec" {
                    for (field, expected) in value.as_object().unwrap() {
                        assert_eq!(map[key][field], *expected);
                    }
                } else {
                    assert_eq!(map[key], *value);
                }
            }
            serde_cbor::from_slice::<Request>(&bytes).unwrap();
        }
    }

    #[test]
    fn ids_and_vm_specs() {
        assert!(Kind::Namespace.validate_id("").is_ok());
        assert!(Kind::Namespace.validate_id("x").is_err());
        for kind in [Kind::Vm, Kind::Pod, Kind::Metadata] {
            assert!(kind.validate_id("").is_err());
            assert!(kind.validate_id("x").is_ok());
        }
        let spec: crate::VmSpec = serde_json::from_value(json!({"pod":"p","tty":true})).unwrap();
        assert_eq!(spec.pod.as_deref(), Some("p"));
        assert!(spec.machine.tty);
        assert_eq!(spec.machine.interfaces, 5);
        assert!(serde_json::from_value::<crate::VmSpec>(json!({"pod":"p","extra":0})).is_err());
    }

    #[test]
    fn broker_checks_update_specs_before_lookup() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        for fields in [
            json!({"kind":"vm","id":"v","spec":{"links":[],"frozen":false}}),
            json!({"kind":"pod","id":"p","spec":{}}),
            json!({"kind":"metadata","id":"m","spec":{}}),
            json!({"kind":"metadata","id":"m","spec":{"extension":"app","owner":"global","data":0,"extra":false}}),
        ] {
            let mut request = fields.clone();
            request["op"] = json!("update");
            request["generation"] = json!(1);
            let r: Request = serde_cbor::from_slice(&wire(request)).unwrap();
            let Operation::Broker(BrokerOp::Update {
                kind,
                id,
                generation,
                spec,
            }) = r.op
            else {
                panic!()
            };
            let err = crate::update(&mut c, "test", kind, id, generation, spec).unwrap_err();
            assert!(err.is::<serde_cbor::Error>(), "{fields}: {err}");
        }
        let err = crate::update(
            &mut c,
            "test",
            Kind::Namespace,
            String::new(),
            1,
            serde_cbor::Value::Null,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "cannot update namespace");
    }

    #[test]
    fn private_commands_round_trip() {
        for command in [
            PodCommand::Control(SupervisorOp::Copy { pod: "p".into() }),
            PodCommand::Add(Machine::default()),
            PodCommand::Replace(Replacement::Pod {
                generation: 1,
                spec: PodSpec::default(),
            }),
            PodCommand::Replace(Replacement::Vm {
                vm: "v".into(),
                generation: 2,
                spec: Machine::default(),
            }),
            PodCommand::Remove,
        ] {
            let request = crate::PodRequest {
                namespace: "test".into(),
                pod: "p".into(),
                command,
            };
            let bytes = serde_cbor::to_vec(&request).unwrap();
            assert!(serde_cbor::from_slice::<Request>(&bytes).is_err());
            let decoded: crate::PodRequest = serde_cbor::from_slice(&bytes).unwrap();
            assert_eq!(serde_cbor::to_vec(&decoded).unwrap(), bytes);
        }
    }

    #[test]
    fn reject_invalid_fields_before_dispatch() {
        for fields in [
            json!({"op":"get","kind":"namespace"}),
            json!({"op":"get","kind":"vm","id":"v","fresh":false}),
            json!({"op":"get","vm":"v"}),
            json!({"op":"get","extension":"app","name":"key"}),
            json!({"op":"create_metadata","extension":"app","spec":{"owner":"global","data":0}}),
            json!({"op":"create","kind":"vm","pod":"p","spec":{}}),
            json!({"op":"get_by_name","extension":"app","name":"key","kind":"metadata"}),
            json!({"op":"create","pod":null,"spec":{}}),
            json!({"op":"update","vm":"v","pod":"p","generation":1,"spec":{}}),
            json!({"op":"update","extension":"app","generation":1,"spec":{}}),
            json!({"op":"update","metadata":"m","extension":"app","name":"key","generation":1,"spec":{}}),
            json!({"op":"get","pod":"p","vm":null}),
            json!({"op":"get","extension":"app"}),
            json!({"op":"get","metadata":"m","name":"n","extension":"app"}),
            json!({"op":"metrics","pod":"p"}),
            json!({"op":"start","pod":"p","watch":false}),
            json!({"op":"kill","vm":"v","pod":"p"}),
            json!({"op":"copy","vm":"v"}),
            json!({"op":"copy","pod":"p","fresh":true}),
            json!({"op":"suspend","pod":"p"}),
            json!({"op":"resume","pod":"p"}),
            json!({"op":"exec","vm":"v"}),
            json!({"op":"attach","vm":"v","tty":false}),
            json!({"op":"create","spec":{},"generation":null}),
            json!({"op":"create","vm":"v","spec":{}}),
            json!({"op":"update","vm":"v","spec":{}}),
            json!({"op":"update","vm":"v","generation":1,"spec":{},"watch":false}),
            json!({"op":"delete","metadata":"m","name":null}),
        ] {
            assert!(
                serde_cbor::from_slice::<Request>(&wire(fields.clone())).is_err(),
                "{fields}"
            );
        }
    }
}
