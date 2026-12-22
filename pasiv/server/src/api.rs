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
    Supervisor(VmControl),
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Namespace,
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
        spec: serde_cbor::Value,
    },
    Update {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
        generation: u64,
        spec: serde_cbor::Value,
    },
    Delete {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
    },
    Replace {
        vm: String,
        #[serde(default)]
        allowed_extensions: Vec<String>,
        from: String,
        if_hash: String,
    },
    Copy {
        vm: String,
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        to_namespace: Option<String>,
    },
    Kill {
        vm: String,
    },
    Cpu {
        vm: String,
        weight: u16,
    },
    Metrics {},
    Vsock {
        vm: String,
        port: u32,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalVolumeRef {
    pub volume: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct VmControl {
    pub vm: String,
    #[serde(flatten)]
    pub op: SupervisorOp,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SupervisorOp {
    Sync {},
    Metrics {},
    Serial {},
    Export {},
    Start {
        #[serde(default)]
        initrd: bool,
        #[serde(default)]
        exec: bool,
    },
    Restore {
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
    },
    Stop {},
    Restart {},
    Pause {},
    Resume {},
    CloneRange {
        source: LocalVolumeRef,
        destination: LocalVolumeRef,
        source_offset: u64,
        destination_offset: u64,
        length: u64,
    },
    Hash {},
    Checkpoint {
        #[serde(default)]
        kind: Capture,
    },
    Discard {
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
        #[serde(default)]
        kind: DiscardKind,
    },
}

#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Capture {
    Disk,
    #[default]
    Full,
}

#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DiscardKind {
    Ram,
    #[default]
    All,
}

fn optional_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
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
            json!({"op":"create","allowed_extensions":["app"],"kind":"vm","spec":{}}),
            json!({"op":"checkpoint","vm":"v","kind":"disk"}),
            json!({"op":"restore","vm":"v","checkpoint":"abc"}),
            json!({"op":"discard","vm":"v","checkpoint":"abc","kind":"ram"}),
            json!({"op":"discard","vm":"v","kind":"ram"}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"app","owner":{"vm":"v"},"data":null}}),
            json!({"op":"update","allowed_extensions":["app"],"kind":"metadata","id":"m","generation":1,"spec":{"extension":"app","owner":"global","data":0}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"tty":true}}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"cpu","vm":"v","weight":0}),
            json!({"op":"cpu","vm":"v","weight":10000}),
            json!({"op":"pause","vm":"v"}),
            json!({"op":"resume","vm":"v"}),
            json!({"op":"restart","vm":"v"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"export","vm":"v"}),
            json!({"op":"hash","vm":"v"}),
            json!({"op":"clone_range","vm":"v","source":{"volume":"root"},"destination":{"volume":"data"},"source_offset":0,"destination_offset":4096,"length":4096}),
            json!({"op":"replace","allowed_extensions":["app"],"vm":"v","from":"q","if_hash":"h"}),
            json!({"op":"copy","vm":"v"}),
            json!({"op":"copy","vm":"v","to_namespace":"other"}),
            json!({"op":"checkpoint","vm":"v"}),
            json!({"op":"sync","vm":"v"}),
            json!({"op":"restore","vm":"v"}),
            json!({"op":"discard","vm":"v"}),
            json!({"op":"vsock","vm":"v","port":1025}),
            json!({"op":"start","vm":"v","exec":true}),
            json!({"op":"start","vm":"v","initrd":true}),
            json!({"op":"delete","allowed_extensions":["app"],"kind":"metadata","id":"m"}),
            json!({"op":"delete","kind":"vm","id":"p"}),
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
    fn supervisor_command_keeps_flat_vm_target() -> anyhow::Result<()> {
        use crate::VmRequest;
        let fields = json!({"namespace":"test","vm":"v","command":{
            "op":"start","initrd":true,"exec":false
        }});
        let request: VmRequest = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
        assert_eq!(request.vm, "v");
        assert!(matches!(
            &request.command,
            SupervisorOp::Start {
                initrd: true,
                exec: false
            }
        ));
        let encoded: Value = serde_cbor::from_slice(&serde_cbor::to_vec(&request)?)?;
        assert_eq!(encoded, fields);
        Ok(())
    }

    #[test]
    fn clone_range_rejects_vm_qualified_endpoints() {
        let local = json!({"volume":"root"});
        let shared = json!({"vm":"peer","volume":"data"});
        for (source, destination) in [(&shared, &local), (&local, &shared), (&shared, &shared)] {
            let fields = json!({
                "op":"clone_range", "vm":"v", "source":source, "destination":destination,
                "source_offset":0, "destination_offset":4096, "length":4096
            });
            assert!(serde_cbor::from_slice::<Request>(&wire(fields)).is_err());
        }
    }

    #[test]
    fn validate_resource_ids() {
        assert!(Kind::Namespace.validate_id("").is_ok());
        assert!(Kind::Namespace.validate_id("x").is_err());
        for kind in [Kind::Vm, Kind::Metadata] {
            assert!(kind.validate_id("").is_err());
            assert!(kind.validate_id("x").is_ok());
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
            json!({"op":"create","kind":"vm","id":"v","spec":{}}),
            json!({"op":"get_by_name","extension":"app","name":"key","kind":"metadata"}),
            json!({"op":"create","id":null,"spec":{}}),
            json!({"op":"update","vm":"v","id":"v","generation":1,"spec":{}}),
            json!({"op":"update","extension":"app","generation":1,"spec":{}}),
            json!({"op":"update","metadata":"m","extension":"app","name":"key","generation":1,"spec":{}}),
            json!({"op":"get","id":"v","vm":null}),
            json!({"op":"get","extension":"app"}),
            json!({"op":"get","metadata":"m","name":"n","extension":"app"}),
            json!({"op":"metrics","id":"v"}),
            json!({"op":"start","vm":"v","watch":false}),
            json!({"op":"kill","vm":"v","id":"v"}),
            json!({"op":"cpu","vm":"v","weight":-1}),
            json!({"op":"cpu","vm":"v","weight":1.5}),
            json!({"op":"cpu","vm":"v","weight":true}),
            json!({"op":"export","id":"v"}),
            json!({"op":"replace","vm":"v","from":"q"}),
            json!({"op":"hash","id":"v"}),
            json!({"op":"copy","id":"v"}),
            json!({"op":"copy","vm":"v","to_namespace":null}),
            json!({"op":"copy","vm":"v","to_namespace":1}),
            json!({"op":"export","vm":"v","path":"disk"}),
            json!({"op":"copy","vm":"v","fresh":true}),
            json!({"op":"suspend","vm":"v"}),
            json!({"op":"resume","id":"v"}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":true}),
            json!({"op":"attach","vm":"v"}),
            json!({"op":"exec","vm":"v","args":["sh"]}),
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
