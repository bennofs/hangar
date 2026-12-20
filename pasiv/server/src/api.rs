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
            json!({"op":"create","kind":"vm","spec":{"checkpoint":"disk"}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"app","owner":{"vm":"v"},"data":null}}),
            json!({"op":"update","allowed_extensions":["app"],"kind":"metadata","id":"m","generation":1,"spec":{"extension":"app","owner":"global","data":0}}),
            json!({"op":"update","kind":"pod","id":"p","generation":1,"spec":{"links":[],"frozen":false}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"tty":true}}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"kill","pod":"p"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"export","vm":"v"}),
            json!({"op":"hash","pod":"p"}),
            json!({"op":"replace","allowed_extensions":["app"],"pod":"p","from":"q","if_hash":"h"}),
            json!({"op":"copy","pod":"p"}),
            json!({"op":"copy","pod":"p","to_namespace":"other"}),
            json!({"op":"checkpoint","pod":"p"}),
            json!({"op":"sync","vm":"v"}),
            json!({"op":"restore","pod":"p"}),
            json!({"op":"discard","pod":"p"}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":true}),
            json!({"op":"start","pod":"p","exec":true}),
            json!({"op":"start","pod":"p","initrd":true}),
            json!({"op":"delete","allowed_extensions":["app"],"kind":"metadata","id":"m"}),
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
    fn validate_resource_ids() {
        assert!(Kind::Namespace.validate_id("").is_ok());
        assert!(Kind::Namespace.validate_id("x").is_err());
        for kind in [Kind::Vm, Kind::Pod, Kind::Metadata] {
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
            json!({"op":"export","pod":"p"}),
            json!({"op":"replace","pod":"p","from":"q"}),
            json!({"op":"hash","vm":"v"}),
            json!({"op":"copy","vm":"v"}),
            json!({"op":"copy","pod":"p","to_namespace":null}),
            json!({"op":"copy","pod":"p","to_namespace":1}),
            json!({"op":"export","vm":"v","path":"disk"}),
            json!({"op":"copy","pod":"p","fresh":true}),
            json!({"op":"suspend","pod":"p"}),
            json!({"op":"resume","pod":"p"}),
            json!({"op":"exec","vm":"v"}),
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
