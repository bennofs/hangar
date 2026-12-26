mod pasiv;

use futures_util::future::{Either, select};
use pasiv::{BrokerOp, Operation, Request};
use std::pin::pin;
use weirwall_weir::{Bytes, Context, Denial, Value, from_slice, to_vec};

fn namespace_prefix<'a>(configuration: &'a Value, sub: Option<&'a str>) -> Option<&'a str> {
    let prefix = match configuration {
        Value::Null => sub.filter(|s| !s.contains("::"))?,
        Value::Text(mode) if mode == "oidc" => sub.filter(|s| !s.contains("::"))?,
        Value::Map(fields) if fields.len() == 1 => {
            let Value::Text(prefix) = fields.get(&Value::Text("static".into()))? else {
                return None;
            };
            prefix.as_str()
        }
        _ => return None,
    };
    // Leave room for the delimiter and at least one byte of namespace.
    (prefix.len() <= 252 && !prefix.trim().is_empty() && !prefix.ends_with(':')).then_some(prefix)
}

fn authorize(configuration: &Value, sub: Option<&str>, input: Bytes) -> Option<Bytes> {
    let prefix = namespace_prefix(configuration, sub)?;
    if input.len() > 4 << 20 {
        return None;
    }
    let req = from_slice::<Request>(&input).ok()?;
    if req.version != 1 {
        return None;
    }
    let owned = |ns: &str| {
        ns.len() <= 255
            && ns
                .strip_prefix(prefix)
                .and_then(|s| s.strip_prefix("::"))
                .is_some_and(|suffix| !suffix.trim().is_empty())
    };
    if let Operation::Broker(BrokerOp::ListNamespaces { .. }) = &req.op {
        if !req.namespace.is_empty() && !owned(&req.namespace) {
            return None;
        }
        // Listing spans namespaces. Only the trusted prefix may reach Pasiv.
        // Flattened structs produce indefinite maps. The broker reads a
        // definite-length request before handing off any trailing stream.
        #[derive(serde::Serialize)]
        struct List<'a> {
            version: u8,
            namespace: &'a str,
            op: &'a str,
            prefix: &'a str,
        }
        return to_vec(&List {
            version: req.version,
            namespace: &req.namespace,
            op: "list_namespaces",
            prefix,
        })
        .ok();
    }
    if let Operation::Broker(BrokerOp::Copy {
        to_namespace: Some(ns),
        ..
    }) = &req.op
        && !owned(ns)
    {
        return None;
    }
    if let Operation::Broker(BrokerOp::Vsock { port, .. }) = req.op
        && port != 1025
    {
        return None;
    }
    owned(&req.namespace).then_some(input)
}

pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    let env = ctx.env();
    let input = authorize(
        &env.configuration,
        env.user.as_ref().map(|u| u.sub.as_str()),
        input,
    )
    .ok_or_else(|| Denial::new(403, "authorization denied"))?;

    // Pasiv handles exactly one operation per connection.
    let connection = ctx.open("pasiv");
    connection.send(input);
    loop {
        match select(pin!(ctx.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((result, _)) => match result? {
                Some(data) => ctx.respond(data),
                None => return Ok(()),
            },
        }
    }
}

weirwall_weir::export!(handle);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn allowed(sub: &str, input: &[u8]) -> bool {
        authorize(&Value::Null, Some(sub), input.to_vec()).is_some()
    }

    fn config(value: serde_json::Value) -> Value {
        from_slice(&to_vec(&value).unwrap()).unwrap()
    }

    #[test]
    fn bindings_are_scoped_to_the_owner() {
        for op in ["bind", "unbind", "list_bindings"] {
            let mut request =
                json!({"op":op,"version":1,"namespace":"alice::test","client":"pasiv-nix"});
            if op != "list_bindings" {
                request["vm"] = json!("01");
                request["incarnation"] = json!("token");
            }
            let bytes = to_vec(&request).unwrap();
            assert!(allowed("alice", &bytes));
            assert!(!allowed("bob", &bytes));
        }
    }

    #[test]
    fn list_uses_only_the_configured_prefix() {
        for (configuration, sub, expected) in [
            (Value::Null, Some("alice"), "alice"),
            (config(json!("oidc")), Some("alice"), "alice"),
            (config(json!({"static":"org::team"})), None, "org::team"),
            (
                config(json!({"static":"org::team"})),
                Some("bob"),
                "org::team",
            ),
        ] {
            for request in [
                json!({"version":1,"op":"list_namespaces"}),
                json!({"version":1,"op":"list_namespaces","namespace":"","prefix":null}),
                json!({"version":1,"op":"list_namespaces","prefix":"other"}),
            ] {
                let sent = authorize(&configuration, sub, to_vec(&request).unwrap()).unwrap();
                assert_eq!(sent[0], 0xa4);
                assert_eq!(
                    from_slice::<Value>(&sent).unwrap(),
                    config(
                        json!({"version":1,"op":"list_namespaces","namespace":"","prefix":expected})
                    )
                );
            }
        }
    }

    #[test]
    fn list_requires_a_valid_prefix_and_request() {
        let list = to_vec(&json!({"version":1,"op":"list_namespaces"})).unwrap();
        assert!(authorize(&Value::Null, None, list.clone()).is_none());
        for invalid in [
            json!("unknown"),
            json!({"static":" "}),
            json!({"static":"team:"}),
            json!({"static":true}),
            json!({"static":"ok","extra":true}),
        ] {
            assert!(authorize(&config(invalid), Some("alice"), list.clone()).is_none());
        }
        for request in [
            json!({"version":2,"op":"list_namespaces"}),
            json!({"version":1,"op":"list_namespaces","extra":true}),
            json!({"version":1,"op":"list_namespaces","namespace":"bob::n"}),
            json!({"version":1,"op":"metrics"}),
        ] {
            assert!(!allowed("alice", &to_vec(&request).unwrap()));
        }
    }

    #[test]
    fn static_copy_checks_both_nested_namespaces() {
        let configuration = config(json!({"static":"org::team"}));
        let copy = |src: &str, dest: &str| {
            let input = to_vec(
                &json!({"version":1,"namespace":src,"op":"copy","vm":"p","to_namespace":dest}),
            )
            .unwrap();
            authorize(&configuration, None, input).is_some()
        };
        let src = "org::team::src::nested";
        assert!(copy(src, "org::team::dest::a::b"));
        for invalid in [
            "org::team",
            "org::team:: ",
            "org::team2::dest",
            "org::other::n",
        ] {
            assert!(!copy(src, invalid));
            assert!(!copy(invalid, src));
        }
    }

    #[test]
    fn copy_requires_both_namespaces_to_belong_to_the_subject() {
        let copy = |src: &str, dest: &str| {
            allowed(
                "alice",
                &to_vec(
                    &json!({"version":1,"namespace":src,"op":"copy","vm":"p","to_namespace":dest}),
                )
                .unwrap(),
            )
        };
        assert!(copy("alice::src", "alice::dest::nested"));
        for invalid in [
            "bob::dest",
            "dest",
            "alice:: ",
            &format!("alice::{}", "x".repeat(249)),
        ] {
            assert!(!copy("alice::src", invalid));
            assert!(!copy(invalid, "alice::dest"));
        }
    }

    #[test]
    fn exact_namespace() {
        for (sub, ns) in [
            ("", "::default"),
            ("alice", "Alice::default"),
            ("alice", "alice2::default"),
            ("alice", "alice::"),
            ("alice", "alice:: "),
            ("alice:", "alice:::team"),
            ("alice::team", "alice::team::default"),
            ("alice", "default"),
            ("bob", "alice::bob"),
            ("alice", &format!("alice::{}", "x".repeat(249))),
        ] {
            assert!(!allowed(
                sub,
                &to_vec(&json!({"version":1,"namespace":ns,"op":"get","kind":"namespace","id":""}))
                    .unwrap()
            ));
        }
    }

    #[test]
    fn accepts_operation_specific_bodies() {
        for mut req in [
            json!({"op":"get","kind":"namespace","id":""}),
            json!({"op":"get","kind":"vm","id":"p","watch":true}),
            json!({"op":"get","kind":"vm","id":"v"}),
            json!({"op":"get","kind":"metadata","id":"m"}),
            json!({"op":"get_by_name","extension":"e","name":"n"}),
            json!({"op":"create","kind":"vm","spec":{"mode":"linux","init_args":["container"]}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"uplink":"shared"}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"e","owner":{"vm":"p"},"data":{}}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"e","name":"n","owner":"global","data":{}}}),
            json!({"op":"update","kind":"metadata","id":"m","generation":1,"spec":{"extension":"e","owner":"global","data":{}}}),
            json!({"op":"update","kind":"vm","id":"p","generation":1,"spec":{"frozen":false,"links":{}}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{}}),
            json!({"op":"update","kind":"vm","id":"p","generation":1,"spec":{}}),
            json!({"op":"start","vm":"p"}),
            json!({"op":"start","vm":"p","exec":true}),
            json!({"op":"start","vm":"p","initrd":true}),
            json!({"op":"clone_range","vm":"v","source":{"volume":"result"},"destination":{"volume":"store"},"source_offset":0,"destination_offset":4096,"length":4096}),
            json!({"op":"hash","vm":"p"}),
            json!({"op":"attach","vm":"p"}),
            json!({"op":"reset","vm":"p","reseed":true,"data":"task","pmem_links":{"1":{"vm":"v","volume":"b"}}}),
            json!({"op":"replace","vm":"p","from":"q","if_hash":"h"}),
            json!({"op":"restore","vm":"p"}),
            json!({"op":"restore","vm":"p","reseed":true}),
            json!({"op":"restore","vm":"p","checkpoint":"id"}),
            json!({"op":"restore","vm":"p","checkpoint":"id","reseed":true}),
            json!({"op":"restore","vm":"p","data":"task"}),
            json!({"op":"restore","vm":"p","checkpoint":"id","reseed":true,"data":"task"}),
            json!({"op":"discard","vm":"p","checkpoint":"id","kind":"ram"}),
            json!({"op":"checkpoint","vm":"p"}),
            json!({"op":"checkpoint","vm":"p","kind":"full"}),
            json!({"op":"checkpoint","vm":"p","kind":"disk"}),
            json!({"op":"checkpoint","vm":"p","volumes":[{"volume":"logs"},{"vm":"0000a","volume":"data"}]}),
            json!({"op":"checkpoint","vm":"p","volumes":[]}),
            json!({"op":"discard","vm":"p"}),
            json!({"op":"discard","vm":"p","kind":"all"}),
            json!({"op":"discard","vm":"p","kind":"ram"}),
            json!({"op":"stop","vm":"p"}),
            json!({"op":"pause","vm":"p"}),
            json!({"op":"resume","vm":"p"}),
            json!({"op":"update","kind":"vm","id":"p","generation":1,"spec":{"cpu_weight":0}}),
            json!({"op":"restart","vm":"p"}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"delete","kind":"vm","id":"p"}),
            json!({"op":"delete","kind":"metadata","id":"m"}),
            json!({"op":"copy","vm":"p"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"sync","vm":"v"}),
            json!({"op":"serial","vm":"v"}),
            json!({"op":"export","vm":"v"}),
            json!({"op":"vsock","vm":"v","port":1025}),
        ] {
            req["namespace"] = json!("alice::default");
            req["version"] = json!(1);
            assert!(allowed("alice", &to_vec(&req).unwrap()), "{req}");
            req["extra"] = json!(false);
            assert!(!allowed("alice", &to_vec(&req).unwrap()), "{req}");
        }
    }

    #[test]
    fn restore_accepts_binary_data() {
        let mut req =
            config(json!({"version":1,"namespace":"alice::default","op":"restore","vm":"p"}));
        let Value::Map(fields) = &mut req else {
            unreachable!()
        };
        fields.insert(Value::Text("data".into()), Value::Bytes(vec![0, 1, 255]));
        let bytes = to_vec(&req).unwrap();
        // The original request reaches Pasiv unchanged.
        assert_eq!(
            authorize(&Value::Null, Some("alice"), bytes.clone()),
            Some(bytes.clone())
        );
        assert!(!allowed("bob", &bytes));
    }

    #[test]
    fn leaves_resource_rules_to_pasiv() {
        for mut req in [
            json!({"op":"create","kind":"vm","spec":{"extensions":{"e/path":[1,null]}},"allowed_extensions":["e"]}),
            json!({"op":"update","kind":"metadata","id":"m","generation":1,"spec":{},"allowed_extensions":["e"]}),
            json!({"op":"delete","kind":"metadata","id":"m","allowed_extensions":["e"]}),
            json!({"op":"replace","vm":"p","from":"q","if_hash":"h","allowed_extensions":["e","f"]}),
            json!({"op":"get","kind":"namespace","id":"p"}),
            json!({"op":"get","kind":"vm","id":""}),
            json!({"op":"update","kind":"namespace","id":"","generation":1,"spec":{}}),
            json!({"op":"delete","kind":"vm","id":"v"}),
            json!({"op":"delete","kind":"vm","id":""}),
        ] {
            req["namespace"] = json!("alice::default");
            req["version"] = json!(1);
            let bytes = to_vec(&req).unwrap();
            assert!(allowed("alice", &bytes));
            assert!(!allowed("bob", &bytes));
        }
    }

    #[test]
    fn rejects_unknown_or_malformed_requests() {
        for mut req in [
            json!({"op":"clone_range","vm":"v","source":{"vm":"other","volume":"result"},"destination":{"volume":"store"},"source_offset":0,"destination_offset":4096,"length":4096}),
            json!({"op":"unknown"}),
            json!({"op":"cpu","vm":"p","weight":100}),
            json!({"op":"delete","kind":"metadata","id":"m","allowed_extensions":"e"}),
            json!({"op":"copy","vm":"p","allowed_extensions":["e"]}),
            json!({"op":"export","id":"p"}),
            json!({"op":"get"}),
            json!({"op":"get","kind":"namespace"}),
            json!({"op":"get","extension":"e","name":"n"}),
            json!({"op":"get_by_name","name":"n"}),
            json!({"op":"create_metadata","extension":"e","spec":{}}),
            json!({"op":"checkpoint","vm":"p","kind":"ram"}),
            json!({"op":"checkpoint","vm":"p","volumes":["logs"]}),
            json!({"op":"discard","vm":"p","kind":"disk"}),
            json!({"op":"restore","vm":"p","reseed":"yes"}),
            json!({"op":"restore","vm":"p","reseed":null}),
            json!({"op":"restore","vm":"p","data":{"a":1}}),
            json!({"op":"restore","vm":"p","data":true}),
            json!({"op":"update","kind":"vm","id":"v","spec":{}}),
            json!({"op":"suspend","id":"p"}),
            json!({"op":"resume","id":"p"}),
            json!({"op":"copy","vm":"p","fresh":true}),
            json!({"op":"copy","vm":"p","to_namespace":null}),
            json!({"op":"create","spec":{"copy_ram":true}}),
            json!({"op":"get","extra":false}),
            json!({"op":"create","spec":{"mode":"other"}}),
            json!({"op":"create","spec":{"interfaces":256}}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":false}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":true,"tty":true}),
            json!({"op":"vsock","vm":"v","port":1024}),
            json!({"op":"vsock","vm":"v","port":-1}),
            json!({"op":"start","id":"v"}),
            json!({"op":"kill","id":"p","vm":"v"}),
            json!({"op":"metrics","id":"p"}),
            json!({"op":"get","name":"n"}),
            json!({"op":"create"}),
            json!({"op":"update","vm":"v","spec":{}}),
            json!({"op":"update","id":"p","vm":"v","generation":1,"spec":{}}),
            json!({"op":"update","name":"n","generation":1,"spec":{}}),
            json!({"op":"update","metadata":"m","generation":1}),
            json!({"op":"get","target":{"id":"p"}}),
            json!({"op":"replace","vm":"p"}),
            json!({"op":"delete","metadata":"m","generation":1}),
        ] {
            req["namespace"] = json!("alice::n");
            req["version"] = json!(1);
            assert!(!allowed("alice", &to_vec(&req).unwrap()));
        }
        let get = to_vec(
            &json!({"op":"get","kind":"namespace","id":"","namespace":"alice::n","version":1}),
        )
        .unwrap();
        for bytes in [
            to_vec(
                &json!({"op":"get","kind":"namespace","id":"","namespace":"alice::n","version":2}),
            )
            .unwrap(),
            b"\xa4gversion\x01bopcgetinamespacehalice::ninamespacehalice::n".to_vec(),
            [get, vec![0]].concat(),
            vec![0xff],
        ] {
            assert!(!allowed("alice", &bytes));
        }
    }
}
