mod pasiv;

use futures_util::future::{Either, select};
use inlet_weir::{Bytes, Session, UpstreamResponse, from_slice};
use pasiv::Request;
use std::pin::pin;

fn allowed(sub: &str, input: &[u8]) -> bool {
    if sub.trim().is_empty() || sub.contains("::") || sub.ends_with(':') || input.len() > 4 << 20 {
        return false;
    }
    let Ok(req) = from_slice::<Request>(input) else {
        return false;
    };
    let owned = |ns: &str| {
        ns.len() <= 255
            && ns
                .split_once("::")
                .is_some_and(|(owner, suffix)| owner == sub && !suffix.trim().is_empty())
    };
    req.version == 1
        && owned(&req.namespace)
        && match req.op {
            pasiv::Operation::Supervisor(pasiv::SupervisorOp::Copy {
                to_namespace: Some(ns),
                ..
            }) => owned(&ns),
            _ => true,
        }
}

pub async fn handle(session: &Session, input: Bytes) {
    if !session
        .env()
        .user
        .is_some_and(|user| allowed(&user.sub, &input))
    {
        return session.deny(403, "authorization denied");
    }

    // Pasiv handles exactly one operation per connection.
    let connection = session.open("pasiv");
    connection.send(input);
    loop {
        match select(pin!(session.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((UpstreamResponse::Data(data), _)) => session.respond(data),
            Either::Right((UpstreamResponse::End, _)) => return,
            Either::Right((UpstreamResponse::Denied { code, message }, _)) => {
                return session.deny(code, message);
            }
            Either::Right((UpstreamResponse::Error, _)) => {
                return session.deny(502, "upstream error");
            }
        }
    }
}

inlet_weir::export!(handle);

#[cfg(test)]
mod tests {
    use super::*;
    use inlet_weir::to_vec;
    use serde_json::json;

    #[test]
    fn copy_requires_both_namespaces_to_belong_to_the_subject() {
        let copy = |src: &str, dest: &str| {
            allowed(
                "alice",
                &to_vec(
                    &json!({"version":1,"namespace":src,"op":"copy","pod":"p","to_namespace":dest}),
                )
                .unwrap(),
            )
        };
        assert!(copy("alice::src", "alice::dest"));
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
            json!({"op":"get","kind":"pod","id":"p","watch":true}),
            json!({"op":"get","kind":"vm","id":"v"}),
            json!({"op":"get","kind":"metadata","id":"m"}),
            json!({"op":"get_by_name","extension":"e","name":"n"}),
            json!({"op":"create","kind":"vm","spec":{"mode":"container"}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"pod":"p"}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"e","owner":{"pod":"p"},"data":{}}}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"e","name":"n","owner":"global","data":{}}}),
            json!({"op":"update","kind":"metadata","id":"m","generation":1,"spec":{"extension":"e","owner":"global","data":{}}}),
            json!({"op":"update","kind":"pod","id":"p","generation":1,"spec":{"frozen":false,"links":[]}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{}}),
            json!({"op":"update","kind":"pod","id":"p","generation":1,"spec":{}}),
            json!({"op":"start","pod":"p"}),
            json!({"op":"start","pod":"p","exec":true}),
            json!({"op":"start","pod":"p","initrd":true}),
            json!({"op":"hash","pod":"p"}),
            json!({"op":"replace","pod":"p","from":"q","if_hash":"h"}),
            json!({"op":"restore","pod":"p"}),
            json!({"op":"checkpoint","pod":"p"}),
            json!({"op":"discard","pod":"p"}),
            json!({"op":"stop","pod":"p"}),
            json!({"op":"kill","pod":"p"}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"delete","kind":"pod","id":"p"}),
            json!({"op":"delete","kind":"metadata","id":"m"}),
            json!({"op":"copy","pod":"p"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"serial","vm":"v"}),
            json!({"op":"export","vm":"v"}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":false}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":true,"tty":true}),
            json!({"op":"attach","vm":"v"}),
        ] {
            req["namespace"] = json!("alice::default");
            req["version"] = json!(1);
            assert!(allowed("alice", &to_vec(&req).unwrap()), "{req}");
            req["extra"] = json!(false);
            assert!(!allowed("alice", &to_vec(&req).unwrap()), "{req}");
        }
    }

    #[test]
    fn leaves_resource_rules_to_pasiv() {
        for mut req in [
            json!({"op":"get","kind":"namespace","id":"p"}),
            json!({"op":"get","kind":"vm","id":""}),
            json!({"op":"create","kind":"pod","spec":{}}),
            json!({"op":"update","kind":"namespace","id":"","generation":1,"spec":{}}),
            json!({"op":"delete","kind":"vm","id":"v"}),
            json!({"op":"delete","kind":"pod","id":""}),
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
            json!({"op":"unknown"}),
            json!({"op":"export","pod":"p"}),
            json!({"op":"get"}),
            json!({"op":"get","kind":"namespace"}),
            json!({"op":"get","extension":"e","name":"n"}),
            json!({"op":"get_by_name","name":"n"}),
            json!({"op":"create_metadata","extension":"e","spec":{}}),
            json!({"op":"update","kind":"vm","id":"v","spec":{}}),
            json!({"op":"suspend","pod":"p"}),
            json!({"op":"resume","pod":"p"}),
            json!({"op":"copy","pod":"p","fresh":true}),
            json!({"op":"copy","pod":"p","to_namespace":null}),
            json!({"op":"create","spec":{"copy_ram":true}}),
            json!({"op":"get","extra":false}),
            json!({"op":"create","spec":{"mode":"other"}}),
            json!({"op":"create","spec":{"interfaces":256}}),
            json!({"op":"exec","vm":"v","args":[0],"main":false}),
            json!({"op":"exec","vm":"v","args":["sh"]}),
            json!({"op":"attach","vm":"v","tty":false}),
            json!({"op":"start","vm":"v"}),
            json!({"op":"kill","pod":"p","vm":"v"}),
            json!({"op":"metrics","pod":"p"}),
            json!({"op":"get","name":"n"}),
            json!({"op":"create"}),
            json!({"op":"update","vm":"v","spec":{}}),
            json!({"op":"update","pod":"p","vm":"v","generation":1,"spec":{}}),
            json!({"op":"update","name":"n","generation":1,"spec":{}}),
            json!({"op":"update","metadata":"m","generation":1}),
            json!({"op":"get","target":{"pod":"p"}}),
            json!({"op":"replace","pod":"p"}),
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
