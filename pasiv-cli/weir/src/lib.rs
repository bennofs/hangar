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
    req.version == 1
        && req.namespace.len() <= 255
        && matches!(req.namespace.split_once("::"), Some((owner, suffix)) if owner == sub && !suffix.trim().is_empty())
        && matches!(
            req.op.as_str(),
            "get"
                | "create"
                | "create_metadata"
                | "update"
                | "start"
                | "stop"
                | "suspend"
                | "resume"
                | "copy"
                | "kill"
                | "delete"
                | "metrics"
                | "serial"
                | "exec"
                | "attach"
        )
}

pub async fn handle(session: &Session, input: Bytes) {
    let Some(user) = session.env().user else {
        return;
    };
    if !allowed(&user.sub, &input) {
        return;
    }

    // Pasiv handles exactly one operation per connection.
    let connection = session.open(0);
    connection.send(input);
    loop {
        match select(pin!(session.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((UpstreamResponse::Data(data), _)) => session.respond(data),
            Either::Right((UpstreamResponse::End | UpstreamResponse::Error, _)) => return,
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
                &to_vec(&json!({"version":1,"namespace":ns,"op":"get"})).unwrap()
            ));
        }
    }

    #[test]
    fn known_operations() {
        for op in [
            "get",
            "create",
            "create_metadata",
            "update",
            "start",
            "resume",
            "suspend",
            "stop",
            "kill",
            "delete",
            "copy",
            "metrics",
            "serial",
            "exec",
            "attach",
        ] {
            let bytes = to_vec(&json!({"op":op,"namespace":"alice::default","version":1})).unwrap();
            assert!(allowed("alice", &bytes), "{op}");
        }
    }

    #[test]
    fn rejects_unknown_or_malformed_requests() {
        for mut req in [
            json!({"op":"unknown"}),
            json!({"op":"get","extra":false}),
            json!({"op":"create","spec":{"mode":"other"}}),
            json!({"op":"create","spec":{"interfaces":256}}),
            json!({"op":"exec","args":[0]}),
        ] {
            req["namespace"] = json!("alice::n");
            req["version"] = json!(1);
            assert!(!allowed("alice", &to_vec(&req).unwrap()));
        }
        let get = to_vec(&json!({"op":"get","namespace":"alice::n","version":1})).unwrap();
        for bytes in [
            to_vec(&json!({"op":"get","namespace":"alice::n","version":2})).unwrap(),
            b"\xa4gversion\x01bopcgetinamespacehalice::ninamespacehalice::n".to_vec(),
            [get, vec![0]].concat(),
            vec![0xff],
        ] {
            assert!(!allowed("alice", &bytes));
        }
    }
}
