use serde_json::{Value, json};
use std::{
    os::unix::net::{UnixListener, UnixStream},
    process::{Command, Stdio},
};

fn request(socket: &UnixStream) -> Value {
    let mut req: Value =
        serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(socket))
            .unwrap();
    assert_eq!(req["version"], 1);
    assert_eq!(
        req.as_object_mut().unwrap().remove("namespace"),
        Some(json!("test"))
    );
    req
}
fn reply(socket: &UnixStream, data: Value) {
    serde_cbor::to_writer(socket, &data).unwrap();
}
fn run(args: &[&str], serve: impl FnOnce(&UnixListener)) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pasiv.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
        .env("PASIV_HOST", "unix:///missing")
        .env("PASIV_SCOPE", "team")
        .env("PASIV_NAMESPACE", "test")
        .args(["--host", &format!("unix://{}", path.display())])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Bound a test failure even when argument parsing exits before connecting.
    listener.set_nonblocking(true).unwrap();
    serve(&listener);
    child.wait_with_output().unwrap()
}
fn accept(listener: &UnixListener) -> UnixStream {
    for _ in 0..500 {
        match listener.accept() {
            Ok((socket, _)) => return socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            Err(e) => panic!("{e}"),
        }
    }
    panic!("CLI did not connect")
}
fn state(listener: &UnixListener) {
    let s = accept(listener);
    assert_eq!(request(&s), json!({"version":1,"op":"get"}));
    reply(
        &s,
        json!({
            "global":{"cpus":2,"memory_mib":1024},
            "metadata":[
                {"extension":"pasiv/cli/v1","metadata":"scope","name":"scope/team","generation":2},
                {"extension":"pasiv/cli/v1","metadata":"binding","name":"name/team/base","spec":{"owner":{"pod":"old"},"data":{}},"generation":4},
                {"extension":"pasiv/cli/v1","metadata":"builder","name":"name/default/builder","spec":{"owner":{"pod":"src"},"data":{}},"generation":1},
                {"extension":"pasiv/cli/v1","spec":{"owner":{"pod":"old"},"data":{"scope":"team","details":{}}}},
                {"extension":"pasiv/cli/v1","spec":{"owner":{"pod":"src"},"data":{"scope":"default","details":{"size":32}}}},
                {"extension":"other","name":"name/team/base","spec":{"owner":"global","data":{}}}
            ],
            "pods":[
                {"pod":"old","generation":2,"spec":{"frozen":true,"links":[]},"vms":[{}]},
                {"pod":"src","generation":3,"spec":{"frozen":false,"links":[]},"vms":[{"pod":"src","vm":"main"},{"pod":"src","vm":"side"}]}
            ]
        }),
    );
}
fn freeze_copy(l: &UnixListener, s: &UnixStream) {
    let links = json!([[["main2", 1], ["side2", 0]]]);
    reply(
        s,
        json!({"pod":"new","generation":1,"spec":{"frozen":false,"links":links}}),
    );
    let s = accept(l);
    assert_eq!(
        request(&s),
        json!({"op":"update","version":1,"pod":"new","generation":1,"spec":{"frozen":true,"links":links}})
    );
    reply(&s, json!({"pod":"new","generation":2}));
}
fn record(l: &UnixListener, details: Value) {
    let s = accept(l);
    assert_eq!(
        request(&s),
        json!({"op":"create_metadata","version":1,
        "extension":"pasiv/cli/v1","spec":{"owner":{"pod":"new"},"data":{"scope":"team","details":details}}})
    );
    reply(&s, json!({"generation":1}));
}

#[test]
fn replace_across_scopes_preserves_metadata_and_previous_id() {
    let output = run(
        &[
            "cp",
            "image/base",
            "-f",
            "default/vm/builder",
            "--replace",
            "--fresh",
        ],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"copy","pod":"src","fresh":true})
            );
            freeze_copy(l, &s);
            record(l, json!({"size":32}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"op":"update","version":1,"metadata":"binding",
                "spec":{"owner":{"pod":"new"},"data":{}},"generation":4})
            );
            reply(&s, json!({"generation":5}));
        },
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"new\n");
}
#[test]
fn failed_publication_removes_only_the_new_copy() {
    let output = run(&["cp", "other", "-f", "base"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s)["pod"], "old");
        freeze_copy(l, &s);
        record(l, json!({}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"create_metadata","version":1,
            "extension":"pasiv/cli/v1","name":"name/team/other","spec":{"owner":{"pod":"new"},"data":{}}})
        );
        reply(&s, json!({"error":"metadata name already exists"}));
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"delete","pod":"new"}));
        reply(&s, json!({"deleted":true}));
    });
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata name already exists"));
}

#[test]
fn kill_selects_exactly_one_resource_by_id() {
    for (target, key) in [("src", "pod"), ("main", "vm"), ("side", "vm")] {
        let output = run(&["kill", &format!("default/{target}")], |listener| {
            state(listener);
            let socket = accept(listener);
            assert_eq!(
                request(&socket),
                json!({"op":"kill","version":1,key:target})
            );
            reply(&socket, json!({}));
        });
        assert!(output.status.success());
    }
}

#[test]
fn lifecycle_commands_omit_generation() {
    for op in ["stop", "kill", "suspend", "resume"] {
        let output = run(&[op, "default/builder"], |listener| {
            state(listener);
            let socket = accept(listener);
            let expected = json!({"op":op,"version":1,"pod":"src"});
            assert_eq!(request(&socket), expected);
            reply(&socket, json!({}));
        });
        assert!(output.status.success());
    }
}

#[test]
fn scope_network_uses_its_own_generation() {
    let output = run(&["network", "scope", "online"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"update","version":1,"metadata":"scope",
            "generation":2,"spec":{"owner":"global","data":{"online":true}}})
        );
        reply(&s, json!({"generation":3}));
    });
    assert!(output.status.success());
}
