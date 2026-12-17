use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::{Command, Stdio},
};

fn request(mut socket: &UnixStream) -> Value {
    let mut len = [0; 4];
    socket.read_exact(&mut len).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
    socket.read_exact(&mut bytes).unwrap();
    let mut req: Value = serde_cbor::from_slice(&bytes).unwrap();
    assert_eq!(req["version"], 1);
    assert_eq!(
        req.as_object_mut().unwrap().remove("namespace"),
        Some(json!("test"))
    );
    req
}
fn reply(mut socket: &UnixStream, data: Value) {
    let bytes = serde_cbor::to_vec(&data).unwrap();
    socket
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(&bytes).unwrap();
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
                {"extension":"pasiv/cli/v1","metadata":"binding","name":"name/team/base","owner":{"pod":"old"},"generation":4},
                {"extension":"pasiv/cli/v1","metadata":"builder","name":"name/default/builder","owner":{"pod":"src"},"generation":1},
                {"extension":"pasiv/cli/v1","owner":{"pod":"old"},"data":{"scope":"team","details":{}}},
                {"extension":"pasiv/cli/v1","owner":{"pod":"src"},"data":{"scope":"default","details":{"size":32}}},
                {"extension":"other","name":"name/team/base","owner":"global"}
            ],
            "pods":[
                {"pod":"old","generation":2,"frozen":true,"vms":[{}]},
                {"pod":"src","generation":3,"frozen":false,"vms":[{}]}
            ]
        }),
    );
}
fn record(l: &UnixListener, details: Value) {
    let s = accept(l);
    assert_eq!(
        request(&s),
        json!({"op":"create_metadata","version":1,
        "extension":"pasiv/cli/v1","owner":{"pod":"new"},"data":{"scope":"team","details":details}})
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
                json!({"version":1,"op":"copy","pod":"src","generation":3,"fresh":true,"frozen":true})
            );
            reply(&s, json!({"pod":"new","generation":1}));
            record(l, json!({"size":32}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"op":"update","version":1,"metadata":"binding",
                "owner":{"pod":"new"},"generation":4})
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
        reply(&s, json!({"pod":"new","generation":1}));
        record(l, json!({}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"create_metadata","version":1,
            "extension":"pasiv/cli/v1","name":"name/team/other","owner":{"pod":"new"}})
        );
        reply(&s, json!({"error":"metadata name already exists"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"delete","pod":"new","generation":1})
        );
        reply(&s, json!({"deleted":true}));
    });
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata name already exists"));
}

#[test]
fn scope_network_uses_its_own_generation() {
    let output = run(&["network", "scope", "online"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"update","version":1,"metadata":"scope",
            "generation":2,"data":{"online":true}})
        );
        reply(&s, json!({"generation":3}));
    });
    assert!(output.status.success());
}

#[test]
fn stdio_tunnel_half_closes_and_drains_tcp() {
    use std::net::TcpListener;
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port().to_string();
    let output = run(&["tunnel", "default/guest", &port, "--stdio"], |listener| {
        let s = accept(listener);
        assert_eq!(request(&s)["op"], "get");
        reply(
            &s,
            json!({
                "global":{"cpus":2,"memory_mib":1024},
                "metadata":[{"metadata":"scope","extension":"pasiv/cli/v1","name":"scope/team","generation":1}],
                "pods":[{"pod":"guest","status":{"state":"running"},"vms":[{"status":{"network":["127.0.0.1"]}}]}]
            }),
        );
        let fd = rustix::event::PollFd::new(&tcp, rustix::event::PollFlags::IN);
        let timeout = std::time::Duration::from_secs(5).try_into().unwrap();
        assert_eq!(rustix::event::poll(&mut [fd], Some(&timeout)).unwrap(), 1);
        let (mut peer, _) = tcp.accept().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        peer.write_all(b"banner\r\n").unwrap();
    });
    assert!(output.status.success());
    assert_eq!(output.stdout, b"banner\r\n");
}
