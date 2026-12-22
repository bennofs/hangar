//! HTTP and CBOR helpers and sample catalogs for the CLI examples.

use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
};

pub(super) fn run(args: &[&str], serve: impl FnOnce(&TcpListener)) -> std::process::Output {
    run_with_input(args, Stdio::null(), |l, _| serve(l))
}

pub(super) fn run_with_input(
    args: &[&str],
    stdin: Stdio,
    serve: impl FnOnce(&TcpListener, &mut std::process::Child),
) -> std::process::Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
        .env(
            "WEIRWALL_URL",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("WEIRWALL_TOKEN", "access_test")
        .env_remove("PASIV_NIX_GUEST_WEIRWALL_URL")
        .env("PASIV_NAMESPACE", "test")
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Bound a test failure even when argument parsing exits before connecting.
    listener.set_nonblocking(true).unwrap();
    respond(
        &listener,
        "GET /session",
        Some("access_test"),
        "200 OK",
        r#"{"sub":"alice","weir":"pasiv"}"#,
    );
    serve(&listener, &mut child);
    child.wait_with_output().unwrap()
}

pub(super) fn accept(listener: &TcpListener) -> TcpStream {
    loop {
        let (socket, headers) = read_http(listener, Some("access_test"));
        if headers.starts_with("POST /session/keepalive HTTP/1.1\r\n") {
            respond_on(socket, "200 OK", r#"{"expires_in":300}"#);
            continue;
        }
        assert!(headers.starts_with("GET /stream HTTP/1.1\r\n"), "{headers}");
        return upgrade(socket, &headers);
    }
}

pub(super) fn request(socket: &TcpStream) -> Value {
    request_in(socket, "alice::test")
}

pub(super) fn request_in(socket: &TcpStream, namespace: &str) -> Value {
    let mut req: Value =
        serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(socket))
            .unwrap();
    assert_eq!(req["version"], 1);
    assert_eq!(
        req.as_object_mut().unwrap().remove("namespace"),
        Some(json!(namespace))
    );
    req
}

pub(super) fn reply(socket: &TcpStream, data: Value) {
    serde_cbor::to_writer(socket, &data).unwrap();
}

// A dependent command may proceed once the watch confirms this update.
pub(super) fn reconcile(listener: &TcpListener, socket: &TcpStream, vm: &Value) {
    let mut event = vm.clone();
    event["status"]["applied_generation"] = json!(vm["generation"].as_u64().unwrap() - 1);
    reply(socket, event.clone());
    let watch = accept(listener);
    assert_eq!(
        request(&watch),
        json!({"version":1,"op":"get","kind":"vm","id":vm["vm"],"watch":true})
    );
    event["status"]["applied_generation"] = vm["generation"].clone();
    reply(&watch, event);
}

// The default namespace has a frozen base and a stopped builder.
pub(super) fn state(listener: &TcpListener) {
    let s = accept(listener);
    assert_eq!(
        request(&s),
        json!({"version":1,"op":"get","kind":"namespace","id":""})
    );
    reply(
        &s,
        json!({
            "global":{"cpus":2,"memory_mib":1024},
            "metadata":[
                {"extension":"pasiv/cli/v1","metadata":"binding","name":"name/base","spec":{"extension":"pasiv/cli/v1","name":"name/base","owner":{"vm":"old"},"data":{}},"generation":4},
                {"extension":"pasiv/cli/v1","metadata":"builder","name":"name/builder","spec":{"extension":"pasiv/cli/v1","name":"name/builder","owner":{"vm":"src"},"data":{}},"generation":1},
                {"extension":"pasiv/cli/v1","spec":{"extension":"pasiv/cli/v1","owner":{"vm":"old"},"data":{"details":{}}}},
                {"extension":"pasiv/cli/v1","spec":{"extension":"pasiv/cli/v1","owner":{"vm":"src"},"data":{"source":"base","details":{"size":32}}}},
                {"extension":"other","name":"name/base","spec":{"extension":"other","name":"name/base","owner":"global","data":{}}}
            ],
            "vms":[
                {"vm":"old","generation":2,"spec":{"frozen":true,"mode":"linux","init_args":["container"]}},
                {"vm":"src","generation":3,"spec":{"frozen":false,"links":{},"mode":"linux","init_args":["container"],"uplink":"none"},"status":{"state":"stopped","checkpoints":[{"id":"111111111111111111111111","kind":"disk"},{"id":"222222222222222222222222","kind":"full"}]}}
            ]
        }),
    );
}

pub(super) fn running_vm(l: &TcpListener) {
    let s = accept(l);
    assert_eq!(request(&s)["kind"], "namespace");
    reply(
        &s,
        json!({
            "vms":[{"vm":"p","spec":{"mode":"linux","init_args":["container"],"frozen":false},"status":{"state":"running","boot":"linux"}}],
            "metadata":[
                {"extension":"pasiv/cli/v1","name":"name/test","spec":{"owner":{"vm":"p"}}},
                {"extension":"pasiv/cli/v1","metadata":"m","generation":2,
                 "spec":{"extension":"pasiv/cli/v1","owner":{"vm":"p"},"data":{"source":"bar"}}}
            ]
        }),
    );
}

pub(super) fn record(l: &TcpListener, data: Value) {
    let s = accept(l);
    assert_eq!(
        request(&s),
        json!({"op":"create","kind":"metadata","allowed_extensions":["pasiv"],"version":1,
        "spec":{"extension":"pasiv/cli/v1","owner":{"vm":"new"},"data":data}})
    );
    reply(&s, json!({"generation":1}));
}

pub(super) fn workload(s: &TcpStream, vm: &str) -> Value {
    assert_eq!(
        request(s),
        json!({"version":1,"op":"vsock","vm":vm,"port":1025})
    );
    serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(s)).unwrap()
}

pub(super) fn helper(s: &TcpStream, vm: &str) -> Value {
    let mut request = workload(s, vm);
    let job = request["Run"].take();
    assert_eq!(job["tty"], false);
    job
}

pub(super) fn attachment(l: &TcpListener) -> TcpStream {
    let s = accept(l);
    assert_eq!(workload(&s, "src"), "Attach");
    reply(&s, json!({"Attached":true}));
    s
}

pub(super) fn export_data(socket: &TcpStream, offset: u64, bytes: Vec<u8>) {
    use serde_cbor::Value as Cbor;
    let mut item = serde_cbor::value::to_value(json!({"type":"data","offset":offset})).unwrap();
    let Cbor::Map(fields) = &mut item else {
        unreachable!()
    };
    fields.insert(Cbor::Text("data".into()), Cbor::Bytes(bytes));
    serde_cbor::to_writer(socket, &item).unwrap();
}

pub(super) fn frame_bytes(tag: &str, bytes: impl Into<Vec<u8>>) -> serde_cbor::Value {
    use serde_cbor::Value as Cbor;
    let mut map = std::collections::BTreeMap::new();
    map.insert(Cbor::Text(tag.into()), Cbor::Bytes(bytes.into()));
    Cbor::Map(map)
}

pub(super) fn frame_data(socket: &TcpStream, bytes: impl Into<Vec<u8>>) {
    serde_cbor::to_writer(socket, &frame_bytes("Data", bytes)).unwrap();
}

pub(super) fn frame_error(socket: &TcpStream, bytes: impl Into<Vec<u8>>) {
    serde_cbor::to_writer(socket, &frame_bytes("Error", bytes)).unwrap();
}

pub(super) fn recv_frame(socket: &TcpStream) -> serde_cbor::Value {
    serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(socket)).unwrap()
}

// Weirwall handles login and upgrades each operation to a Pasiv stream.
pub(super) fn upgrade(mut socket: TcpStream, headers: &str) -> TcpStream {
    assert!(headers.contains("upgrade: weirwall/1\r\n"));
    assert!(headers.contains("connection: upgrade\r\n"));
    socket
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: weirwall/1\r\n\r\n",
        )
        .unwrap();
    socket
}

pub(super) fn respond(
    l: &TcpListener,
    request: &str,
    token: Option<&str>,
    status: &str,
    body: &str,
) {
    let (socket, _) = http(l, request, token);
    respond_on(socket, status, body);
}

pub(super) fn respond_on(mut socket: TcpStream, status: &str, body: &str) {
    write!(
        socket,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

pub(super) fn http(
    listener: &TcpListener,
    request: &str,
    token: Option<&str>,
) -> (TcpStream, String) {
    let (socket, headers) = read_http(listener, token);
    assert!(
        headers.starts_with(&format!("{request} HTTP/1.1\r\n")),
        "{headers}"
    );
    (socket, headers)
}

pub(super) fn read_http(listener: &TcpListener, token: Option<&str>) -> (TcpStream, String) {
    let socket = connect(listener);
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut headers = vec![];
    // Leave the request body on the socket for the caller.
    loop {
        let mut byte = [0];
        (&socket).read_exact(&mut byte).unwrap();
        headers.push(byte[0]);
        if headers.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers = String::from_utf8(headers).unwrap();
    match token {
        Some(t) => assert!(headers.contains(&format!("authorization: Bearer {t}\r\n"))),
        None => assert!(!headers.contains("authorization:")),
    }
    (socket, headers)
}

fn connect(listener: &TcpListener) -> TcpStream {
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
