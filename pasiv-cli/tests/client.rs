use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
};

fn request(socket: &TcpStream) -> Value {
    request_in(socket, "alice::test")
}
fn request_in(socket: &TcpStream, namespace: &str) -> Value {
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
fn reply(socket: &TcpStream, data: Value) {
    serde_cbor::to_writer(socket, &data).unwrap();
}
fn run(args: &[&str], serve: impl FnOnce(&TcpListener)) -> std::process::Output {
    run_with_input(args, Stdio::null(), |l, _| serve(l))
}
fn run_with_input(
    args: &[&str],
    stdin: Stdio,
    serve: impl FnOnce(&TcpListener, &mut std::process::Child),
) -> std::process::Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
        .env(
            "INLET_URL",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("INLET_TOKEN", "access_test")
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
        r#"{"sub":"alice"}"#,
    );
    serve(&listener, &mut child);
    child.wait_with_output().unwrap()
}
fn accept(listener: &TcpListener) -> TcpStream {
    let (socket, headers) = http(listener, "GET /stream", Some("access_test"));
    upgrade(socket, &headers)
}
fn upgrade(mut socket: TcpStream, headers: &str) -> TcpStream {
    assert!(headers.contains("upgrade: pasiv/1\r\n"));
    assert!(headers.contains("connection: upgrade\r\n"));
    socket
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: pasiv/1\r\n\r\n",
        )
        .unwrap();
    socket
}
fn respond(l: &TcpListener, request: &str, token: Option<&str>, status: &str, body: &str) {
    let (socket, _) = http(l, request, token);
    respond_on(socket, status, body);
}
fn respond_on(mut socket: TcpStream, status: &str, body: &str) {
    write!(
        socket,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}
fn http(listener: &TcpListener, request: &str, token: Option<&str>) -> (TcpStream, String) {
    let (socket, headers) = read_http(listener, token);
    assert!(
        headers.starts_with(&format!("{request} HTTP/1.1\r\n")),
        "{headers}"
    );
    (socket, headers)
}
fn read_http(listener: &TcpListener, token: Option<&str>) -> (TcpStream, String) {
    let socket = connect(listener);
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut headers = vec![];
    for byte in std::io::BufReader::new(&socket).bytes() {
        headers.push(byte.unwrap());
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
fn state(listener: &TcpListener) {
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
                {"extension":"pasiv/cli/v1","metadata":"binding","name":"name/base","spec":{"extension":"pasiv/cli/v1","name":"name/base","owner":{"pod":"old"},"data":{}},"generation":4},
                {"extension":"pasiv/cli/v1","metadata":"builder","name":"name/builder","spec":{"extension":"pasiv/cli/v1","name":"name/builder","owner":{"pod":"src"},"data":{}},"generation":1},
                {"extension":"pasiv/cli/v1","spec":{"extension":"pasiv/cli/v1","owner":{"pod":"old"},"data":{"details":{}}}},
                {"extension":"pasiv/cli/v1","spec":{"extension":"pasiv/cli/v1","owner":{"pod":"src"},"data":{"source":"base","vm_names":{"1":"cache"},"details":{"size":32}}}},
                {"extension":"other","name":"name/base","spec":{"extension":"other","name":"name/base","owner":"global","data":{}}}
            ],
            "pods":[
                {"pod":"old","generation":2,"spec":{"frozen":true,"links":[]},"vms":[{"spec":{"stop_on_exit":false}}]},
                {"pod":"src","generation":3,"spec":{"frozen":false,"links":[]},"status":{"state":"stopped","checkpoint":true},
                 "vms":[{"pod":"src","vm":"main","spec":{"pod":"src","mode":"initrd","args":[],"stop_on_exit":false},"status":{"checkpoint":true}},{"pod":"src","vm":"side"}]}
            ]
        }),
    );
}
fn record(l: &TcpListener, data: Value) {
    let s = accept(l);
    assert_eq!(
        request(&s),
        json!({"op":"create","kind":"metadata","version":1,
        "spec":{"extension":"pasiv/cli/v1","owner":{"pod":"new"},"data":data}})
    );
    reply(&s, json!({"generation":1}));
}

#[test]
fn copy_binds_a_stopped_vm_without_freezing_or_starting_it() {
    for op in ["copy", "cp"] {
        let output = run(&[op, "builder", "clone"], |l| {
            state(l);
            let s = accept(l);
            assert_eq!(request(&s), json!({"version":1,"op":"copy","pod":"src"}));
            reply(
                &s,
                json!({"pod":"new","status":{"state":"stopped","checkpoint":true}}),
            );
            record(l, json!({"source":"builder","vm_names":{"1":"cache"}}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"op":"create","kind":"metadata","version":1,
                "spec":{"extension":"pasiv/cli/v1","name":"name/clone","owner":{"pod":"new"},"data":{}}})
            );
            reply(&s, json!({"generation":1}));
        });
        assert!(output.status.success());
        assert_eq!(output.stdout, b"new\n");
    }
}

#[test]
fn freeze_updates_the_existing_pod_in_place() {
    let output = run(&["freeze", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"update","version":1,"kind":"pod",
            "id":"src","generation":3,"spec":{"frozen":true,"links":[]}})
        );
        reply(&s, json!({"pod":"src","generation":4}));
    });
    assert!(output.status.success());
}
#[test]
fn copy_across_namespaces_publishes_and_cleans_up_in_destination() {
    for fail in [false, true] {
        let output = run(&["cp", "--to-namespace", "archive", "base", "base"], |l| {
            state(l);
            let dest = "alice::archive";
            let s = accept(l);
            assert_eq!(
                request_in(&s, dest),
                json!({"version":1,"op":"get","kind":"namespace","id":""})
            );
            reply(&s, json!({"pods":[],"metadata":[]}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"copy","pod":"old","to_namespace":dest})
            );
            reply(&s, json!({"pod":"new"}));
            for name in [Value::Null, json!("name/base")] {
                let s = accept(l);
                let req = request_in(&s, dest);
                assert_eq!(req["op"], "create");
                assert_eq!(req["spec"]["owner"]["pod"], "new");
                assert_eq!(req["spec"]["name"], name);
                if fail && !name.is_null() {
                    reply(&s, json!({"error":"name taken"}));
                    let s = accept(l);
                    assert_eq!(
                        request_in(&s, dest),
                        json!({"version":1,"op":"delete","kind":"pod","id":"new"})
                    );
                    reply(&s, json!({"deleted":true}));
                } else {
                    reply(&s, json!({"generation":1}));
                }
            }
        });
        assert_eq!(output.status.success(), !fail);
    }
}

#[test]
fn failed_copy_removes_only_the_new_copy() {
    let output = run(&["cp", "base", "other"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s)["pod"], "old");
        reply(&s, json!({"pod":"new"}));
        record(l, json!({"source":"base"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"create","kind":"metadata","version":1,
            "spec":{"extension":"pasiv/cli/v1","name":"name/other","owner":{"pod":"new"},"data":{}}})
        );
        reply(&s, json!({"error":"metadata name already exists"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"delete","kind":"pod","id":"new"})
        );
        reply(&s, json!({"deleted":true}));
    });
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata name already exists"));
}

#[test]
fn kill_selects_exactly_one_resource_by_id() {
    for (target, key, expected) in [
        ("src", "pod", "src"),
        ("builder/main", "vm", "main"),
        ("builder/cache", "vm", "side"),
    ] {
        let output = run(&["kill", target], |listener| {
            state(listener);
            let socket = accept(listener);
            assert_eq!(
                request(&socket),
                json!({"op":"kill","version":1,key:expected})
            );
            reply(&socket, json!({}));
        });
        assert!(output.status.success());
    }
}

#[test]
fn run_cold_boots_even_when_a_checkpoint_exists() {
    let output = run(&["run", "builder", "-f", "base", "-d"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"op":"start","version":1,"pod":"src"}));
        reply(&s, json!({"pod":"src"}));
    });
    assert!(output.status.success());
    assert_eq!(output.stdout, b"src\n");
}

fn running_pod(l: &TcpListener) {
    let s = accept(l);
    assert_eq!(request(&s)["kind"], "namespace");
    reply(
        &s,
        json!({
            "pods":[{"pod":"p","spec":{"frozen":false},"status":{"state":"running"},
                "vms":[{"vm":"v","pod":"p"}]}],
            "metadata":[
                {"extension":"pasiv/cli/v1","name":"name/test","spec":{"owner":{"pod":"p"}}},
                {"extension":"pasiv/cli/v1","metadata":"m","generation":2,
                 "spec":{"extension":"pasiv/cli/v1","owner":{"pod":"p"},"data":{"source":"bar"}}}
            ]
        }),
    );
}

#[test]
fn repeated_run_keeps_the_running_pod_and_rejects_a_different_source() {
    let output = run(&["run", "test", "-f", "bar"], running_pod);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"p\n");
    let output = run(&["run", "test", "-f", "other"], running_pod);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("different source"));
}

#[test]
fn run_records_the_source_before_starting_the_copy() {
    let output = run(&["run", "test", "-f", "base", "-d"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"copy","pod":"old"}));
        reply(
            &s,
            json!({"pod":"new","vms":[{"vm":"v","spec":{"stop_on_exit":false}}]}),
        );
        record(l, json!({"source":"base"}));
        let s = accept(l);
        assert_eq!(request(&s)["spec"]["name"], "name/test");
        reply(&s, json!({}));
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"start","pod":"new"}));
        reply(&s, json!({"pod":"new"}));
    });
    assert!(output.status.success());
}

#[test]
fn sidecar_appends_to_the_running_pod_and_preserves_its_source() {
    let output = run(&["run", "test", "--sidecar", "cache", "-d"], |l| {
        running_pod(l);
        let s = accept(l);
        let req = request(&s);
        assert_eq!(req["op"], "create");
        assert_eq!(req["kind"], "vm");
        assert_eq!(req["spec"]["pod"], "p");
        assert_eq!(req["spec"]["mode"], "initrd");
        assert_eq!(req["spec"]["stop_on_exit"], false);
        reply(&s, json!({"vm":"child","pod":"p"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"get","kind":"pod","id":"p"})
        );
        reply(
            &s,
            json!({"pod":"p","status":{"state":"running"},"vms":[{"vm":"v"},{"vm":"child"}]}),
        );
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"update","kind":"metadata","id":"m","generation":2,
            "spec":{"extension":"pasiv/cli/v1","owner":{"pod":"p"},"data":{"source":"bar","vm_names":{"1":"cache"}}}})
        );
        reply(&s, json!({}));
    });
    assert!(output.status.success());
    assert_eq!(output.stdout, b"p\n");
}

#[test]
fn inspect_shows_member_names_and_source() {
    let output = run(&["inspect", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s)["vm"], "main");
        reply(&s, json!({}));
    });
    let info: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(info["source"], "base");
    assert_eq!(info["vms"][0]["name"], "main");
    assert_eq!(info["vms"][1]["name"], "cache");
    for target in ["side", "base/cache", "builder/missing"] {
        assert!(!run(&["inspect", target], state).status.success());
    }
}

#[test]
fn lifecycle_commands_omit_generation() {
    for op in ["start", "stop", "kill", "checkpoint", "discard", "restore"] {
        let output = run(&[op, "builder"], |listener| {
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
fn list_shows_frozen_pods_first_without_type_prefixes() {
    let catalog = |listener: &TcpListener| {
        let s = accept(listener);
        assert_eq!(request(&s)["kind"], "namespace");
        reply(
            &s,
            json!({
                "global":{}, "metadata":[],
                "pods":[
                    {"pod":"a","spec":{"frozen":false},"status":{"state":"stopped"},"vms":[{}]},
                    {"pod":"z","spec":{"frozen":true},"vms":[{}]}
                ]
            }),
        );
    };
    let output = run(&["ls"], catalog);
    assert!(output.status.success());
    let table = String::from_utf8(output.stdout).unwrap();
    let mut lines = table.lines().skip(1);
    assert_eq!(
        lines
            .next()
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>(),
        ["z", "frozen"]
    );
    assert_eq!(
        lines
            .next()
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>(),
        ["a", "stopped"]
    );
    let output = run(&["ls", "--json"], catalog);
    assert!(output.status.success());
    let rows: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], "z");
    assert_eq!(rows[1]["id"], "a");
    assert!(rows.iter().all(|r| r["kind"] == "pod"));
    assert!(
        rows.iter()
            .all(|r| r.get("scope").is_none() && r.get("public").is_none())
    );
}

#[test]
fn duplex_exec() {
    let output = run(&["exec", "builder", "cat"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"exec","vm":"main","args":["cat"],"tty":false})
        );
        reply(&s, json!({"Data":[65,66]}));
        let input: Value =
            serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&s))
                .unwrap();
        assert_eq!(input, "Eof");
        reply(&s, json!({"Exit":0}));
    });
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"AB");
}

#[test]
fn login_pending_rotation_logout_and_lost_response() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let start = |op: &str| {
        Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .env("INLET_URL", format!("http://{}/", l.local_addr().unwrap()))
            .env_remove("INLET_TOKEN")
            .env("XDG_STATE_HOME", dir.path())
            .env_remove("PASIV_NAMESPACE")
            .arg(op)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let begin = |ttl: u32| {
        let child = start("login");
        respond(
            &l,
            "POST /session",
            None,
            "200 OK",
            &json!({"access_token":"a","refresh_token":"r","login_url":"https://login.example/private","expires_in":ttl}).to_string(),
        );
        child
    };
    let approve = |child: std::process::Child| {
        respond(
            &l,
            "GET /session",
            Some("a"),
            "200 OK",
            r#"{"sub":"alice"}"#,
        );
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"https://login.example/private\n");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Logged in as alice."));
    };
    let mut pending = begin(10);
    respond(&l, "GET /session", Some("a"), "202 Accepted", "");
    assert!(pending.try_wait().unwrap().is_none());
    approve(pending);
    let path = dir
        .path()
        .join("pasiv")
        .read_dir()
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let saved = std::fs::read(&path).unwrap();
    for cancel in [true, false] {
        let child = begin(if cancel { 10 } else { 1 });
        respond(&l, "GET /session", Some("a"), "202 Accepted", "");
        if cancel {
            assert!(
                Command::new("kill")
                    .args(["-INT", &child.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        respond(&l, "DELETE /session", Some("r"), "204 No Content", "");
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(if cancel {
            "cancelled"
        } else {
            "expired"
        }));
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    }
    let first = start("metrics");
    let second = start("metrics");
    respond(&l, "GET /session", Some("a"), "401 Unauthorized", "");
    respond(
        &l,
        "POST /refresh",
        Some("r"),
        "200 OK",
        r#"{"access_token":"b","refresh_token":"s","expires_in":10}"#,
    );
    // The second identity check can race the first command's stream request.
    for _ in 0..4 {
        let (socket, headers) = read_http(&l, Some("b"));
        if headers.starts_with("GET /session ") {
            respond_on(socket, "200 OK", r#"{"sub":"alice"}"#);
        } else {
            assert!(headers.starts_with("GET /stream "));
            let socket = upgrade(socket, &headers);
            assert_eq!(request_in(&socket, "alice::default")["op"], "metrics");
            reply(&socket, json!({}));
        }
    }
    for child in [first, second] {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
    }
    let mut logout = start("logout");
    respond(&l, "DELETE /session", Some("s"), "204 No Content", "");
    assert!(logout.wait().unwrap().success());
    assert!(!path.exists());
    approve(begin(10));
    let mut lost = start("metrics");
    respond(&l, "GET /session", Some("a"), "401 Unauthorized", "");
    drop(http(&l, "POST /refresh", Some("r")));
    assert!(!lost.wait().unwrap().success());
    assert!(!path.exists());
}

#[test]
fn rejects_ambiguous_subjects_and_invalid_upgrade() {
    for sub in ["", "alice:", "alice::team", "alice"] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .env("INLET_URL", format!("http://{}", l.local_addr().unwrap()))
            .env("INLET_TOKEN", "access_private")
            .arg("metrics")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        respond(
            &l,
            "GET /session",
            Some("access_private"),
            "200 OK",
            &json!({"sub":sub}).to_string(),
        );
        if sub == "alice" {
            respond(&l, "GET /stream", Some("access_private"), "200 OK", "");
        }
        let output = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(!err.contains("access_private"));
        assert!(
            err.contains(if sub == "alice" {
                "upgrade failed"
            } else {
                "invalid Inlet subject"
            }),
            "{err}"
        );
    }
}

#[test]
fn blank_vm_gets_an_implicit_pod() {
    let output = run(&["run", "blank", "--blank", "--initrd", "-d"], |l| {
        state(l);
        let s = accept(l);
        let create = request(&s);
        assert_eq!(create["op"], "create");
        assert_eq!(create["kind"], "vm");
        assert!(create["spec"].get("pod").is_none());
        reply(&s, json!({"pod":"new","vm":"v"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"get","kind":"pod","id":"new"})
        );
        reply(&s, json!({"error":"test read failure"}));
    });
    assert!(!output.status.success());
}

#[test]
fn clone_update_uses_the_destination_pod() {
    let output = run(
        &["run", "newvm", "--from", "builder", "--online", "-d"],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(request(&s)["op"], "copy");
            reply(
                &s,
                json!({"pod":"new","vms":[{"pod":"new","vm":"v","generation":1,
            "spec":{"pod":"new","mode":"initrd","args":[],"stop_on_exit":false}}]}),
            );
            let s = accept(l);
            let update = request(&s);
            assert_eq!(update["op"], "update");
            assert_eq!(update["kind"], "vm");
            assert_eq!(update["id"], "v");
            assert_eq!(update["spec"]["pod"], "new");
            assert_eq!(update["spec"]["uplink"], true);
            reply(&s, json!({"error":"test update failure"}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"delete","kind":"pod","id":"new"})
            );
            reply(&s, json!({"deleted":true}));
        },
    );
    assert!(!output.status.success());
}

fn export_data(socket: &TcpStream, offset: u64, bytes: Vec<u8>) {
    use serde_cbor::Value as Cbor;
    let mut item = serde_cbor::value::to_value(json!({"type":"data","offset":offset})).unwrap();
    let Cbor::Map(fields) = &mut item else {
        unreachable!()
    };
    fields.insert(Cbor::Text("data".into()), Cbor::Bytes(bytes));
    serde_cbor::to_writer(socket, &item).unwrap();
}

#[test]
fn export_sidecar_streams_sparse_checkpoint() {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("copy");
    let vm = json!({"vm":"side","pod":"src","status":{"checkpoint":true}});
    let paths = [
        "checkpoint/state/ram",
        "disk",
        "checkpoint/tpm-state",
        "checkpoint/disk",
        "tpm-state",
    ];
    let offset = 1u64 << 33;
    let output = run(&["export", "builder/cache", dest.to_str().unwrap()], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"export","vm":"side"}));
        reply(&s, json!({"type":"begin","vm":vm}));
        for (i, path) in paths.iter().enumerate() {
            reply(&s, json!({"type":"file","path":path,"size":offset*2}));
            export_data(&s, offset, vec![i as u8 + 1; 256 * 1024]);
            reply(&s, json!({"type":"end_file"}));
        }
        assert!(!dest.exists());
        reply(&s, json!({"type":"done"}));
    });
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(dest.join("settings.json")).unwrap())
            .unwrap(),
        vm
    );
    for (i, path) in paths.iter().enumerate() {
        let f = std::fs::File::open(dest.join(path)).unwrap();
        let m = f.metadata().unwrap();
        assert_eq!(m.len(), offset * 2);
        assert!(m.blocks() * 512 < offset);
        let mut bytes = [0; 3];
        f.read_exact_at(&mut bytes, offset - 1).unwrap();
        assert_eq!(bytes, [0, i as u8 + 1, i as u8 + 1]);
    }
}

#[test]
fn export_disconnect_before_done_removes_staging() {
    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("copy");
    let output = run(&["export", "builder", dest.to_str().unwrap()], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"export","vm":"main"}));
        reply(
            &s,
            json!({"type":"begin","vm":{"vm":"main","pod":"src","status":{"checkpoint":false}}}),
        );
        reply(&s, json!({"type":"file","path":"disk","size":512}));
        export_data(&s, 0, vec![255; 512]);
        reply(&s, json!({"type":"end_file"}));
    });
    assert!(!output.status.success());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}

fn attachment(l: &TcpListener) -> TcpStream {
    let s = accept(l);
    assert_eq!(request(&s), json!({"version":1,"op":"attach","vm":"side"}));
    reply(&s, json!({"Attached":true}));
    s
}

#[test]
fn reconnects_to_the_same_member_after_a_partial_frame_and_temporary_outage() {
    let output = run_with_input(&["attach", "builder/cache"], Stdio::piped(), |l, child| {
        state(l);
        let mut first = attachment(l);
        reply(&first, json!({"Data":[65]}));
        first.write_all(&[0xa1, 0x64, b'D']).unwrap();
        drop(first);
        respond(
            l,
            "GET /stream",
            Some("access_test"),
            "503 Service Unavailable",
            "",
        );
        let second = attachment(l);
        reply(&second, json!({"Data":[66]}));
        let mut seen = [0; 2];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut seen)
            .unwrap();
        assert_eq!(&seen, b"AB");
        child.stdin.as_mut().unwrap().write_all(b"ls\n").unwrap();
        let data: Value =
            serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&second))
                .unwrap();
        assert_eq!(data, json!({"Data":[108,115,10]}));
        reply(&second, json!({"ShellExit":23}));
    });
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(23), "{err}");
    assert!(
        err.contains("Reconnecting") && err.contains("Reconnected"),
        "{err}"
    );
    assert!(!err.contains("EOF"));
}

#[test]
fn detach_works_during_reconnect() {
    let output = run_with_input(&["attach", "builder/cache"], Stdio::piped(), |l, child| {
        state(l);
        drop(attachment(l));
        let pending = accept(l);
        assert_eq!(request(&pending)["op"], "attach");
        child.stdin.as_mut().unwrap().write_all(&[16, 17]).unwrap();
        let mut byte = [0];
        assert_eq!((&pending).read(&mut byte).unwrap(), 0);
    });
    assert!(output.status.success(), "{:?}", output.stderr);
}

#[test]
fn disconnect_outside_interactive_attach_is_a_readable_failure() {
    for args in [
        &["exec", "-t", "builder", "cat"][..],
        &["attach", "builder"],
    ] {
        let output = run(args, |l| {
            state(l);
            let s = accept(l);
            let req = request(&s);
            if req["op"] == "attach" {
                reply(&s, json!({"Attached":false}));
            }
            let _: Value =
                serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&s))
                    .unwrap();
        });
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(err.contains("Lost the connection to Pasiv"), "{err}");
        assert!(!err.contains("EOF") && !err.contains("Reconnecting"));
    }
}

#[test]
fn reconnect_stops_on_authentication_failure_or_invalid_reply() {
    for expired in [true, false] {
        let output = run(&["attach", "builder/cache"], |l| {
            state(l);
            let first = attachment(l);
            let _: Value =
                serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&first))
                    .unwrap();
            drop(first);
            if expired {
                respond(
                    l,
                    "GET /stream",
                    Some("access_test"),
                    "401 Unauthorized",
                    "",
                );
            } else {
                let mut s = accept(l);
                assert_eq!(request(&s)["vm"], "side");
                s.write_all(&[0xff]).unwrap();
            }
        });
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(err.contains("Could not reconnect"), "{err}");
        assert!(
            err.contains(if expired {
                "pasiv login"
            } else {
                "invalid response"
            }),
            "{err}"
        );
        assert!(!err.contains("access_test") && !err.contains("Caused by"));
    }
}

#[test]
fn malformed_catalog_and_missing_files_have_readable_context() {
    let output = run(&["ls"], |l| {
        let s = accept(l);
        request(&s);
        reply(&s, json!({"pods":false}));
    });
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        err.contains("pod list") && !err.contains("invalid type"),
        "{err}"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.tar");
    let output = run(&["import", "new", path.to_str().unwrap()], state);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        err.contains("missing.tar") && !err.contains("os error"),
        "{err}"
    );
}
