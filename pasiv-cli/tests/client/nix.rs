use super::*;
use serde_cbor::Value as Cbor;

const BOOT: &str = "/mnt/bin/pasiv-nix-boot";

fn call(l: &TcpListener, op: &str, vm: &str, result: &Value) -> Value {
    let s = accept(l);
    let req = if vm == "store-id" {
        request_in(&s, INFRA)
    } else {
        request(&s)
    };
    assert_eq!(req["op"], op);
    assert_eq!(req.get("vm").or_else(|| req.get("id")).unwrap(), vm);
    reply(&s, result.clone());
    req
}

fn exec(l: &TcpListener, id: &str, args: Value, output: &str, status: i32) -> Vec<u8> {
    let (s, job) = if matches!(id, "store-id" | "owner") {
        internal_exec(l, id)
    } else {
        let s = accept(l);
        let job = helper(&s, id);
        (s, job)
    };
    assert_eq!(job["args"], args);
    if args[1] == "enroll" {
        // Hold the explicit coordinator response long enough for a progress update.
        std::thread::sleep(std::time::Duration::from_millis(1250));
    }
    receive_exec(&s, output, status)
}

fn receive_exec(s: &std::net::TcpStream, output: &str, status: i32) -> Vec<u8> {
    let mut input = vec![];
    loop {
        match recv_frame(s) {
            Cbor::Text(eof) if eof == "Eof" => break,
            Cbor::Map(mut data) => {
                let Some(Cbor::Bytes(chunk)) = data.remove(&Cbor::Text("Data".into())) else {
                    panic!()
                };
                input.extend(chunk);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    if !output.is_empty() {
        frame_data(s, output);
    }
    reply(s, json!({"Exit":status}));
    input
}

fn bind(l: &TcpListener, id: &str, name: &str, data: Value) {
    for expected in [data, json!({})] {
        let s = accept(l);
        let req = if id == "store-id" {
            request_in(&s, INFRA)
        } else {
            request(&s)
        };
        assert_eq!(req["spec"]["owner"]["vm"], id);
        assert_eq!(req["spec"]["data"], expected);
        if expected == json!({}) {
            assert_eq!(req["spec"]["name"], format!("name/{name}"));
        }
        reply(&s, json!({}));
    }
}

const INFRA: &str = "alice::test::nix";
const INSTALLED: &str = "/bin/pasiv-nix-boot";
fn infra(l: &TcpListener, op: &str, result: Value) -> Value {
    let s = accept(l);
    let req = request_in(&s, INFRA);
    assert_eq!(req["op"], op);
    reply(&s, result);
    req
}
fn internal_exec(l: &TcpListener, vm: &str) -> (std::net::TcpStream, Value) {
    let s = accept(l);
    let req = request_in(&s, INFRA);
    assert_eq!(req["vm"], vm);
    assert_eq!(req["op"], "vsock");
    let job: Value =
        serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&s)).unwrap();
    (s, job["Run"].clone())
}
fn missing(l: &TcpListener, name: &str) {
    assert_eq!(
        infra(l, "get_by_name", json!({"error":"unknown metadata"}))["name"],
        name
    );
}
fn mount_disk(l: &TcpListener, id: &str) {
    exec(
        l,
        id,
        json!(["mount", "-t", "ext4", "/dev/vda", "/mnt"]),
        "",
        0,
    );
}

fn provision_packages(l: &TcpListener, store: Option<Value>, wrong_owner: bool) {
    if store.is_some() {
        missing(l, "nix/standby")
    }
    let s = accept(l);
    let req = request(&s);
    assert_eq!(req["op"], "create");
    let spec = req["spec"].clone();
    assert_eq!(spec["pmems"], 1);
    assert_eq!(spec["uplink"], "outbound");
    let mut vm = json!({"vm":"new","generation":1,"incarnation":"token","spec":spec});
    reply(&s, vm.clone());
    if store.is_some() {
        exec(
            l,
            "store-id",
            json!(["/bin/pasiv-nix-coordinator", "preboot", "new", "token"]),
            "descriptor",
            0,
        );
        vm["spec"]["pmem_links"] = json!({"0":{"vm":"store-id","volume":"store"}});
        assert_eq!(call(l, "update", "new", &vm)["spec"], vm["spec"]);
    }
    assert_eq!(call(l, "start", "new", &vm)["initrd"], true);
    exec(l, "new", json!(["uname", "-m"]), "x86_64", 0);
    let f = accept(l);
    assert!(
        helper(&f, "new")["args"][2]
            .as_str()
            .unwrap()
            .contains("mkfs.ext4")
    );
    assert!(receive_exec(&f, "", 0).starts_with(b"\x7fELF"));
    let f = accept(l);
    let args = helper(&f, "new");
    if store.is_some() {
        assert_eq!(args["args"][4], "descriptor");
        assert!(receive_exec(&f, "", 0).starts_with(b"#!/run/busybox"));
        call(l, "stop", "new", &vm);
        vm["spec"]["tty"] = json!(true);
    } else {
        assert!(args["args"][2].as_str().unwrap().contains("#standalone"));
        assert!(!receive_exec(&f, "", 0).is_empty());
    }
    let mut store = store;
    let enroll = if let Some(store) = &mut store {
        assert_eq!(spec["interfaces"], 2);
        // Another client wins VID 1. Preserve that live client, an unrelated
        // link, and reclaim only the marked link to the deleted client.
        infra(l, "get", json!({"vms":[store],"metadata":[]}));
        call(l, "get", "", &json!({"vms":[vm],"metadata":[]}));
        let req = call(
            l,
            "update",
            "store-id",
            &json!({"error":"expected generation 2"}),
        );
        assert_eq!(req["generation"], 1);
        assert_eq!(req["spec"]["links"]["1.1"]["vm"], "new");
        store["generation"] = json!(2);
        store["spec"]["links"] = json!({
            "1.1":{"vm":"live","interface":1},
            "1.2":{"vm":"unrelated","interface":1},
            "1.3":{"vm":"deleted","interface":1}
        });
        store["spec"]["extensions"]["pasiv/nix-links"] = json!({"1.1":"live","1.3":"deleted"});
        infra(l, "get", json!({"vms":[store],"metadata":[]}));
        call(
            l,
            "get",
            "",
            &json!({"vms":[vm,{"vm":"live"}],"metadata":[]}),
        );
        store["generation"] = json!(3);
        store["spec"]["links"]["1.3"]["vm"] = json!("new");
        store["spec"]["extensions"]["pasiv/nix-links"]["1.3"] = json!("new");
        let req = call(l, "update", "store-id", store);
        assert_eq!(req["generation"], 2);
        assert_eq!(req["allowed_extensions"], json!(["pasiv"]));
        assert_eq!(req["spec"], store["spec"]);
        exec(
            l,
            "store-id",
            json!([INSTALLED, "coordinator-unlink", "3"]),
            "",
            0,
        );
        vm["spec"]["links"]["1"] = json!({"vm":"store-id","interface":1,"vlan":3});
        vm["generation"] = json!(2);
        let req = call(l, "update", "new", &vm);
        assert_eq!(req["generation"], 1);
        assert_eq!(req["spec"], vm["spec"]);
        exec(
            l,
            "store-id",
            json!([INSTALLED, "coordinator-link", "3", "new"]),
            "",
            0,
        );
        assert_eq!(call(l, "start", "new", &vm)["exec"], true);
        json!([INSTALLED, "enroll-link", "3", "new"])
    } else {
        json!([BOOT, "enroll", "server:9601", "new"])
    };

    if wrong_owner {
        exec(l, "new", enroll, "other-store\n", 0);
        let mut store = store.unwrap();
        infra(l, "get", json!({"vms":[store],"metadata":[]}));
        exec(
            l,
            "store-id",
            json!([INSTALLED, "coordinator-unlink", "3"]),
            "",
            0,
        );
        store["spec"]["links"]
            .as_object_mut()
            .unwrap()
            .remove("1.3");
        store["spec"]["extensions"]["pasiv/nix-links"]
            .as_object_mut()
            .unwrap()
            .remove("1.3");
        assert_eq!(call(l, "update", "store-id", &store)["spec"], store["spec"]);
        call(l, "kill", "new", &json!({"status":{"state":"running"}}));
        let watch = accept(l);
        assert_eq!(
            request(&watch),
            json!({"op":"get","version":1,"kind":"vm","id":"new","watch":true})
        );
        reply(&watch, json!({"status":{"state":"stopping"}}));
        reply(&watch, json!({"status":{"state":"stopped"}}));
        call(l, "delete", "new", &json!({}));
        return;
    }
    assert!(exec(l, "new", enroll, "store-id\n", 0).is_empty());
    if store.is_some() {
        exec(
            l,
            "new",
            json!([INSTALLED, "prepare", "packages", "hello", "git"]),
            "",
            0,
        );
        bind(l, "new", "packages", json!({"nix":"packages"}));
        // The asynchronous standby refill can race the main workload.
        let s = loop {
            let (socket, headers) = read_http(l, Some("access_test"));
            if headers.starts_with("GET /session ") {
                respond_on(socket, "403 Forbidden", "{}");
                continue;
            }
            if headers.starts_with("POST /session/keepalive ") {
                respond_on(socket, "200 OK", r#"{"expires_in":300}"#);
                continue;
            }
            assert!(headers.starts_with("GET /stream "));
            break upgrade(socket, &headers);
        };
        assert!(workload(&s, "new")["Main"].is_object());
        reply(&s, json!({"Attached":false}));
        assert_eq!(recv_frame(&s), Cbor::Text("Detach".into()));
        reply(&s, json!("Detached"));
        return;
    }
    vm["spec"]["pmem_links"] = json!({"0":{"vm":"store-id","volume":"store"}});
    vm["generation"] = json!(vm["generation"].as_u64().unwrap() + 1);
    let attach = accept(l);
    let req = request(&attach);
    assert_eq!(req["op"], "update");
    assert_eq!(req["spec"], vm["spec"]);
    reconcile(l, &attach, &vm);
    exec(l, "new", json!(["uname", "-m"]), "x86_64\n", 0);
    let init = exec(l, "new", json!([BOOT, "install-init"]), "", 0);
    assert!(init.starts_with(b"\x7fELF"));
    assert!(
        exec(
            l,
            "new",
            json!([BOOT, "prepare", "packages", "hello", "git"]),
            "",
            0
        )
        .is_empty()
    );
    exec(l, "new", json!([BOOT, "shutdown"]), "", 0);
    call(l, "stop", "new", &vm);
    vm["spec"]["tty"] = json!(true);
    assert_eq!(call(l, "update", "new", &vm)["spec"], vm["spec"]);
    bind(l, "new", "packages", json!({"nix":"packages"}));
    assert!(call(l, "start", "new", &vm).get("initrd").is_none());
}

#[test]
fn explicit_coordinator_and_fresh_vm_only() {
    let out = run(
        &[
            "nix",
            "packages",
            "-d",
            "--coordinator",
            "server:9601",
            "--packages",
            "hello",
            "git",
        ],
        |l| {
            state(l);
            provision_packages(l, None, false);
        },
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"new\n");
    let progress = String::from_utf8_lossy(&out.stderr);
    assert!(
        progress.contains("Enrolling the VM with the Nix coordinator"),
        "{progress}"
    );
    assert!(progress.contains("s elapsed)"), "{progress}");
    let out = run(&["nix", "builder", "--packages", "git"], state);
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
}

fn start_store(l: &TcpListener, advertised: Option<Value>) -> Value {
    state(l);
    infra(l, "get", json!({"vms":[],"metadata":[]}));
    missing(l, "nix/release");
    let s = accept(l);
    let spec = request_in(&s, INFRA)["spec"].clone();
    assert_eq!(spec["volumes"]["store"]["size_bytes"], 1u64 << 40);
    assert_eq!(spec["pmem_links"]["0"], json!({"volume":"store"}));
    assert_eq!(spec["uplink"], "outbound");
    assert_eq!(spec["interfaces"], 2);
    let mut vm = json!({"vm":"store-id","spec":spec,"generation":1,"status":{"boot":"initrd"}});
    reply(&s, vm.clone());
    if let Some(url) = advertised {
        vm["status"]["weirwall_url"] = url;
    }
    assert_eq!(call(l, "start", "store-id", &vm)["initrd"], true);

    vm
}

#[test]
fn invalid_guest_origin_discards_store_before_delegation() {
    let source = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(source.path(), b"pinned-source").unwrap();
    let path = source.path().to_str().unwrap();
    // Missing and null advertisements fall back to the test server's loopback origin.
    for (advertised, error) in [
        (None, "reachable from the VM"),
        (Some(Value::Null), "reachable from the VM"),
        (
            Some(json!("https://guest.example/path")),
            "HTTP(S) Weirwall origin",
        ),
        (Some(json!(false)), "Invalid guest Weirwall URL"),
    ] {
        let out = run(
            &[
                "nix",
                "--bootstrap-src",
                path,
                "--weir-wasm",
                path,
                "--store-size",
                "64GiB",
            ],
            |l| {
                start_store(l, advertised);
                call(
                    l,
                    "kill",
                    "store-id",
                    &json!({"status":{"state":"stopped"}}),
                );
                call(l, "delete", "store-id", &json!({}));
            },
        );
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(error));
    }
}

#[test]
fn automatic_store_delegates_only_to_the_scoped_weir_and_revokes_on_failure() {
    let wasm = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(wasm.path(), b"test-weir").unwrap();
    let source = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(source.path(), b"pinned-source").unwrap();
    for (fail, wrong_owner, size_only) in [
        (true, false, false),
        (false, true, false),
        (false, false, false),
        (false, false, true),
    ] {
        let mut args = vec![
            "nix",
            "--bootstrap-src",
            source.path().to_str().unwrap(),
            "--weir-wasm",
            wasm.path().to_str().unwrap(),
        ];
        let gateway = "http://192.0.2.1:1055";
        let expected_url = if size_only {
            args.extend(["--guest-weirwall-url", "https://guest.example"]);
            args.extend(["--store-size", "64GiB"]);
            "https://guest.example"
        } else {
            args.extend(["packages", "-d", "--packages", "hello", "git"]);
            gateway
        };
        let out = run(&args, |l| {
            let vm = start_store(l, Some(json!(gateway)));
            exec(l, "store-id", json!(["uname", "-m"]), "x86_64", 0);
            let (f, job) = internal_exec(l, "store-id");
            assert!(job["args"][2].as_str().unwrap().contains("mkfs.ext4"));
            assert!(receive_exec(&f, "", 0).starts_with(b"\x7fELF"));
            let (f, job) = internal_exec(l, "store-id");
            assert_eq!(job["args"][5], expected_url);
            assert_eq!(receive_exec(&f, "", 0), b"pinned-source");
            let (s, headers) = http(l, "POST /weir", None);
            assert!(headers.contains("application/cbor"));
            let Cbor::Map(reg) = recv_frame(&s) else {
                panic!()
            };
            assert_eq!(
                reg[&Cbor::Text("wasm".into())],
                Cbor::Bytes(b"test-weir".to_vec())
            );
            for (key, value) in [
                ("upstreams", json!({"pasiv":"access_test"})),
                ("memory_size", json!(4194304)),
                (
                    "configuration",
                    json!({"namespace":INFRA,"client_namespace":"alice::test","owner":"store-id","result_bytes":17179869184u64,"initrd_builder":true}),
                ),
            ] {
                assert_eq!(
                    reg[&Cbor::Text(key.into())],
                    serde_cbor::value::to_value(value).unwrap()
                );
            }
            respond_on(s, "200 OK", r#"{"token":"child-secret"}"#);
            let (f, job) = internal_exec(l, "store-id");
            assert!(job["args"][2].as_str().unwrap().contains("token"));
            let input = receive_exec(&f, "", i32::from(fail));
            assert_eq!(input, b"child-secret");
            if fail {
                respond(
                    l,
                    "DELETE /weir",
                    Some("child-secret"),
                    "204 No Content",
                    "",
                );
                call(
                    l,
                    "kill",
                    "store-id",
                    &json!({"status":{"state":"stopped"}}),
                );
                call(l, "delete", "store-id", &json!({}));
                return;
            }
            call(l, "stop", "store-id", &vm);
            call(l, "start", "store-id", &vm);
            exec(
                l,
                "store-id",
                json!([INSTALLED, "coordinator-ready"]),
                "",
                0,
            );
            bind(l, "store-id", "_nix_store", json!({"nix":"store"}));
            exec(
                l,
                "store-id",
                json!([INSTALLED, "coordinator-ready"]),
                "",
                0,
            );
            let m = infra(l, "create", json!({}));
            assert_eq!(m["spec"]["owner"], "global");
            assert_eq!(m["spec"]["data"]["version"], 1);
            assert_eq!(m["spec"]["data"]["store"], "store-id");
            if size_only {
                exec(
                    l,
                    "store-id",
                    json!(["/bin/pasiv-nix-coordinator", "store-size", "68719476736"]),
                    "68719476736\n",
                    0,
                );
            } else {
                provision_packages(l, Some(vm), wrong_owner);
            }
        });
        assert_eq!(
            out.status.success(),
            !fail && !wrong_owner,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stderr).contains("child-secret"));
        if size_only {
            assert_eq!(out.stdout, b"68719476736\n");
        }
    }
}

#[test]
fn nixos_update_reuses_disk_and_only_uploads_tracked_flake_files() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(dir.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    git(&["init", "-q"]);
    for file in ["flake.nix", "flake.lock"] {
        std::fs::write(dir.path().join(file), "original").unwrap();
    }
    git(&["add", "."]);
    std::fs::write(dir.path().join("flake.nix"), "dirty-source").unwrap();
    std::fs::write(dir.path().join("secret"), "never-share").unwrap();
    let reference = format!("{}#host", dir.path().display());
    for (fail, managed) in [(true, false), (false, false), (false, true)] {
        let flag = if managed { "--system" } else { "--nixos" };
        let policy = dir.path().join("policy.wasm");
        std::fs::write(&policy, b"test-policy").unwrap();
        let args = [
            "nix",
            "host",
            flag,
            &reference,
            "--weir-wasm",
            policy.to_str().unwrap(),
        ];
        let out = run(&args, |l| {
            let s = accept(l);
            assert_eq!(request(&s)["kind"], "namespace");
            let mut vm = json!({"vm":"host","spec":{"mode":"linux","init_args":["systemd"],"pmem_links":{"0":{"vm":"owner","volume":"store"}}},"status":{"state":"running"}});
            let record = json!({"extension":"pasiv/cli/v1","spec":{"owner":{"vm":"host"},"data":{"nix":"nixos"}}});
            if managed {
                vm["spec"]["interfaces"] = json!(2);
                vm["spec"]["uplink"] = json!("outbound");
                vm["spec"]["links"]["1"] = json!({"vm":"owner","interface":1,"vlan":253});
                let store = json!({"vm":"owner","spec":{
                    "uplink":"outbound","interfaces":2,"links":{"1.253":{"vm":"host","interface":1}},
                    "pmem_links":{"0":{"volume":"store"}},"volumes":{"store":{"size_bytes":1u64<<40}}
                },"status":{"state":"running","boot":"initrd"}});
                reply(&s, json!({"vms":[vm],"metadata":[record]}));
                let mut store = store;
                store["spec"]["init_args"] = json!(["systemd"]);
                let data = json!({"vms":[store],"metadata":[
                    {"extension":"pasiv/cli/v1","name":"name/_nix_store","spec":{"owner":{"vm":"owner"}}},
                    {"extension":"pasiv/cli/v1","spec":{"owner":{"vm":"owner"},"data":{"nix":"store"}}}
                ]});
                infra(l, "get", data.clone());
                infra(l, "get", data);
                missing(l, "nix/release");
                let (f, job) = internal_exec(l, "owner");
                assert_eq!(job["args"][5], "upgrade");
                receive_exec(&f, "", 0);
                let (s, _) = http(l, "POST /weir", None);
                let Cbor::Map(reg) = recv_frame(&s) else {
                    panic!()
                };
                assert_eq!(
                    reg[&Cbor::Text("wasm".into())],
                    Cbor::Bytes(b"test-policy".to_vec())
                );
                respond_on(s, "200 OK", r#"{"token":"replacement"}"#);
                let input = exec(
                    l,
                    "owner",
                    json!([
                        "/bin/pasiv-nix-coordinator",
                        "install-policy",
                        job["args"][7]
                    ]),
                    "",
                    0,
                );
                assert_eq!(input, b"replacement");
                exec(l, "owner", json!([INSTALLED, "coordinator-ready"]), "", 0);
                let meta = infra(l, "create", json!({}));
                assert_eq!(meta["spec"]["data"]["policy"].as_str().unwrap().len(), 64);
                exec(
                    l,
                    "owner",
                    json!([INSTALLED, "coordinator-link", "253"]),
                    "",
                    0,
                );
            } else {
                reply(&s, json!({"vms":[vm],"metadata":[record]}));
                infra(l, "get", json!({"vms":[],"metadata":[]}));
            }
            call(l, "stop", "host", &vm);
            assert_eq!(call(l, "start", "host", &vm)["initrd"], true);
            mount_disk(l, "host");
            exec(l, "host", json!([BOOT, "resume", "host"]), "", 0);
            let archive = exec(
                l,
                "host",
                json!([BOOT, "prepare", "nixos", "host"]),
                "",
                i32::from(fail),
            );
            let text = String::from_utf8_lossy(&archive);
            assert!(text.contains("dirty-source") && text.contains("flake.lock"));
            assert!(!text.contains("never-share") && !text.contains(".git/"));
            exec(l, "host", json!([BOOT, "shutdown"]), "", 0);
            call(l, "stop", "host", &vm);
            if !fail {
                assert!(call(l, "start", "host", &vm).get("initrd").is_none());
            }
        });
        assert_eq!(
            out.status.success(),
            !fail,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn rejects_misconfigured_store() {
    let out = run(&["nix", "guest", "--packages", "hello"], |l| {
        state(l);
        infra(
            l,
            "get",
            json!({"vms":[{"vm":"_nix_store","spec":{"uplink":"shared","interfaces":2,
            "pmem_links":{"0":{"volume":"store"}},"volumes":{"store":{"size_bytes":1u64<<40}}}}],
            "metadata":[{"extension":"pasiv/cli/v1","spec":{"owner":{"vm":"_nix_store"},"data":{"nix":"store"}}}]}),
        );
        missing(l, "nix/release");
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("as the Nix coordinator"));
}
