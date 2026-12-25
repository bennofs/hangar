use super::*;
use serde_cbor::Value as Cbor;

const BOOT: &str = "/mnt/bin/pasiv-nix-boot";

fn recv_json(s: &std::net::TcpStream) -> Value {
    serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(s)).unwrap()
}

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
    let mut vm;
    let spec;
    if store.is_some() {
        missing(l, "nix/standby");
        missing(l, "nix/seed");
        // First managed launch builds and freezes the client seed VM once.
        let s = accept(l);
        let req = request(&s);
        assert_eq!(req["op"], "create");
        let seed_spec = req["spec"].clone();
        assert_eq!(seed_spec["pmems"], 2);
        assert_eq!(seed_spec["volumes"]["result"]["size_bytes"], 256u64 << 30);
        assert_eq!(seed_spec["interfaces"], 1);
        assert_eq!(seed_spec["uplink"], "none");
        assert_eq!(seed_spec["memory_mib"], 256);
        assert_eq!(seed_spec["tty"], true);
        let mut seed = json!({"vm":"seed","generation":1,"incarnation":"seed-inc","spec":seed_spec,"status":{"state":"stopped","checkpoints":[]}});
        reply(&s, seed.clone());
        let slot = json!({"id":"seed-slot","generation":1,"spec":{"extension":"pasiv/cli/v1","name":"nix/seed","owner":"global","data":{"state":"building","vm":"seed","incarnation":"seed-inc"}}});
        assert_eq!(infra(l, "create", slot.clone())["spec"]["name"], "nix/seed");
        assert_eq!(call(l, "start", "seed", &seed)["initrd"], true);
        exec(l, "seed", json!(["uname", "-m"]), "x86_64", 0);
        let f = accept(l);
        assert!(
            helper(&f, "seed")["args"][2]
                .as_str()
                .unwrap()
                .contains("mkfs.ext4")
        );
        assert!(receive_exec(&f, "", 0).starts_with(b"\x7fELF"));
        let f = accept(l);
        assert!(
            helper(&f, "seed")["args"][2]
                .as_str()
                .unwrap()
                .contains("store.img")
        );
        assert!(receive_exec(&f, "", 0).starts_with(b"#!/run/busybox"));
        call(l, "stop", "seed", &seed);
        let mut store_shared = store.clone().unwrap();
        store_shared["spec"]["volumes"]["store"]["share"]["seed"] = json!("ro");
        assert_eq!(
            call(l, "update", "store-id", &store_shared)["spec"]["volumes"]["store"]["share"]
                ["seed"],
            "ro"
        );
        seed["spec"]["pmem_links"] = json!({"0":{"vm":"store-id","volume":"store"},"1":{"volume":"result"}});
        assert_eq!(
            call(l, "update", "seed", &seed)["spec"]["pmem_links"],
            seed["spec"]["pmem_links"]
        );
        assert_eq!(call(l, "start", "seed", &seed)["exec"], true);
        let m = accept(l);
        assert!(
            helper(&m, "seed")["args"][3]
                .as_str()
                .unwrap()
                .contains("mount -t storefs")
        );
        receive_exec(&m, "", 0);
        seed["status"]["checkpoints"] = json!([{"id":"cp-1","kind":"full"}]);
        let s = accept(l);
        assert_eq!(
            recv_json(&s),
            json!({"version":1,"namespace":"alice::test","op":"checkpoint","vm":"seed","kind":"full","volumes":[{"volume":"root"}]})
        );
        reply(&s, json!({"type":"captured","checkpoint":"cp-1"}));
        reply(&s, json!({"type":"done","checkpoint":"cp-1","vm":seed}));
        call(l, "stop", "seed", &seed);
        seed["spec"]["frozen"] = json!(true);
        assert_eq!(call(l, "update", "seed", &seed)["spec"]["frozen"], true);
        assert_eq!(
            infra(l, "update", slot)["spec"]["data"]["state"],
            "ready"
        );
        // Client VM is cloned from the frozen seed and restored from its checkpoint.
        spec = seed["spec"].clone();
        vm = json!({"vm":"new","generation":1,"incarnation":"token","spec":spec});
        call(l, "copy", "seed", &vm);
        vm["spec"]["memory_mib"] = json!(0);
        vm["spec"]["uplink"] = json!("outbound");
        // Boot settings can't change while the clone has a checkpoint.
        vm["spec"]["pmem_links"] = json!({"0":{"vm":"store-id","volume":"store"},"1":{"volume":"result"}});
        // preboot runs in parallel with update + restore.
        let (mut saw_preboot, mut saw_update, mut saw_restore) = (false, false, false);
        while !(saw_preboot && saw_update && saw_restore) {
            let s = accept(l);
            let req = recv_json(&s);
            match req["op"].as_str().unwrap() {
                "vsock" => {
                    assert_eq!(req["namespace"], INFRA);
                    assert_eq!(req["vm"], "store-id");
                    let job = recv_json(&s);
                    assert_eq!(
                        job["Run"]["args"],
                        json!(["/bin/pasiv-nix-coordinator", "preboot", "new", "token"])
                    );
                    receive_exec(&s, "descriptor", 0);
                    saw_preboot = true;
                }
                "update" => {
                    assert_eq!(req["id"], "new");
                    assert_eq!(req["spec"], vm["spec"]);
                    reply(&s, vm.clone());
                    saw_update = true;
                }
                "restore" => {
                    assert_eq!(req["vm"], "new");
                    assert_eq!(req["reseed"], true);
                    reply(&s, vm.clone());
                    saw_restore = true;
                }
                other => panic!("unexpected op {other}"),
            }
        }
    } else {
        let s = accept(l);
        let req = request(&s);
        assert_eq!(req["op"], "create");
        spec = req["spec"].clone();
        assert_eq!(spec["pmems"], 1);
        assert_eq!(spec["uplink"], "outbound");
        vm = json!({"vm":"new","generation":1,"incarnation":"token","spec":spec});
        reply(&s, vm.clone());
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
        assert!(args["args"][2].as_str().unwrap().contains("#standalone"));
        assert!(!receive_exec(&f, "", 0).is_empty());
    }
    assert_eq!(spec["interfaces"], 1);
    let enroll = if store.is_some() {
        json!([
            INSTALLED,
            "enroll",
            "[fd42::1]:9601",
            "new",
            "token",
            "descriptor"
        ])
    } else {
        json!([BOOT, "enroll", "[fd42::9]:9601", "new", "token"])
    };

    let enroll_reply = if wrong_owner {
        "other-store\n"
    } else if store.is_some() {
        "store-id\n"
    } else {
        "owner\n"
    };
    if store.is_some() {
        // discard runs in parallel with enroll.
        let (mut saw_discard, mut saw_enroll) = (false, false);
        while !(saw_discard && saw_enroll) {
            let s = accept(l);
            let req = recv_json(&s);
            match req["op"].as_str().unwrap() {
                "discard" => {
                    assert_eq!(req["vm"], "new");
                    reply(&s, vm.clone());
                    saw_discard = true;
                }
                "vsock" => {
                    assert_eq!(req["vm"], "new");
                    let job = recv_json(&s);
                    assert_eq!(job["Run"]["args"], enroll);
                    receive_exec(&s, enroll_reply, 0);
                    saw_enroll = true;
                }
                other => panic!("unexpected op {other}"),
            }
        }
        if wrong_owner {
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
    } else if wrong_owner {
        exec(l, "new", enroll, "other-store\n", 0);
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
    } else {
        assert!(exec(l, "new", enroll, "store-id\n", 0).is_empty());
    }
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
            "[fd42::9]:9601",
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
    assert_eq!(spec["uplink"], "shared");
    assert_eq!(spec["interfaces"], 1);
    let mut vm = json!({"vm":"store-id","spec":spec,"generation":1,"status":{"boot":"initrd","network":["192.0.2.2","192.0.2.1","fd42::1","fe80::1"]}});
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
            assert_eq!(job["args"][7], "fd42::1");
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
                    json!({"namespace":INFRA,"client_namespace":"alice::test","owner":"store-id","result_bytes":274877906944u64}),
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
                vm["spec"]["interfaces"] = json!(1);
                vm["spec"]["uplink"] = json!("outbound");
                let store = json!({"vm":"owner","spec":{
                    "uplink":"shared","interfaces":1,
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
