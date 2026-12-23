//! Run the real CLI against a local Weirwall stand-in. Each example starts fresh.
//! Read the arguments to `run` as a shell command. The closure checks the
//! requests and supplies replies, then the test checks what the user sees.

mod support;

use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Stdio},
};
use support::*;

// 1. Boot a blank VM and find it in the catalog.
//
// Pasiv creates the VM for us. The CLI names it before booting the tools
// environment, leaving the persistent mode ready for an installed image.

#[test]
fn boot_a_blank_vm_in_the_tools_initrd() {
    let output = run(
        &[
            "run",
            "tools",
            "--blank",
            "--initrd",
            "-d",
            "--memory-mib",
            "768",
            "--pmems",
            "2",
            "--interfaces",
            "3",
        ],
        |listener| {
            state(listener);
            let create = accept(listener);
            let request_vm = request(&create);
            assert_eq!(request_vm["kind"], "vm");
            assert_eq!(request_vm["spec"]["memory_mib"], 768);
            assert_eq!(request_vm["spec"]["pmems"], 2);
            assert_eq!(request_vm["spec"]["interfaces"], 3);
            assert_eq!(request_vm["spec"]["disk"], json!({"volume":"root"}));
            assert_eq!(request_vm["spec"]["volumes"], json!({"root":{}}));
            assert!(request_vm["spec"].get("checkpoint").is_none());
            assert_eq!(request_vm["spec"]["guest_checkpoint"], false);
            assert_eq!(request_vm["spec"]["exportable"], true);
            assert_eq!(request_vm["spec"]["uplink"], "none");
            let vm = json!({"vm":"new","generation":1,"spec":request_vm["spec"]});
            reply(&create, vm.clone());

            record(listener, json!({}));
            let name = accept(listener);
            assert_eq!(request(&name)["spec"]["name"], "name/tools");
            reply(&name, json!({}));

            let start = accept(listener);
            assert_eq!(
                request(&start),
                json!({"version":1,"op":"start","vm":"new","initrd":true})
            );
            reply(&start, vm);
        },
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"new\n");
}

#[test]
fn create_a_vm_with_settings_only_exports() {
    for flags in [&["--exportable", "false"][..], &["--exportable=false"]] {
        let mut args = vec!["run", "tools", "--blank", "--initrd", "-d"];
        args.extend_from_slice(flags);
        let output = run(&args, |listener| {
            state(listener);
            let create = accept(listener);
            let create_request = request(&create);
            assert_eq!(create_request["spec"]["exportable"], false);
            assert_eq!(create_request["spec"]["interfaces"], 2);
            reply(&create, json!({"error":"test create failure"}));
        });
        assert!(String::from_utf8_lossy(&output.stderr).contains("test create failure"));
    }
}

#[test]
fn toggle_guest_checkpoints_on_a_running_vm() {
    for (flag, enabled) in [
        ("--guest-checkpoint", true),
        ("--guest-checkpoint=false", false),
    ] {
        let output = run(&["update", "v", flag], |listener| {
            let catalog = accept(listener);
            assert_eq!(request(&catalog)["kind"], "namespace");
            let mut spec = json!({"guest_checkpoint":!enabled,"uplink":"outbound"});
            reply(
                &catalog,
                json!({
                    "metadata":[], "vms":[{"vm":"v","status":{"state":"running"},"generation":7,"spec":spec}]
                }),
            );
            let update = accept(listener);
            spec["guest_checkpoint"] = json!(enabled);
            assert_eq!(
                request(&update),
                json!({
                    "version":1,"op":"update","kind":"vm","id":"v","generation":7,"spec":spec
                })
            );
            reply(&update, json!({}));
        });
        assert!(output.status.success(), "{:?}", output.stderr);
    }
}

#[test]
fn report_plugged_memory_or_cold_boot_target() {
    let output = run(&["ls", "--json"], |listener| {
        let catalog = accept(listener);
        request(&catalog);
        reply(
            &catalog,
            json!({"global":{"memory_mib":2048},"metadata":[],"vms":[
                {"vm":"running","spec":{"memory_mib":512},"status":{"running":true,"memory_mib":640}},
                {"vm":"fixed","spec":{"memory_mib":768}},
                {"vm":"default","spec":{"memory_mib":0}}
            ]}),
        );
    });
    let rows: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    for (id, memory) in [("running", 640), ("fixed", 768), ("default", 2048)] {
        assert_eq!(
            rows.iter().find(|row| row["id"] == id).unwrap()["memory"],
            memory
        );
    }
}

#[test]
fn memory_update_preserves_other_settings() {
    for (args, enabled) in [
        (vec!["update", "v", "--memory-mib", "0"], true),
        (
            vec![
                "update",
                "v",
                "--memory-mib",
                "0",
                "--guest-checkpoint=false",
            ],
            false,
        ),
    ] {
        let output = run(&args, |listener| {
            let catalog = accept(listener);
            request(&catalog);
            let mut spec = json!({"guest_checkpoint":true,"memory_mib":768,"extensions":{"other/settings":[1,null,{"a":false}]}});
            reply(
                &catalog,
                json!({"metadata":[],"vms":[{"vm":"v","generation":7,"spec":spec}]}),
            );
            let update = accept(listener);
            spec["memory_mib"] = json!(0);
            spec["guest_checkpoint"] = json!(enabled);
            assert_eq!(
                request(&update),
                json!({"version":1,"op":"update","kind":"vm","id":"v","generation":7,"spec":spec})
            );
            reply(&update, json!({}));
        });
        assert!(output.status.success());
    }
}

#[test]
fn updates_follow_the_accepted_generation() {
    for (event, error) in [
        (
            json!({"generation":4,"status":{"applied_generation":4,"memory_mib":1024}}),
            "",
        ),
        (
            json!({"generation":5,"status":{"applied_generation":4}}),
            "superseded",
        ),
        (json!({"deleted":true}), "deleted"),
        (
            json!({"generation":4,"status":{"applied_generation":3,"errors":{"memory":"busy"}}}),
            "memory: busy",
        ),
    ] {
        let output = run(&["update", "builder", "--memory-mib", "512"], |l| {
            state(l);
            let update = accept(l);
            assert_eq!(request(&update)["spec"]["init_args"], json!(["container"]));
            let pending =
                json!({"vm":"src","generation":4,"status":{"applied_generation":3,"errors":{}}});
            reply(&update, pending.clone());
            let watch = accept(l);
            assert_eq!(
                request(&watch),
                json!({"version":1,"op":"get","kind":"vm","id":"src","watch":true})
            );
            reply(&watch, pending);
            reply(&watch, event);
        });
        assert_eq!(output.status.success(), error.is_empty(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }
}

#[test]
fn checkpoint_includes_only_requested_storage() {
    let output = run(
        &[
            "checkpoint",
            "v",
            "--volume",
            "cache",
            "--volume",
            "0000a/logs",
        ],
        |l| {
            let lookup = accept(l);
            assert_eq!(request(&lookup)["kind"], "namespace");
            reply(
                &lookup,
                json!({"metadata":[],"vms":[{"vm":"v","spec":{"volumes":{"root":{},"cache":{}}},"status":{"state":"paused","pmem_links":{"0":{"reference":{"vm":"0000a","volume":"logs"}}}}}]}),
            );
            let socket = accept(l);
            assert_eq!(
                request(&socket),
                json!({"version":1,"op":"checkpoint","vm":"v","kind":"full","volumes":[{"volume":"cache"},{"vm":"0000a","volume":"logs"}]})
            );
            reply(&socket, json!({"type":"captured"}));
            reply(
                &socket,
                json!({"type":"done","checkpoint":"saved","vm":{"vm":"v"}}),
            );
        },
    );
    assert!(output.status.success(), "{output:?}");
    let output = run(&["checkpoint", "builder", "--no-volumes"], |l| {
        state(l);
        let socket = accept(l);
        assert_eq!(request(&socket)["volumes"], json!([]));
        reply(&socket, json!({"type":"captured"}));
        reply(
            &socket,
            json!({"type":"done","checkpoint":"saved","vm":{"vm":"src"}}),
        );
    });
    assert!(output.status.success(), "{output:?}");
    let output = run(&["checkpoint", "builder", "--volume", "missing"], state);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown volume missing"));
}

#[test]
fn checkpoint_and_discard_choose_their_own_kind() {
    for (args, kind) in [
        (vec!["checkpoint", "builder", "--kind", "disk"], "disk"),
        (vec!["discard", "builder", "--kind", "ram"], "ram"),
        (vec!["discard", "builder"], "all"),
    ] {
        let output = run(&args, |l| {
            state(l);
            let socket = accept(l);
            assert_eq!(
                request(&socket),
                json!({"version":1,"op":args[0],"vm":"src","kind":kind})
            );
            if args[0] == "checkpoint" {
                reply(&socket, json!({"type":"captured"}));
                reply(
                    &socket,
                    json!({"type":"done","checkpoint":"saved","vm":{"vm":"src"}}),
                );
            } else {
                reply(&socket, json!({}));
            }
        });
        assert!(output.status.success(), "{output:?}");
        if args[0] == "checkpoint" {
            assert_eq!(output.stdout, b"saved\n");
        }
    }
    for op in ["restore", "discard"] {
        let output = run(&[op, "builder", "--checkpoint", "saved"], |l| {
            state(l);
            let s = accept(l);
            let req = request(&s);
            assert_eq!(req["op"], op);
            assert_eq!(req["checkpoint"], "saved");
            reply(&s, json!({}));
        });
        assert!(output.status.success());
    }
    let output = run(
        &["checkpoint", "builder", "--kind", "disk", "--compact"],
        state,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--compact requires --kind full"));
}

#[test]
fn list_shows_frozen_vms_first_without_type_prefixes() {
    let catalog = |listener: &TcpListener| {
        let s = accept(listener);
        assert_eq!(request(&s)["kind"], "namespace");
        reply(
            &s,
            json!({
                "global":{}, "metadata":[],
                "vms":[
                    {"vm":"a","spec":{"frozen":false},"status":{"state":"stopped"}},
                    {"vm":"z","spec":{"frozen":true}}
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
    assert!(rows.iter().all(|r| r["kind"] == "vm"));
    assert!(
        rows.iter()
            .all(|r| r.get("scope").is_none() && r.get("public").is_none())
    );
}

#[test]
fn list_all_discovers_namespaces_before_loading_each_catalog() {
    let catalogs = |listener: &TcpListener| {
        let discovery = accept(listener);
        assert_eq!(
            request_in(&discovery, ""),
            json!({"version":1,"op":"list_namespaces"})
        );
        let namespaces = ["alice::dev::east", "alice::prod"];
        reply(&discovery, json!(namespaces));
        for (namespace, id) in namespaces.into_iter().zip(["a", "b"]) {
            let socket = accept(listener);
            assert_eq!(
                request_in(&socket, namespace),
                json!({"version":1,"op":"get","kind":"namespace","id":""})
            );
            reply(
                &socket,
                json!({
                    "global":{}, "vms":[{"vm":id}],
                    "metadata":[{"extension":"pasiv/cli/v1","name":"name/web",
                                 "spec":{"owner":{"vm":id}}}]
                }),
            );
        }
    };
    let output = run(&["ls", "--all"], catalogs);
    assert!(output.status.success());
    let table = String::from_utf8(output.stdout).unwrap();
    let columns: Vec<_> = table
        .lines()
        .map(|line| line.split_whitespace().take(2).collect::<Vec<_>>())
        .collect();
    assert_eq!(
        columns,
        [
            ["NAMESPACE", "NAME"],
            ["alice::dev::east", "web"],
            ["alice::prod", "web"]
        ]
    );

    let output = run(&["ls", "--all", "--json"], catalogs);
    assert!(output.status.success());
    let rows: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["namespace"], "alice::dev::east");
    assert_eq!(rows[0]["id"], "a");
    assert_eq!(rows[1]["namespace"], "alice::prod");
    assert_eq!(rows[1]["id"], "b");
}

#[test]
fn list_all_with_no_namespaces_returns_an_empty_array() {
    let output = run(&["ls", "--all", "--json"], |listener| {
        let socket = accept(listener);
        assert_eq!(request_in(&socket, "")["op"], "list_namespaces");
        reply(&socket, json!([]));
    });
    assert!(output.status.success());
    assert_eq!(output.stdout, b"[]\n");
}

#[test]
fn inspect_shows_vm_name_and_source() {
    let output = run(&["inspect", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s)["vm"], "src");
        reply(&s, json!({}));
    });
    let info: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(info["source"], "base");
    assert_eq!(info["name"], "builder");
    assert_eq!(info["vm"], "src");
    assert_eq!(info["checkpoint"], "full");
    assert_eq!(info["checkpoint_id"], "222222222222222222222222");
    for target in ["side", "base/cache", "builder/missing"] {
        assert!(!run(&["inspect", target], state).status.success());
    }
}

#[test]
fn pipe_input_and_output_through_exec() {
    let output = run_with_input(
        &["exec", "--tty=false", "builder", "cat"],
        Stdio::piped(),
        |l, child| {
            state(l);
            let (renewal, headers) = read_http(l, Some("access_test"));
            assert!(headers.starts_with("POST /session/keepalive HTTP/1.1\r\n"));
            respond_on(renewal, "200 OK", r#"{"expires_in":300}"#);
            let s = accept(l);
            assert_eq!(
                workload(&s, "src"),
                json!({"Run":{"args":["cat"],"tty":false}})
            );
            child.stdin.take().unwrap().write_all(b"hello").unwrap();
            let input = recv_frame(&s);
            assert_eq!(input, frame_bytes("Data", b"hello"));
            frame_data(&s, b"hello");
            let eof = recv_frame(&s);
            assert_eq!(eof, serde_cbor::Value::Text("Eof".into()));
            reply(&s, json!({"Exit":0}));
        },
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"hello");
}

#[test]
fn exec_stops_when_the_session_cannot_be_kept_alive() {
    let output = run(&["exec", "--tty=false", "builder", "cat"], |l| {
        state(l);
        respond(
            l,
            "POST /session/keepalive",
            Some("access_test"),
            "401 Unauthorized",
            "",
        );
    });
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("Could not keep your Weirwall session alive"),
        "{error}"
    );
}

#[test]
fn active_exec_keeps_its_weirwall_stream_alive() {
    let output = run(&["exec", "--tty=false", "builder", "cat"], |l| {
        state(l);
        respond(
            l,
            "POST /session/keepalive",
            Some("access_test"),
            "200 OK",
            r#"{"expires_in":2}"#,
        );
        let stream = accept(l);
        assert_eq!(
            workload(&stream, "src"),
            json!({"Run":{"args":["cat"],"tty":false}})
        );
        assert_eq!(recv_frame(&stream), serde_cbor::Value::Text("Eof".into()));
        respond(
            l,
            "POST /session/keepalive",
            Some("access_test"),
            "200 OK",
            r#"{"expires_in":2}"#,
        );
        reply(&stream, json!({"Exit":0}));
    });
    assert!(output.status.success(), "{:?}", output.stderr);
}

#[test]
fn lifecycle_commands_omit_generation() {
    for op in ["stop", "kill", "restart", "pause", "resume", "restore"] {
        let output = run(&[op, "builder"], |listener| {
            state(listener);
            let socket = accept(listener);
            let expected = json!({"op":op,"version":1,"vm":"src"});
            assert_eq!(request(&socket), expected);
            reply(&socket, json!({}));
        });
        assert!(output.status.success());
    }
}

#[test]
fn cpu_updates_the_resolved_spec_without_waiting_for_the_supervisor() {
    for weight in [0, 10000] {
        let output = run(&["cpu", "builder", &weight.to_string()], |listener| {
            state(listener);
            let socket = accept(listener);
            assert_eq!(
                request(&socket),
                json!({"op":"update","version":1,"kind":"vm","id":"src","generation":3,
                    "spec":{"frozen":false,"links":{},"mode":"linux","init_args":["container"],
                            "uplink":"none","cpu_weight":weight}})
            );
            reply(
                &socket,
                json!({"vm":"src","generation":4,"status":{"applied_generation":2}}),
            );
        });
        assert!(output.status.success());
    }
}

#[test]
fn checkpoint_coordinates_running_and_paused_vms() {
    for case in ["success", "pause", "capture", "publish"] {
        let output = run(&["checkpoint", "tools", "firmware", "waiting"], |l| {
            let catalog = accept(l);
            request(&catalog);
            reply(
                &catalog,
                json!({"metadata":[],"vms":[
                    {"vm":"tools","spec":{"mode":"uefi"},"status":{"state":"running","boot":"initrd"}},
                    {"vm":"firmware","status":{"state":"running","boot":"windows"}},
                    {"vm":"waiting","status":{"state":"paused","boot":"container"}}
                ]}),
            );
            let operation = |op: &str, id: &str| {
                let s = accept(l);
                let mut expected = json!({"version":1,"op":op,"vm":id});
                if op == "checkpoint" {
                    expected["kind"] = json!("full");
                }
                assert_eq!(request(&s), expected);
                s
            };
            reply(&operation("sync", "tools"), json!({}));
            reply(&operation("pause", "tools"), json!({}));
            let pause = operation("pause", "firmware");
            if case == "pause" {
                reply(&pause, json!({"error":"pause failed"}));
                reply(&operation("resume", "tools"), json!({}));
                return;
            }
            reply(&pause, json!({}));
            let streams =
                ["tools", "firmware", "waiting"].map(|id| (id, operation("checkpoint", id)));
            for (id, s) in &streams {
                if case == "capture" && *id == "tools" {
                    reply(s, json!({"error":"capture failed"}));
                } else {
                    reply(s, json!({"type":"captured"}));
                }
            }
            for id in ["tools", "firmware"] {
                reply(&operation("resume", id), json!({}));
            }
            for (id, s) in streams {
                if case == "capture" && id == "tools" {
                    continue;
                }
                if case == "publish" && id == "waiting" {
                    reply(&s, json!({"error":"publish failed"}));
                } else {
                    reply(
                        &s,
                        json!({"type":"done","checkpoint":"saved","vm":{"vm":id}}),
                    );
                }
            }
        });
        assert_eq!(output.status.success(), case == "success", "{case}");
        if case != "success" {
            assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("{case} failed")));
        }
    }
}

#[test]
fn rejects_duplicate_checkpoint_ids_before_sync() {
    let output = run(&["checkpoint", "p", "test"], running_vm);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Duplicate"));
}

#[test]
fn compact_restores_after_success_failure_and_concurrent_edits() {
    for case in [
        "success",
        "failure",
        "uplink",
        "memory",
        "second-vm",
        "reconcile",
        "group",
    ] {
        let args = if matches!(case, "second-vm" | "group") {
            vec!["checkpoint", "v", "side", "--compact"]
        } else {
            vec!["checkpoint", "v", "--compact"]
        };
        let output = run(&args, |listener| {
            let mut vm = json!({"vm":"v","generation":7,
                "spec":{"backend":"firecracker","memory_mib":0,"balloon_mib":0,"uplink":"none"},
                "status":{"state":"running","boot":"container","balloon_mib":0}});
            let mut side = vm.clone();
            side["vm"] = json!("side");
            if case != "second-vm" {
                side["spec"]["balloon_mib"] = json!(64);
            }
            let catalog = accept(listener);
            request(&catalog);
            reply(&catalog, json!({"metadata":[],"vms":[vm,side]}));
            for id in &args[1..args.len() - 1] {
                let s = accept(listener);
                assert_eq!(request(&s), json!({"version":1,"op":"sync","vm":id}));
                reply(&s, json!({}));
            }
            let s = accept(listener);
            assert_eq!(request(&s), json!({"version":1,"op":"metrics","vm":"v"}));
            reply(
                &s,
                json!({"actual_bytes":1024 << 20,"untrusted_guest":"MemTotal: 983040 kB\nMemAvailable: 819200 kB"}),
            );
            let s = accept(listener);
            vm["spec"]["memory_mib"] = json!(512);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"update","kind":"vm","id":"v","generation":7,"spec":vm["spec"]})
            );
            vm["generation"] = json!(8);
            if case == "reconcile" {
                vm["status"]["errors"] = json!({"memory":"failed to shrink"});
                vm["status"]["applied_generation"] = json!(7);
                reply(&s, vm);
                let restore = accept(listener);
                let update = request(&restore);
                assert_eq!(update["generation"], 8);
                assert_eq!(update["spec"]["memory_mib"], 0);
                reply(&restore, json!({}));
                return;
            }
            reply(&s, vm.clone());

            let group_op = |op: &str| {
                for id in ["v", "side"] {
                    let s = accept(listener);
                    assert_eq!(request(&s), json!({"version":1,"op":op,"vm":id}));
                    reply(&s, json!({}));
                }
            };
            if case == "group" {
                group_op("pause");
            }
            let capture = accept(listener);
            let other = (case == "group").then(|| {
                let s = accept(listener);
                assert_eq!(
                    request(&s),
                    json!({"version":1,"op":"checkpoint","kind":"full","vm":"side"})
                );
                reply(&s, json!({"type":"captured"}));
                s
            });
            let finish = || {
                reply(
                    &capture,
                    json!({"type":"done","checkpoint":"saved","vm":{"vm":"v"}}),
                )
            };
            if case == "second-vm" {
                assert_eq!(
                    request(&capture),
                    json!({"version":1,"op":"metrics","vm":"side"})
                );
                reply(&capture, json!({"error":"metrics failed"}));
            } else {
                assert_eq!(
                    request(&capture),
                    json!({"version":1,"op":"checkpoint","kind":"full","vm":"v"})
                );
                if case == "failure" {
                    reply(&capture, json!({"error":"checkpoint failed"}));
                } else {
                    reply(&capture, json!({"type":"captured"}));
                }
            }
            if case == "group" {
                group_op("resume");
            }
            let s = accept(listener);
            let mut restored = vm["spec"].clone();
            restored["memory_mib"] = json!(0);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"update","kind":"vm","id":"v","generation":8,"spec":restored})
            );
            if matches!(case, "uplink" | "memory") {
                reply(&s, json!({"error":"expected generation 9"}));
                let s = accept(listener);
                assert_eq!(
                    request(&s),
                    json!({"version":1,"op":"get","kind":"vm","id":"v"})
                );
                vm["generation"] = json!(9);
                if case == "memory" {
                    vm["spec"]["memory_mib"] = json!(896);
                    reply(&s, vm);
                    finish();
                    return;
                }
                vm["spec"]["uplink"] = json!("shared");
                reply(&s, vm);
                let s = accept(listener);
                restored["uplink"] = json!("shared");
                assert_eq!(
                    request(&s),
                    json!({"version":1,"op":"update","kind":"vm","id":"v","generation":9,"spec":restored})
                );
                reply(&s, json!({}));
            } else {
                reply(&s, json!({}));
            }
            if !matches!(case, "failure" | "second-vm") {
                finish();
                if let Some(s) = other {
                    reply(
                        &s,
                        json!({"type":"done","checkpoint":"saved","vm":{"vm":"side"}}),
                    );
                }
            }
        });
        assert_eq!(
            output.status.success(),
            !matches!(case, "failure" | "second-vm" | "reconcile"),
            "{case}: {:?}",
            output.stderr
        );
    }
}

// 2. Run an image, override its command and detach from the main workload.

#[test]
fn run_records_the_source_before_starting_the_copy() {
    let output = run(&["run", "test", "-f", "base", "-d"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"copy","vm":"old"}));
        reply(
            &s,
            json!({"vm":"new","spec":{"mode":"linux","init_args":["container"],"frozen":false}}),
        );
        let update = accept(l);
        let req = request(&update);
        assert_eq!(req["op"], "update");
        assert_eq!(req["spec"]["tty"], true);
        reply(&update, json!({"vm":"v"}));
        record(l, json!({"source":"base"}));
        let s = accept(l);
        assert_eq!(request(&s)["spec"]["name"], "name/test");
        reply(&s, json!({}));
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"start","vm":"new"}));
        reply(&s, json!({"vm":"new"}));
    });
    assert!(output.status.success());
}

#[test]
fn custom_run_uses_one_time_boot_and_attached_main_exec() {
    for (initrd, tty) in [(false, true), (true, true), (true, false)] {
        let mut args = vec!["run", "builder"];
        if initrd {
            args.push("--initrd");
        }
        if !tty {
            args.push("--tty=false");
        }
        args.extend(["sh", "-c", "echo hello; exit 23"]);
        let out = run(&args, |l| {
            state(l);
            let start = accept(l);
            let flag = if initrd { "initrd" } else { "exec" };
            assert_eq!(
                request(&start),
                json!({"version":1,"op":"start","vm":"src",flag:true})
            );
            reply(
                &start,
                json!({"vm":"src","spec":{"mode":"linux"},"status":{"boot":if initrd {"initrd"} else {"exec"}}}),
            );
            let exec = accept(l);
            assert_eq!(
                workload(&exec, "src"),
                json!({"Main":{"args":["sh","-c","echo hello; exit 23"],"tty":tty}})
            );
            reply(&exec, json!({"Attached":tty}));
            frame_data(&exec, b"hello\n");
            reply(&exec, json!({"Exit":23}));
            let watch = accept(l);
            assert_eq!(
                request(&watch),
                json!({"version":1,"op":"get","kind":"vm","id":"src","watch":true})
            );
            reply(&watch, json!({"status":{"state":"stopped"}}));
        });
        assert_eq!(out.status.code(), Some(23));
        assert_eq!(out.stdout, b"hello\n");
    }
}

#[test]
fn switch_linux_workloads_and_temporarily_skip_systemd() {
    for (before, flag, after) in [
        ("container", "--systemd", "systemd"),
        ("systemd", "--linux", "container"),
        ("systemd", "--no-command", "systemd"),
    ] {
        let out = run(&["run", "src", flag, "-d"], |l| {
            let s = accept(l);
            assert_eq!(request(&s)["kind"], "namespace");
            let vm = json!({"vm":"src","generation":1,"spec":{"mode":"linux","init_args":[before],"tty":false},"status":{"state":"stopped"}});
            reply(&s, json!({"metadata":[],"vms":[vm]}));
            if before != after {
                let s = accept(l);
                let update = request(&s);
                assert_eq!(update["op"], "update");
                assert_eq!(update["spec"]["mode"], "linux");
                assert_eq!(update["spec"]["init_args"], json!([after]));
                reply(&s, vm.clone());
            }
            let s = accept(l);
            let start = request(&s);
            assert_eq!(start["op"], "start");
            assert_eq!(start["exec"] == true, flag == "--no-command");
            reply(&s, vm);
        });
        assert!(out.status.success(), "{:?}", out.stderr);
    }
}

#[test]
fn attach_uses_the_guest_for_every_linux_boot() {
    for boot in ["initrd", "exec", "linux"] {
        let out = run(&["attach", "src"], |l| {
            let s = accept(l);
            assert_eq!(request(&s)["kind"], "namespace");
            reply(
                &s,
                json!({"metadata":[],"vms":[{"vm":"src","spec":{"mode":"linux"},"status":{"boot":boot}}]}),
            );
            let s = accept(l);
            assert_eq!(workload(&s, "src"), "Attach");
            frame_error(&s, b"no running main workload");
        });
        assert!(String::from_utf8_lossy(&out.stderr).contains("no running workload"));
    }
}

#[test]
fn boot_without_a_command_or_with_saved_settings_does_not_attach() {
    for (flags, expected) in [
        (
            &["--no-command"][..],
            json!({"op":"start","version":1,"vm":"src","exec":true}),
        ),
        (
            &["--no-create", "-d"],
            json!({"op":"start","version":1,"vm":"src"}),
        ),
    ] {
        let mut args = vec!["run", "builder"];
        args.extend_from_slice(flags);
        let out = run(&args, |l| {
            state(l);
            let start = accept(l);
            assert_eq!(request(&start), expected);
            reply(&start, json!({"vm":"src"}));
        });
        assert!(out.status.success());
        assert_eq!(out.stdout, b"src\n");
    }
}

#[test]
fn run_on_running_vm_executes_a_secondary_command() {
    let out = run(&["run", "test", "bash", "-l", "--help"], |l| {
        running_vm(l);
        let exec = accept(l);
        assert_eq!(
            workload(&exec, "p"),
            json!({"Run":{"args":["bash","-l","--help"],"tty":true}})
        );
        assert_eq!(recv_frame(&exec), serde_cbor::Value::Text("Eof".into()));
        reply(&exec, json!({"Exit":23}));
    });
    assert_eq!(out.status.code(), Some(23));
}

#[test]
fn detached_main_waits_for_confirmation_without_sending_eof() {
    let out = run(&["run", "builder", "-dt", "--", "sh"], |l| {
        state(l);
        let start = accept(l);
        assert_eq!(request(&start)["exec"], true);
        reply(
            &start,
            json!({"vm":"src","spec":{"mode":"linux"},"status":{"boot":"exec"}}),
        );
        let exec = accept(l);
        assert_eq!(
            workload(&exec, "src"),
            json!({"Main":{"args":["sh"],"tty":true}})
        );
        reply(&exec, json!({"Attached":true}));
        let frame: Value =
            serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&exec))
                .unwrap();
        assert_eq!(frame, "Detach");
        reply(&exec, json!("Detached"));
    });
    assert!(out.status.success());
    assert_eq!(out.stdout, b"src\n");
}

#[test]
fn run_cold_boots_even_when_a_checkpoint_exists() {
    let output = run(&["run", "builder", "-f", "base", "-d"], |l| {
        state(l);
        let update = accept(l);
        let req = request(&update);
        assert_eq!(req["op"], "update");
        assert_eq!(req["id"], "src");
        assert_eq!(req["spec"]["tty"], true);
        reply(&update, json!({"vm":"src"}));
        let s = accept(l);
        assert_eq!(request(&s), json!({"op":"start","version":1,"vm":"src"}));
        reply(&s, json!({"vm":"src"}));
    });
    assert!(output.status.success());
    assert_eq!(output.stdout, b"src\n");
}

#[test]
fn repeated_run_keeps_the_running_vm_and_rejects_a_different_source() {
    let output = run(&["run", "test", "-f", "bar"], running_vm);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"p\n");
    let output = run(&["run", "test", "-f", "other"], running_vm);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("different source"));
}

// 3. Copy a VM, freeze it and manage its links.

#[test]
fn copy_binds_a_stopped_vm_without_freezing_or_starting_it() {
    for op in ["copy", "cp"] {
        let output = run(&[op, "builder", "clone"], |l| {
            state(l);
            let s = accept(l);
            assert_eq!(request(&s), json!({"version":1,"op":"copy","vm":"src"}));
            reply(
                &s,
                json!({"vm":"new","status":{"state":"stopped","checkpoints":[{"id":"1234567890abcdef12345678","kind":"full"}]}}),
            );
            record(l, json!({"source":"builder"}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"op":"create","kind":"metadata","allowed_extensions":["pasiv"],"version":1,
                "spec":{"extension":"pasiv/cli/v1","name":"name/clone","owner":{"vm":"new"},"data":{}}})
            );
            reply(&s, json!({"generation":1}));
        });
        assert!(output.status.success());
        assert_eq!(output.stdout, b"new\n");
    }
}

#[test]
fn freeze_updates_the_existing_vm_in_place() {
    let output = run(&["freeze", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"update","version":1,"kind":"vm",
            "id":"src","generation":3,"spec":{"frozen":true,"mode":"linux","init_args":["container"],"links":{},"uplink":"none"}})
        );
        reply(&s, json!({"vm":"src","generation":4}));
    });
    assert!(output.status.success());
}

#[test]
fn networking_updates_only_the_local_declaration() {
    let peer = "0123456789abcdef01234567";
    for (args, links, uplink) in [
        (
            vec!["link", "builder", "0", peer, "3"],
            json!({"0":{"vm":peer,"interface":3}}),
            "none",
        ),
        (
            vec!["link", "builder", "1.12", peer, "1.47"],
            json!({"1.12":{"vm":peer,"interface":1,"vlan":47}}),
            "none",
        ),
        (
            vec!["link", "builder", "0.4094", peer, "1"],
            json!({"0.4094":{"vm":peer,"interface":1}}),
            "none",
        ),
        (
            vec!["link", "builder", "0", peer, "1.1"],
            json!({"0":{"vm":peer,"interface":1,"vlan":1}}),
            "none",
        ),
        (vec!["unlink", "builder", "1"], json!({}), "none"),
        (vec!["unlink", "builder", "1.12"], json!({}), "none"),
        (vec!["network", "builder", "shared"], json!({}), "shared"),
    ] {
        let out = run(&args, |l| {
            let catalog = accept(l);
            request(&catalog);
            let mut initial = json!({"4":{"vm":"other","interface":5}});
            if args[0] == "unlink" {
                initial[args[2]] = json!({"vm":peer,"interface":3});
            }
            reply(
                &catalog,
                json!({"metadata":[],"vms":[{"vm":"builder","generation":3,
                "spec":{"links":initial,"uplink":"none","extensions":{"other/setting":42}}}]}),
            );
            let mut links = links;
            links["4"] = initial["4"].clone();
            let s = accept(l);
            let req = request(&s);
            assert_eq!(
                req,
                json!({"version":1,"op":"update","kind":"vm","id":"builder","generation":3,
                "spec":{"extensions":{"other/setting":42},"links":links,"uplink":uplink}})
            );
            reply(&s, json!({}));
        });
        assert!(out.status.success());
    }
}

#[test]
fn invalid_vlan_endpoints_fail_during_argument_parsing() {
    for endpoint in ["1.0", "1.4095", "1.", "1.2.3", ".12", "256.1"] {
        let out = Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .args(["link", "builder", "0", "peer", endpoint])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{endpoint}");
    }
}

#[test]
fn volume_edits_preserve_unrelated_settings() {
    let mut spec = json!({"volumes":{"root":{"id":"root-id"}},"pmems":0,"pmem_links":{},"extensions":{"other/setting":42}});
    for (args, key, expected) in [
        (
            vec!["volume", "v", "data"],
            "volumes",
            json!({"root":{"id":"root-id"},"data":{"share":{}}}),
        ),
        (
            vec!["share", "v", "data", "peer", "ro"],
            "volumes",
            json!({"root":{"id":"root-id"},"data":{"id":"data-id","share":{"peer":"ro"}}}),
        ),
        (
            vec!["volume", "v", "data", "8589934592"],
            "volumes",
            json!({"root":{"id":"root-id"},"data":{"id":"data-id","size_bytes":8589934592u64,"share":{"peer":"ro"}}}),
        ),
        (
            vec!["volume", "v", "data"],
            "volumes",
            json!({"root":{"id":"root-id"},"data":{"id":"data-id","share":{"peer":"ro"}}}),
        ),
        (
            vec!["share", "v", "data", "peer", "none"],
            "volumes",
            json!({"root":{"id":"root-id"},"data":{"id":"data-id","share":{}}}),
        ),
        (vec!["update", "v", "--pmems", "2"], "pmems", json!(2)),
        (
            vec!["update", "v", "--interfaces", "3"],
            "interfaces",
            json!(3),
        ),
        (
            vec!["pmem", "v", "0", "data", "--size-bytes", "4194304"],
            "pmem_links",
            json!({"0":{"volume":"data","size_bytes":4194304}}),
        ),
        (
            vec!["pmem", "v", "1", "logs", "--owner", "peer"],
            "pmem_links",
            json!({"0":{"volume":"data","size_bytes":4194304},"1":{"volume":"logs","vm":"peer"}}),
        ),
        (
            vec!["unpmem", "v", "0"],
            "pmem_links",
            json!({"1":{"volume":"logs","vm":"peer"}}),
        ),
        (
            vec![
                "disk",
                "v",
                "boot",
                "--owner",
                "peer",
                "--size-bytes",
                "8192",
            ],
            "disk",
            json!({"volume":"boot","vm":"peer","size_bytes":8192}),
        ),
        (vec!["disk", "v", "root"], "disk", json!({"volume":"root"})),
        (
            vec!["remove-volume", "v", "data"],
            "volumes",
            json!({"root":{"id":"root-id"}}),
        ),
    ] {
        let out = run(&args, |l| {
            let catalog = accept(l);
            request(&catalog);
            reply(
                &catalog,
                json!({"metadata":[],"vms":[{"vm":"v","generation":7,"spec":spec}]}),
            );
            spec[key] = expected;
            let update = accept(l);
            assert_eq!(
                request(&update),
                json!({"version":1,"op":"update","kind":"vm","id":"v","generation":7,"spec":spec})
            );
            if spec["volumes"]["data"].is_object() {
                spec["volumes"]["data"]["id"] = json!("data-id");
            }
            reply(
                &update,
                json!({"vm":"v","spec":spec,"generation":8,"status":{"applied_generation":8}}),
            );
        });
        assert!(out.status.success(), "{out:?}");
    }
}

#[test]
fn clone_range_resolves_the_caller_and_uses_local_volumes() {
    let out = run(
        &[
            "clone-range",
            "builder",
            "a",
            "b",
            "4096",
            "--source-offset",
            "8589934592",
            "--destination-offset",
            "8192",
        ],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"clone_range","vm":"src",
            "source":{"volume":"a"},"destination":{"volume":"b"},
            "length":4096,"source_offset":8589934592u64,"destination_offset":8192})
            );
            reply(&s, json!({}));
        },
    );
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn clone_range_rejects_owner_options() {
    for option in ["--source-owner", "--destination-owner"] {
        let out = Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .args(["clone-range", "builder", "a", "b", "4096", option, "other"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(option), "{err}");
    }
}

#[test]
fn remove_by_name_deletes_the_vm() {
    let out = run(&["rm", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"delete","version":1,"kind":"vm","id":"src"})
        );
        reply(&s, json!({"deleted":true}));
    });
    assert!(out.status.success());
}

fn guest_arch(l: &TcpListener, vm: &str, arch: &str) {
    let s = accept(l);
    assert_eq!(helper(&s, vm)["args"], json!(["uname", "-m"]));
    assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
    frame_data(&s, format!("{arch}\n").into_bytes());
    reply(&s, json!({"Exit":0}));
}

fn check_install(l: &TcpListener, cache: bool, machine: u16) -> Vec<u8> {
    use serde_cbor::Value as Cbor;
    let s = accept(l);
    let req = helper(&s, if cache { "seed" } else { "src" });
    if cache {
        assert_eq!(req["args"][0], "dd");
        assert_eq!(req["args"][1], "of=/dev/vda");
    } else {
        assert!(
            req["args"][2]
                .as_str()
                .unwrap()
                .contains("/mnt/.pasiv-init")
        );
    }
    let mut image = Vec::new();
    loop {
        match recv_frame(&s) {
            Cbor::Text(t) if t == "Eof" => break,
            Cbor::Map(mut m) => {
                let Some(Cbor::Bytes(data)) = m.remove(&Cbor::Text("Data".into())) else {
                    panic!()
                };
                image.extend(data);
            }
            _ => panic!(),
        }
    }
    assert!(image.starts_with(b"\x7fELF"));
    assert_eq!(image[18..20], machine.to_le_bytes());
    if !cache {
        assert_eq!(req["args"][4], image.len().to_string());
    }
    reply(&s, json!({"Exit":0}));
    image
}

#[test]
fn install_init_requires_running_tools() {
    assert!(!run(&["install-init", "builder"], state).status.success());
    let out = run(&["install-init", "src"], |l| {
        let s = accept(l);
        assert_eq!(request(&s)["kind"], "namespace");
        reply(
            &s,
            json!({"metadata":[],"vms":[{"vm":"src","status":{"state":"running","boot":"initrd"}}]}),
        );
        guest_arch(l, "src", "aarch64");
        check_install(l, false, 183);
    });
    assert!(out.status.success(), "{:?}", out.stderr);
}

// 4. Import a disk, export a checkpoint and copy between namespaces.

#[test]
fn import_rejects_existing_frozen_and_writable_destinations() {
    for name in ["base", "builder"] {
        let output = run(&["import", name, "docker://example.test/image"], state);
        assert!(!output.status.success());
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains(&format!("{name} already exists")), "{err}");
    }
}

#[test]
fn import_boots_tools_and_runs_helper_as_secondary_process() {
    let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let digest = format!("sha256:{hex}");
    let output = run(
        &["import", "image", "https://example.test/disk", "--raw"],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"create","kind":"vm","spec":{"mode":"linux","init_args":["container"],"uplink":"outbound"}})
            );
            let mut vm = json!({"vm":"new","generation":1,"spec":{"uplink":"outbound","extensions":{"other/key":null}}});
            reply(&s, vm.clone());
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"start","vm":"new","initrd":true})
            );
            reply(&s, vm.clone());
            let s = accept(l);
            let req = helper(&s, "new");
            let args = req["args"].as_array().unwrap();
            assert_eq!(args[0], "sh");
            assert_eq!(args[1], "-c");
            assert!(args[2].as_str().unwrap().contains("curl"));
            assert!(!args[2].as_str().unwrap().contains("--max-time"));
            assert!(args[2].as_str().unwrap().contains("conv=sparse,fsync"));
            let data = recv_frame(&s);
            assert_eq!(data, frame_bytes("Data", b"https://example.test/disk"));
            let eof = recv_frame(&s);
            assert_eq!(eof, serde_cbor::Value::Text("Eof".into()));
            frame_error(&s, b"downloading\n");
            frame_data(&s, format!("512 {hex}\n"));
            reply(&s, json!({"Exit":0}));
            let s = accept(l);
            assert_eq!(request(&s)["op"], "stop");
            reply(&s, vm.clone());
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"update","kind":"vm","id":"new","generation":1,"spec":{"uplink":"none","extensions":{"other/key":null}}})
            );
            vm["generation"] = json!(2);
            vm["spec"]["uplink"] = json!("none");
            reconcile(l, &s, &vm);
            let s = accept(l);
            let freeze = request(&s);
            assert_eq!(freeze["generation"], 2);
            assert_eq!(freeze["spec"]["frozen"], true);
            reply(&s, vm);
            record(
                l,
                json!({"details":{"digest":digest,"size":512,"fs":null,"command":null}}),
            );
            let s = accept(l);
            assert_eq!(request(&s)["spec"]["name"], "name/image");
            reply(&s, json!({}));
        },
    );
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(String::from_utf8_lossy(&output.stderr).contains("downloading"));
}

#[test]
fn import_oci_archive_verifies_blobs_and_unpacks_defaults() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, b"fake-oci-archive").unwrap();

    let layer_bytes = b"layer-content";
    let layer_hex = format!("{:x}", Sha256::digest(layer_bytes));
    let config_bytes = serde_json::to_vec(&json!({
        "config": {
            "Entrypoint": ["/bin/app"],
            "Cmd": ["--flag"],
            "Env": ["FOO=bar"],
            "WorkingDir": "/app",
            "User": "1000"
        }
    }))
    .unwrap();
    let config_hex = format!("{:x}", Sha256::digest(&config_bytes));
    let manifest_bytes = serde_json::to_vec(&json!({
        "config": {"digest": format!("sha256:{config_hex}"), "size": config_bytes.len()},
        "layers": [{"digest": format!("sha256:{layer_hex}"), "size": layer_bytes.len()}]
    }))
    .unwrap();
    let manifest_hex = format!("{:x}", Sha256::digest(&manifest_bytes));
    let manifest_digest = format!("sha256:{manifest_hex}");
    let nested_index_bytes = serde_json::to_vec(&json!({
        "manifests": [{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","digest": manifest_digest, "size": manifest_bytes.len()}]
    }))
    .unwrap();
    let nested_index_hex = format!("{:x}", Sha256::digest(&nested_index_bytes));
    let index_bytes = serde_json::to_vec(&json!({
        "manifests": [{
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": format!("sha256:{nested_index_hex}"),
            "size": nested_index_bytes.len()
        }]
    }))
    .unwrap();

    let mut cached = None;
    let mut serve = |l: &TcpListener| {
        let seed = json!({"vm":"seed","generation":2,"spec":{"frozen":true}});
        if let Some(details) = &cached {
            let s = accept(l);
            assert_eq!(request(&s)["kind"], "namespace");
            reply(
                &s,
                json!({"vms":[seed],"metadata":[
                    {"extension":"pasiv/cli/v1","name":"name/_internal_cli","spec":{"owner":{"vm":"seed"}}},
                    {"extension":"pasiv/cli/v1","spec":{"owner":{"vm":"seed"},"data":{"details":details}}}
                ]}),
            );
        } else {
            state(l);
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"create","kind":"vm","spec":{"mode":"linux","init_args":["container"],"uplink":"none"}})
            );
            reply(
                &s,
                json!({"vm":"seed","generation":1,"spec":{"frozen":false}}),
            );
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"start","vm":"seed","initrd":true})
            );
            reply(&s, json!({}));
            guest_arch(l, "seed", "x86_64");
            let s = accept(l);
            let details = request(&s)["spec"]["data"]["details"].clone();
            reply(&s, json!({}));
            let s = accept(l);
            assert_eq!(request(&s)["spec"]["name"], "name/_internal_cli");
            reply(&s, json!({}));
            let init = check_install(l, true, 62);
            let s = accept(l);
            assert_eq!(request(&s)["op"], "stop");
            reply(&s, json!({}));
            let s = accept(l);
            assert_eq!(request(&s)["spec"]["frozen"], true);
            reply(&s, seed);
            assert_eq!(
                details["digest"],
                format!("sha256:{:x}", Sha256::digest(&init))
            );
            cached = Some(details);
        }
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"copy","vm":"seed"}));
        let vm = json!({"vm":"new","generation":1,"spec":{"links":{},"frozen":false}});
        reply(&s, vm.clone());
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"start","vm":"new","initrd":true})
        );
        reply(&s, vm.clone());

        guest_arch(l, "new", "x86_64");
        // 1. prepare
        let s = accept(l);
        let req = helper(&s, "new");
        let args = req["args"].as_array().unwrap();
        assert_eq!(args[0], "sh");
        assert_eq!(args[1], "-c");
        assert!(args[2].as_str().unwrap().contains("skopeo"));
        assert!(!args[2].as_str().unwrap().contains("--command-timeout"));
        assert_eq!(args[3], "sh");
        assert_eq!(args[4], "xfs");
        assert_eq!(args[5], "");
        assert_eq!(
            format!("sha256:{}", args[7].as_str().unwrap()),
            cached.as_ref().unwrap()["digest"]
        );
        assert_eq!(recv_frame(&s), frame_bytes("Data", b"fake-oci-archive"));
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        frame_data(&s, index_bytes.clone());
        reply(&s, json!({"Exit":0}));

        // 2. nested index blob
        let s = accept(l);
        assert_eq!(
            helper(&s, "new")["args"],
            json!([
                "cat",
                format!("/mnt/.pasiv-build/oci/blobs/sha256/{nested_index_hex}")
            ])
        );
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        frame_data(&s, nested_index_bytes.clone());
        reply(&s, json!({"Exit":0}));

        // 3. manifest blob
        let s = accept(l);
        assert_eq!(
            helper(&s, "new")["args"],
            json!([
                "cat",
                format!("/mnt/.pasiv-build/oci/blobs/sha256/{manifest_hex}")
            ])
        );
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        frame_data(&s, manifest_bytes.clone());
        reply(&s, json!({"Exit":0}));

        // 4. config blob
        let s = accept(l);
        assert_eq!(
            helper(&s, "new")["args"],
            json!([
                "cat",
                format!("/mnt/.pasiv-build/oci/blobs/sha256/{config_hex}")
            ])
        );
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        frame_data(&s, config_bytes.clone());
        reply(&s, json!({"Exit":0}));

        // 5. verify layers
        let s = accept(l);
        let req = helper(&s, "new");
        assert!(req["args"][2].as_str().unwrap().contains("sha256sum -c -"));
        assert!(req["args"][2].as_str().unwrap().contains("stat -c %s"));
        assert_eq!(
            recv_frame(&s),
            frame_bytes("Data", format!("{} {layer_hex}\n", layer_bytes.len()))
        );
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        reply(&s, json!({"Exit":0}));

        // 6. Convert the verified Docker manifest for umoci, without another upload.
        let s = accept(l);
        let req = helper(&s, "new");
        assert_eq!(req["args"][4], "docker");
        assert!(req["args"][2].as_str().unwrap().contains("--format oci"));
        assert!(
            req["args"][2]
                .as_str()
                .unwrap()
                .contains("umoci raw unpack")
        );
        let defaults_frame = recv_frame(&s);
        let serde_cbor::Value::Map(map) = defaults_frame else {
            panic!("expected Data frame")
        };
        let serde_cbor::Value::Bytes(defaults_raw) =
            map.get(&serde_cbor::Value::Text("Data".into())).unwrap()
        else {
            panic!("expected byte string")
        };
        let defaults: Value = serde_json::from_slice(defaults_raw).unwrap();
        assert_eq!(defaults["args"], json!(["/bin/app", "--flag"]));
        assert_eq!(
            defaults["env"],
            json!([
                "FOO=bar",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            ])
        );
        assert_eq!(defaults["dir"], "/app");
        assert_eq!(defaults["user"], "1000");
        assert_eq!(recv_frame(&s), serde_cbor::Value::Text("Eof".into()));
        reply(&s, json!({"Exit":0}));

        let s = accept(l);
        assert_eq!(request(&s)["op"], "stop");
        reply(&s, vm.clone());
        let s = accept(l);
        assert_eq!(request(&s)["spec"]["frozen"], true);
        reply(&s, vm);
        record(
            l,
            json!({"details":{"digest":manifest_digest,"size":null,"fs":"xfs","command":["/bin/app","--flag"]}}),
        );
        let s = accept(l);
        assert_eq!(request(&s)["spec"]["name"], "name/ociimg");
        reply(&s, json!({}));
    };
    for _ in 0..2 {
        let output = run(
            &[
                "import",
                "ociimg",
                archive.to_str().unwrap(),
                "--fs",
                "xfs",
                "--digest",
                &manifest_digest,
            ],
            &mut serve,
        );
        assert!(
            output.status.success(),
            "{:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn import_rejects_bad_digest_before_creating_vm() {
    let output = run(
        &[
            "import",
            "bad",
            "https://example.test/disk",
            "--raw",
            "--digest",
            "not-a-digest",
        ],
        state,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid SHA-256 digest"));

    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("disk.raw");
    std::fs::write(&raw, vec![0u8; 512]).unwrap();
    let wrong = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let output = run(
        &[
            "import",
            "badraw",
            raw.to_str().unwrap(),
            "--raw",
            "--digest",
            wrong,
        ],
        state,
    );
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains(wrong), "{err}");
    assert!(
        err.contains("076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"),
        "{err}"
    );
}

#[test]
fn serial_reads_cbor_byte_strings() {
    let output = run(&["serial", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"serial","vm":"src"}));
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            serde_cbor::Value::Text("data".into()),
            serde_cbor::Value::Bytes(vec![b'o', b'k', 0xff, b'\n']),
        );
        serde_cbor::to_writer(&s, &serde_cbor::Value::Map(map)).unwrap();
    });
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, vec![b'o', b'k', 0xff, b'\n']);
}

#[test]
fn export_vm_streams_sparse_checkpoint() {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("copy");
    let vm = json!({"vm":"src","spec":{"volumes":{"root":{}},"disk":{"volume":"root"}},"status":{"checkpoints":[{"id":"1234567890abcdef12345678","kind":"full"}]}});
    let paths = [
        "checkpoint-1234567890abcdef12345678/state/ram",
        "disk",
        "checkpoint-1234567890abcdef12345678/tpm-state",
        "checkpoint-1234567890abcdef12345678/disk",
        "tpm-state",
    ];
    let offset = 1u64 << 33;
    let output = run(&["export", "builder", dest.to_str().unwrap()], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"export","vm":"src"}));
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
            reply(&s, json!({"vms":[],"metadata":[]}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"copy","vm":"old","to_namespace":dest})
            );
            reply(&s, json!({"vm":"new"}));
            for name in [Value::Null, json!("name/base")] {
                let s = accept(l);
                let req = request_in(&s, dest);
                assert_eq!(req["op"], "create");
                assert_eq!(req["spec"]["owner"]["vm"], "new");
                assert_eq!(req["spec"]["name"], name);
                if fail && !name.is_null() {
                    reply(&s, json!({"error":"name taken"}));
                    let s = accept(l);
                    assert_eq!(
                        request_in(&s, dest),
                        json!({"version":1,"op":"delete","kind":"vm","id":"new"})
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

// 5. Handle stale data, interrupted transfers and failed changes.

#[test]
fn hash_and_replace_use_resolved_vm_ids() {
    let output = run(&["hash", "builder"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"hash","vm":"src"}));
        reply(&s, json!({"hash":"abc"}));
    });
    assert_eq!(output.stdout, b"abc\n");
    let output = run(
        &["replace", "builder", "--from", "base", "--if-hash", "abc"],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"replace","vm":"src","from":"old","if_hash":"abc"})
            );
            reply(&s, json!({"error":"VM hash mismatch"}));
        },
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("VM hash mismatch"));
}

#[test]
fn clone_update_uses_the_destination_vm() {
    let output = run(
        &[
            "run", "newvm", "--from", "builder", "--uplink", "outbound", "-d",
        ],
        |l| {
            state(l);
            let s = accept(l);
            assert_eq!(request(&s)["op"], "copy");
            reply(
                &s,
                json!({"vm":"new","generation":1,
            "spec":{"mode":"linux","init_args":["container"],"extensions":{"other/settings":42}}}),
            );
            let s = accept(l);
            let update = request(&s);
            assert_eq!(update["op"], "update");
            assert_eq!(update["kind"], "vm");
            assert_eq!(update["id"], "new");
            assert_eq!(update["spec"]["uplink"], "outbound");
            assert_eq!(update["spec"]["extensions"], json!({"other/settings":42}));
            assert!(update.get("allowed_extensions").is_none());
            reply(&s, json!({"error":"test update failure"}));
            let s = accept(l);
            assert_eq!(
                request(&s),
                json!({"version":1,"op":"delete","kind":"vm","id":"new"})
            );
            reply(&s, json!({"deleted":true}));
        },
    );
    assert!(!output.status.success());
}

#[test]
fn failed_copy_removes_only_the_new_copy() {
    let output = run(&["cp", "base", "other"], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s)["vm"], "old");
        reply(&s, json!({"vm":"new"}));
        record(l, json!({"source":"base"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"op":"create","kind":"metadata","allowed_extensions":["pasiv"],"version":1,
            "spec":{"extension":"pasiv/cli/v1","name":"name/other","owner":{"vm":"new"},"data":{}}})
        );
        reply(&s, json!({"error":"metadata name already exists"}));
        let s = accept(l);
        assert_eq!(
            request(&s),
            json!({"version":1,"op":"delete","kind":"vm","id":"new"})
        );
        reply(&s, json!({"deleted":true}));
    });
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata name already exists"));
}

#[test]
fn export_disconnect_before_done_removes_staging() {
    let temp = tempfile::tempdir().unwrap();
    let dest = temp.path().join("copy");
    let output = run(&["export", "builder", dest.to_str().unwrap()], |l| {
        state(l);
        let s = accept(l);
        assert_eq!(request(&s), json!({"version":1,"op":"export","vm":"src"}));
        reply(
            &s,
            json!({"type":"begin","vm":{"vm":"src","spec":{"volumes":{"root":{}},"disk":{"volume":"root"}},"status":{"checkpoints":[]}}}),
        );
        reply(&s, json!({"type":"file","path":"disk","size":512}));
        export_data(&s, 0, vec![255; 512]);
        reply(&s, json!({"type":"end_file"}));
    });
    assert!(!output.status.success());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn malformed_catalog_and_missing_files_have_readable_context() {
    let output = run(&["ls"], |l| {
        let s = accept(l);
        request(&s);
        reply(&s, json!({"vms":false}));
    });
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        err.contains("VM list") && !err.contains("invalid type"),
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

// 6. Recover an interactive session without replaying commands.

#[test]
fn reconnects_to_the_same_vm_after_a_partial_frame_and_temporary_outage() {
    let output = run_with_input(&["attach", "builder"], Stdio::piped(), |l, child| {
        state(l);
        let mut first = attachment(l);
        frame_data(&first, [65]);
        first.write_all(&[0xa1, 0x64, b'D']).unwrap();
        drop(first);
        respond(
            l,
            "POST /session/keepalive",
            Some("access_test"),
            "200 OK",
            r#"{"expires_in":300}"#,
        );
        respond(
            l,
            "GET /stream",
            Some("access_test"),
            "503 Service Unavailable",
            "",
        );
        let second = attachment(l);
        frame_data(&second, [66]);
        let mut seen = [0; 2];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut seen)
            .unwrap();
        assert_eq!(&seen, b"AB");
        child.stdin.as_mut().unwrap().write_all(b"ls\n").unwrap();
        let data = recv_frame(&second);
        assert_eq!(data, frame_bytes("Data", [108, 115, 10]));
        reply(&second, json!({"ShellExit":23}));
        let watch = accept(l);
        assert_eq!(
            request(&watch),
            json!({"version":1,"op":"get","kind":"vm","id":"src","watch":true})
        );
        reply(&watch, json!({"status":{"state":"stopped"}}));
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
    let output = run_with_input(&["attach", "builder"], Stdio::piped(), |l, child| {
        state(l);
        drop(attachment(l));
        let pending = accept(l);
        assert_eq!(workload(&pending, "src"), "Attach");
        child.stdin.as_mut().unwrap().write_all(&[16, 17]).unwrap();
        let mut byte = [0];
        assert_eq!((&pending).read(&mut byte).unwrap(), 0);
    });
    assert!(output.status.success(), "{:?}", output.stderr);
}

#[test]
fn disconnect_outside_interactive_attach_is_a_readable_failure() {
    for args in [
        &["exec", "builder", "cat"][..],
        &["exec", "-t", "builder", "cat"],
        &["attach", "builder"],
    ] {
        let output = run(args, |l| {
            state(l);
            let s = accept(l);
            let req = workload(&s, "src");
            if req == "Attach" {
                reply(&s, json!({"Attached":false}));
            } else {
                assert_eq!(req["Run"]["tty"], true);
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
        let output = run(&["attach", "builder"], |l| {
            state(l);
            let first = attachment(l);
            let _: Value =
                serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&first))
                    .unwrap();
            drop(first);
            if expired {
                respond(
                    l,
                    "POST /session/keepalive",
                    Some("access_test"),
                    "200 OK",
                    r#"{"expires_in":300}"#,
                );
                respond(
                    l,
                    "GET /stream",
                    Some("access_test"),
                    "401 Unauthorized",
                    "",
                );
            } else {
                let mut s = accept(l);
                assert_eq!(workload(&s, "src"), "Attach");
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

// 7. Exercise login, token rotation and failed Weirwall connections.

#[test]
fn weirwall_config_fallback_and_overrides() {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join(".config/pasiv");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config.json"), "{").unwrap();
    let stderr = |url: Option<&str>, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pasiv"));
        cmd.env("HOME", home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("WEIRWALL_URL")
            .env("WEIRWALL_TOKEN", "unused");
        if let Some(url) = url {
            cmd.env("WEIRWALL_URL", url);
        }
        let output = cmd.args(args).arg("login").output().unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    assert!(stderr(None, &[]).contains(".config/pasiv/config.json"));
    assert!(stderr(Some("invalid"), &[]).contains("Invalid WEIRWALL_URL"));
    let args = ["--weirwall-url", "https://weirwall.example"];
    assert!(stderr(Some("invalid"), &args).contains("unset WEIRWALL_TOKEN"));
}

#[test]
fn login_pending_rotation_logout_and_lost_response() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let config = dir.path().join("config/pasiv");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.json"),
        json!({"weirwall_url": format!("http://{}/", l.local_addr().unwrap())}).to_string(),
    )
    .unwrap();
    let start = |op: &str| {
        Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env_remove("WEIRWALL_URL")
            .env_remove("PASIV_SOCKET")
            .env_remove("WEIRWALL_TOKEN")
            .env("XDG_STATE_HOME", dir.path())
            .env_remove("PASIV_NAMESPACE")
            .arg(op)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // A server can stall before returning a login URL or cancellation token.
    let child = start("login");
    let (mut stalled, _) = http(&l, "POST /session", None);
    assert!(
        Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(stalled.read(&mut [0]).unwrap(), 0);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cancelled"));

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
            r#"{"sub":"alice","weir":"pasiv"}"#,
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
        "POST /session/refresh",
        Some("r"),
        "200 OK",
        r#"{"access_token":"b","refresh_token":"s","expires_in":10}"#,
    );
    // The second identity check can race the first command's stream request.
    for _ in 0..4 {
        let (socket, headers) = read_http(&l, Some("b"));
        if headers.starts_with("GET /session ") {
            respond_on(socket, "200 OK", r#"{"sub":"alice","weir":"pasiv"}"#);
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
    drop(http(&l, "POST /session/refresh", Some("r")));
    assert!(!lost.wait().unwrap().success());
    assert!(!path.exists());
}

#[test]
fn rejects_ambiguous_subjects_and_invalid_upgrade() {
    for sub in ["", "alice:", "alice::team", "alice"] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_pasiv"))
            .env(
                "WEIRWALL_URL",
                format!("http://{}", l.local_addr().unwrap()),
            )
            .env("WEIRWALL_TOKEN", "access_private")
            .arg("metrics")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        respond(
            &l,
            "GET /session",
            Some("access_private"),
            "200 OK",
            &json!({"sub":sub,"weir":"pasiv"}).to_string(),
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
                "invalid Weirwall subject"
            }),
            "{err}"
        );
    }
}

#[test]
fn saved_login_uses_current_pasiv_assignment_after_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let start = |op: &str, token: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pasiv"));
        cmd.env_remove("WEIRWALL_TOKEN");
        if let Some(token) = token {
            cmd.env("WEIRWALL_TOKEN", token);
        }
        cmd.env(
            "WEIRWALL_URL",
            format!("http://{}", l.local_addr().unwrap()),
        )
        .env("XDG_STATE_HOME", dir.path())
        .env_remove("PASIV_NAMESPACE")
        .arg(op)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
    };
    let other = r#"{"sub":"alice","weirs":["other"]}"#;
    let mut login = start("login", None);
    respond(
        &l,
        "POST /session",
        None,
        "200 OK",
        r#"{"access_token":"a","refresh_token":"r","login_url":"https://login.example","expires_in":10}"#,
    );
    respond(&l, "GET /session", Some("a"), "200 OK", other);
    assert!(login.wait().unwrap().success());

    // Never use another weir, even if it is the default.
    let denied = start("metrics", None);
    respond(&l, "GET /session", Some("a"), "200 OK", other);
    let output = denied.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pasiv weir"));

    // An administrator adds pasiv after login. Rotate once and reuse the
    // renewed login for both commands, keeping the scoped tokens in memory.
    for scoped in ["first", "second"] {
        let mut child = start("metrics", None);
        if scoped == "first" {
            respond(&l, "GET /session", Some("a"), "401 Unauthorized", "");
            respond(
                &l,
                "POST /session/refresh",
                Some("r"),
                "200 OK",
                r#"{"access_token":"b","refresh_token":"s"}"#,
            );
        }
        respond(
            &l,
            "GET /session",
            Some("b"),
            "200 OK",
            r#"{"sub":"alice","weirs":["other","pasiv"]}"#,
        );
        let (mut socket, headers) = http(&l, "POST /session/token", Some("b"));
        assert!(headers.contains("content-type: application/json"));
        let mut body = [0; br#"{"weir":"pasiv"}"#.len()];
        socket.read_exact(&mut body).unwrap();
        assert_eq!(&body, br#"{"weir":"pasiv"}"#);
        respond_on(
            socket,
            "200 OK",
            &json!({"token":scoped,"expires_in":60}).to_string(),
        );
        let (socket, headers) = http(&l, "GET /stream", Some(scoped));
        let stream = upgrade(socket, &headers);
        assert_eq!(request_in(&stream, "alice::default")["op"], "metrics");
        reply(&stream, json!({}));
        assert!(child.wait().unwrap().success());
    }

    for identity in [r#"{"sub":"alice"}"#, r#"{"sub":"alice","weir":"other"}"#] {
        let child = start("metrics", Some("external"));
        respond(&l, "GET /session", Some("external"), "200 OK", identity);
        assert!(!child.wait_with_output().unwrap().status.success());
    }

    let mut child = start("metrics", Some("external"));
    respond(
        &l,
        "GET /session",
        Some("external"),
        "200 OK",
        r#"{"sub":"alice","weir":"pasiv"}"#,
    );
    let (socket, headers) = http(&l, "GET /stream", Some("external"));
    let stream = upgrade(socket, &headers);
    assert_eq!(request_in(&stream, "alice::default")["op"], "metrics");
    reply(&stream, json!({}));
    assert!(child.wait().unwrap().success());

    let mut logout = start("logout", None);
    respond(&l, "DELETE /session", Some("s"), "204 No Content", "");
    assert!(logout.wait().unwrap().success());
}

#[test]
fn explicit_socket_skips_weirwall_and_preserves_namespace() {
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pasiv.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pasiv"));
    cmd.env("WEIRWALL_URL", "invalid")
        .env("WEIRWALL_TOKEN", "unused")
        .arg("--socket")
        .arg(&path)
        .args(["--namespace", "lab", "metrics"])
        .stdout(Stdio::piped());
    let child = cmd.spawn().unwrap();
    let start = Instant::now();
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request: Value =
        serde::Deserialize::deserialize(&mut serde_cbor::Deserializer::from_reader(&socket))
            .unwrap();
    assert_eq!(
        request,
        json!({"op":"metrics","version":1,"namespace":"lab"})
    );
    serde_cbor::to_writer(&mut socket, &json!({"cpus":2})).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"cpus":2})
    );

    // A concurrent fork can briefly keep the listener alive until exec.
    // Unlink the socket so the second connection must fail at connect().
    std::fs::remove_file(&path).unwrap();
    let output = cmd.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("Could not connect to {}", path.display())),
        "unexpected stderr: {stderr}"
    );
}

#[path = "client/nix.rs"]
mod nix;
