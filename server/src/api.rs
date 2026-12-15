//! Shared HTTP routes. The operation tag selects a route locally and never
//! comes from a request body. Path parameters are authoritative.
use crate::*;
use anyhow::{Context, bail};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Value, json};

pub const LIMIT: usize = 4 << 20;
const SEGMENT: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_');

// Method, path, serde operation tag. WS is a GET with WebSocket upgrade.
const ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "/v1/login", "Login"),
    ("GET", "/v1/vms", "List"),
    ("POST", "/v1/vms", "Run"),
    ("WS", "/v1/runs", "Run"),
    ("GET", "/v1/vms/:vm", "Inspect"),
    ("DELETE", "/v1/vms/:vm", "Delete"),
    ("POST", "/v1/vms/:vm/start", "Start"),
    ("POST", "/v1/vms/:vm/stop", "Stop"),
    ("POST", "/v1/vms/:vm/kill", "Kill"),
    ("POST", "/v1/vms/:vm/fork", "Fork"),
    ("PUT", "/v1/vms/:vm/network", "Network"),
    ("PUT", "/v1/vms/:vm/memory", "Resize"),
    ("GET", "/v1/vms/:vm/metrics", "Metrics"),
    ("GET", "/v1/metrics", "Metrics"),
    ("WS", "/v1/vms/:vm/exec", "Exec"),
    ("WS", "/v1/vms/:vm/tunnel", "Tunnel"),
    ("PUT", "/v1/vms/:vm/disk", "Disk.Attach"),
    ("DELETE", "/v1/vms/:vm/disk", "Disk.Detach"),
    ("POST", "/v1/vms/:vm/trim", "Disk.Trim"),
    ("GET", "/v1/images", "Image.List"),
    ("POST", "/v1/images", "Image.Create"),
    ("GET", "/v1/images/:image", "Image.Inspect"),
    ("GET", "/v1/images/:image/disk", "Image.Export"),
    ("DELETE", "/v1/images/:image", "Image.Delete"),
    ("POST", "/v1/images/:image/shares", "Image.Share"),
    ("PUT", "/v1/images/:image/default", "Image.Default"),
    ("POST", "/v1/images/:image/restore", "Restore"),
    ("GET", "/v1/scopes", "Scope.List"),
    ("POST", "/v1/scopes", "Scope.Create"),
    ("POST", "/v1/scopes/join", "Scope.Join"),
    ("PUT", "/v1/scope/network", "Scope.Network"),
    ("GET", "/v1/keys", "Key.List"),
    ("POST", "/v1/keys", "Key.Create"),
    ("DELETE", "/v1/keys/:id", "Key.Revoke"),
];

fn interactive(op: &Op) -> bool {
    matches!(
        op,
        Op::Exec { .. }
            | Op::Tunnel { .. }
            | Op::Run {
                detach: false,
                systemd: false,
                uefi: false,
                windows: false,
                ..
            }
    )
}

pub fn encode(op: &Op) -> Result<(&'static str, String, Value)> {
    let mut body = serde_json::to_value(op)?;
    let fields = body.as_object_mut().context("invalid operation")?;
    let kind = fields.remove("kind").context("missing operation")?;
    let mut name = kind.as_str().context("invalid operation")?.to_owned();
    if let Some(action) = fields.remove("action") {
        name.push('.');
        name.push_str(action.as_str().context("invalid action")?);
    }
    let &(method, path, _) = ROUTES
        .iter()
        .find(|&&(method, path, tag)| {
            tag == name
                && (method == "WS") == interactive(op)
                && (tag != "Metrics" || path.contains(":vm") == body["vm"].is_string())
        })
        .context("unsupported API operation")?;
    let mut path = path.to_owned();
    for key in ["vm", "image", "id"] {
        let marker = format!(":{key}");
        if path.contains(&marker) {
            let value = body
                .as_object_mut()
                .unwrap()
                .remove(key)
                .context("missing path parameter")?;
            let value = value.as_str().context("invalid path parameter")?;
            path = path.replace(&marker, &utf8_percent_encode(value, SEGMENT).to_string());
        }
    }
    Ok((method, path, body))
}

pub fn decode(method: &str, path: &str, mut body: Value) -> Result<Op> {
    let fields = body.as_object_mut().context("expected JSON object")?;
    for &(verb, template, tag) in ROUTES {
        if method != verb {
            continue;
        }
        let mut parts = path.split('/');
        let mut param = None;
        let matched = template.split('/').all(|segment| {
            let Some(value) = parts.next() else {
                return false;
            };
            if let Some(key) = segment.strip_prefix(':') {
                param = Some((key, value));
                !value.is_empty()
            } else {
                value == segment
            }
        });
        if !matched || parts.next().is_some() {
            continue;
        }
        if let Some((key, value)) = param {
            fields.insert(
                key.into(),
                percent_decode_str(value).decode_utf8()?.into_owned().into(),
            );
        }
        let kind = if let Some((kind, action)) = tag.split_once('.') {
            fields.insert("action".into(), json!(action));
            kind
        } else {
            tag
        };
        fields.insert("kind".into(), json!(kind));
        if kind == "Run" {
            let windows = fields.get("windows") == Some(&Value::Bool(true));
            let uefi = windows || fields.get("uefi") == Some(&Value::Bool(true));
            let initrd = fields.get("initrd") == Some(&Value::Bool(true));
            fields.entry("detach").or_insert(json!(method != "WS"));
            fields.entry("backend").or_insert(json!(if uefi {
                Backend::CloudHypervisor
            } else {
                Backend::Firecracker
            }));
            fields
                .entry("cpus")
                .or_insert(json!(if windows { 2 } else { 1 }));
            fields.entry("memory").or_insert(json!(if windows {
                4096
            } else if initrd {
                2048
            } else {
                512
            }));
        } else if kind == "Stop" {
            fields.entry("timeout").or_insert(json!(60));
        }
        let op = serde_json::from_value(body)?;
        ensure!(
            interactive(&op) == (method == "WS"),
            "foreground runs require WebSocket /v1/runs"
        );
        return Ok(op);
    }
    bail!("unknown API route")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_round_trips() {
        for &(method, template, tag) in ROUTES {
            let path = template
                .replace(":vm", "my-vm")
                .replace(":image", "sha256%3Aabc")
                .replace(":id", "key");
            let mut fields = json!({
                "name":"demo", "command":["cat"], "port":22, "mib":512,
                "mode":"Online", "donor":"disk", "invite":"test", "scope":"team",
            });
            if tag == "Image.Create" {
                fields["vm"] = json!("source");
            }
            let op = decode(method, &path, fields).unwrap_or_else(|e| panic!("{tag}: {e}"));
            let (verb, url, params) = encode(&op).unwrap();
            assert_eq!((verb, &url), (method, &path), "{tag}");
            assert!(params.get("kind").is_none() && params.get("action").is_none());
            let decoded = decode(verb, &url, params).unwrap();
            assert_eq!(json!(op), json!(decoded));
        }
    }

    #[test]
    fn path_and_method_control_operation_and_target() {
        let op = decode(
            "GET",
            "/v1/vms/first",
            json!({"kind":"Delete","vm":"second"}),
        )
        .unwrap();
        assert!(matches!(op, Op::Inspect {vm} if vm == "first"));
        assert!(decode("POST", "/v1/vms", json!({"name":"vm","detach":false})).is_err());
        assert!(decode("GET", "/v1/vms/first/exec", json!({})).is_err());
    }
}
