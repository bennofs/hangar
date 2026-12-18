use inlet_weir::{Action, Env, Event, UpstreamResponse, from_slice, to_vec};
use serde::{Deserialize, Serialize, de};
use serde_json::{Map, Value};

// Decode the JSON-compatible Pasiv request without silently overwriting
// duplicate keys, including inside arbitrary metadata.
struct Item(Value);
impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Item;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("Pasiv value")
            }
            fn visit_unit<E>(self) -> Result<Item, E> {
                Ok(Item(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Item, E> {
                Ok(Item(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Item, E> {
                Ok(Item(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Item, E> {
                Ok(Item(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Item, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Item(n.into()))
                    .ok_or_else(|| E::custom("nonfinite"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Item, E> {
                Ok(Item(v.into()))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Item, A::Error> {
                let mut out = Vec::new();
                while let Some(Item(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Item(Value::Array(out)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Item, A::Error> {
                let mut out = Map::new();
                while let Some(Item(key)) = map.next_key()? {
                    let Value::String(key) = key else {
                        return Err(de::Error::custom("non-text key"));
                    };
                    if out.insert(key, map.next_value::<Item>()?.0).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Item(Value::Object(out)))
            }
        }
        d.deserialize_any(Visitor)
    }
}

type Fields = Map<String, Value>;
fn take<T: de::DeserializeOwned>(fields: &mut Fields, key: &str) -> Option<T> {
    serde_json::from_value(fields.remove(key)?).ok()
}
fn text(fields: &mut Fields, key: &str) -> Option<String> {
    take::<String>(fields, key).filter(|s| !s.is_empty())
}
fn optional<T: de::DeserializeOwned>(fields: &mut Fields, key: &str) -> Option<()> {
    if fields.contains_key(key) {
        take::<T>(fields, key)?;
    }
    Some(())
}
fn machine(mut spec: Fields) -> Option<()> {
    if spec.contains_key("backend")
        && !matches!(
            text(&mut spec, "backend")?.as_str(),
            "firecracker" | "cloud-hypervisor"
        )
    {
        return None;
    }
    if spec.contains_key("mode")
        && !matches!(
            text(&mut spec, "mode")?.as_str(),
            "initrd" | "container" | "systemd" | "uefi" | "windows"
        )
    {
        return None;
    }
    optional::<Vec<String>>(&mut spec, "args")?;
    for key in ["tty", "stop_on_exit", "copy_ram", "uplink"] {
        optional::<bool>(&mut spec, key)?;
    }
    optional::<u8>(&mut spec, "interfaces")?;
    spec.is_empty().then_some(())
}
fn pod(mut spec: Fields) -> Option<()> {
    take::<bool>(&mut spec, "frozen")?;
    let links = take::<Vec<[(String, u8); 2]>>(&mut spec, "links")?;
    (spec.is_empty() && links.iter().flatten().all(|(id, _)| !id.is_empty())).then_some(())
}
fn metadata(mut spec: Fields) -> Option<()> {
    match spec.remove("owner")? {
        Value::String(s) if s == "global" => (),
        Value::Object(mut owner) if owner.len() == 1 => {
            text(&mut owner, "pod").or_else(|| text(&mut owner, "vm"))?;
        }
        _ => return None,
    }
    spec.remove("data")?;
    spec.is_empty().then_some(())
}

#[derive(PartialEq, Debug)]
enum Input {
    None,
    Interactive,
}
fn request(sub: &str, bytes: &[u8]) -> Option<Input> {
    if sub.trim().is_empty() || sub.contains("::") || sub.ends_with(':') || bytes.len() > 4 << 20 {
        return None;
    }
    let Item(Value::Object(mut f)) = from_slice(bytes).ok()? else {
        return None;
    };
    let ns = text(&mut f, "namespace")?;
    let (owner, suffix) = ns.split_once("::")?;
    if owner != sub
        || suffix.trim().is_empty()
        || ns.len() > 255
        || take::<u8>(&mut f, "version")? != 1
    {
        return None;
    }
    let op = text(&mut f, "op")?;
    let mut input = Input::None;
    match op.as_str() {
        "get" => {
            optional::<bool>(&mut f, "watch")?;
            if !f.is_empty() {
                if f.contains_key("extension") {
                    text(&mut f, "extension")?;
                    text(&mut f, "name")?;
                } else {
                    target(&mut f, &["metadata", "pod", "vm"])?;
                }
            }
        }
        "create" => {
            if f.contains_key("pod") {
                text(&mut f, "pod")?;
            }
            machine(take(&mut f, "spec")?)?;
        }
        "create_metadata" => {
            text(&mut f, "extension")?;
            if f.contains_key("name") {
                text(&mut f, "name")?;
            }
            metadata(take(&mut f, "spec")?)?;
        }
        "update" => {
            take::<u64>(&mut f, "generation")?;
            let spec = take(&mut f, "spec")?;
            match target(&mut f, &["metadata", "pod", "vm"])? {
                "metadata" => metadata(spec)?,
                "pod" => pod(spec)?,
                _ => machine(spec)?,
            }
        }
        "start" | "stop" | "suspend" | "resume" => {
            text(&mut f, "pod")?;
        }
        "copy" => {
            text(&mut f, "pod")?;
            optional::<bool>(&mut f, "fresh")?;
        }
        "kill" => {
            target(&mut f, &["pod", "vm"])?;
        }
        "delete" => {
            target(&mut f, &["pod", "metadata"])?;
        }
        "metrics" => {
            if !f.is_empty() {
                text(&mut f, "vm")?;
            }
        }
        "serial" => {
            text(&mut f, "vm")?;
        }
        "exec" | "attach" => {
            text(&mut f, "vm")?;
            if op == "exec" {
                take::<Vec<String>>(&mut f, "args")?;
                optional::<bool>(&mut f, "tty")?;
            }
            input = Input::Interactive;
        }
        _ => return None,
    }
    f.is_empty().then_some(input)
}
fn target(f: &mut Fields, keys: &[&'static str]) -> Option<&'static str> {
    let key = keys.iter().copied().find(|k| f.contains_key(*k))?;
    text(f, key)?;
    Some(key)
}

// Parse large uploads directly into bytes. Only forward the named wire
// representation, never packed enum indices or alternate enum encodings.
#[derive(Serialize, Deserialize)]
enum Frame {
    Data(Vec<u8>),
    Size(u16, u16),
    Interrupt,
    Detach,
    Eof,
}
fn frame(bytes: &[u8]) -> bool {
    bytes.len() <= 4 << 20
        && from_slice::<Frame>(bytes)
            .is_ok_and(|f| to_vec(&f).is_ok_and(|encoded| encoded == bytes))
}

// The SDK zeroes the image for each new stream. Pin the operation and
// subject on its first event. Reuse exactly one upstream connection.
pub fn handle(env: Env, state: &mut [u8], event: Event<&[u8]>) -> Vec<Action> {
    let Some(user) = env.user else {
        return vec![Action::End];
    };
    let sub = user.sub.as_bytes();
    if state.len() < 256 || sub.len() > 252 {
        return vec![Action::End];
    }
    let send = |data: &[u8]| {
        vec![Action::Request {
            upstream: 0,
            id: 0,
            data: data.to_vec(),
        }]
    };
    if state[0] == 0 {
        let Event::Request(bytes) = event else {
            return vec![Action::End];
        };
        state[0] = match request(&user.sub, bytes) {
            Some(Input::None) => 1,
            Some(Input::Interactive) => 2,
            None => return vec![Action::End],
        };
        state[1] = sub.len() as u8;
        state[2..2 + sub.len()].copy_from_slice(sub);
        return send(bytes);
    }
    if state[1] as usize != sub.len() || &state[2..2 + sub.len()] != sub {
        return vec![Action::End];
    }
    match event {
        Event::Request(bytes) if state[0] == 2 && frame(bytes) => send(bytes),
        Event::Response {
            id: 0,
            result: UpstreamResponse::Data(bytes),
        } => vec![Action::Respond(bytes.to_vec())],
        _ => vec![Action::End],
    }
}
inlet_weir::export!(sync handle);

#[cfg(test)]
mod tests {
    use super::*;
    use inlet_weir::Bytes;
    use serde_json::json;

    fn encode(mut request: Value) -> Bytes {
        request["version"] = json!(1);
        request["namespace"] = json!("alice::default");
        to_vec(&request).unwrap()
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
        ] {
            assert_eq!(
                request(
                    sub,
                    &to_vec(&json!({"version":1,"namespace":ns,"op":"get"})).unwrap()
                ),
                None
            );
        }
        let ns = format!("alice::{}", "x".repeat(249));
        assert_eq!(
            request(
                "alice",
                &to_vec(&json!({"version":1,"namespace":ns,"op":"get"})).unwrap()
            ),
            None
        );
    }

    #[test]
    fn known_operations() {
        for v in [
            json!({"op":"get"}),
            json!({"op":"get","pod":"p","watch":true}),
            json!({"op":"get","extension":"e","name":"n"}),
            json!({"op":"create","spec":{"mode":"container","backend":"cloud-hypervisor","args":["sh"],"interfaces":5,"tty":false}}),
            json!({"op":"create","pod":"p","spec":{}}),
            json!({"op":"create_metadata","extension":"e","spec":{"owner":"global","data":[1,null]}}),
            json!({"op":"update","metadata":"m","generation":1,"spec":{"owner":{"vm":"v"},"data":{}}}),
            json!({"op":"update","pod":"p","generation":1,"spec":{"frozen":true,"links":[[["v",0],["w",1]]]}}),
            json!({"op":"update","vm":"v","generation":1,"spec":{"uplink":true}}),
            json!({"op":"copy","pod":"p","fresh":false}),
            json!({"op":"delete","metadata":"m"}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"serial","vm":"v"}),
        ] {
            assert_eq!(
                request("alice", &encode(v.clone())),
                Some(Input::None),
                "{v}"
            );
        }
        for op in ["start", "resume", "suspend", "stop", "kill", "delete"] {
            assert_eq!(
                request("alice", &encode(json!({"op":op,"pod":"p"}))),
                Some(Input::None)
            );
        }
    }

    #[test]
    fn invalid_requests() {
        for v in [
            json!({"op":"unknown"}),
            json!({"op":"get","extra":false}),
            json!({"op":"get","watch":null}),
            json!({"op":"get","vm":"v","pod":"p"}),
            json!({"op":"get","extension":"e"}),
            json!({"op":"create","spec":{"cpus":4}}),
            json!({"op":"create","spec":{"mode":"other"}}),
            json!({"op":"create","spec":{"interfaces":256}}),
            json!({"op":"create","spec":{"tty":"yes"}}),
            json!({"op":"update","pod":"p","spec":{"frozen":true,"links":[]}}),
            json!({"op":"update","pod":"p","generation":1,"spec":{"frozen":true,"links":[[["a",0]]]}}),
            json!({"op":"update","vm":"v","generation":1,"spec":{"frozen":true,"links":[]}}),
            json!({"op":"create_metadata","extension":"e","spec":{"owner":{"pod":"p","vm":"v"},"data":null}}),
            json!({"op":"delete","vm":"v"}),
            json!({"op":"stop","vm":"v"}),
            json!({"op":"metrics","pod":"p"}),
            json!({"op":"serial","vm":"v","fresh":false}),
            json!({"op":"attach","vm":"v","args":[]}),
            json!({"op":"exec","vm":"v","args":[0]}),
            json!({"op":"exec","vm":"v"}),
        ] {
            assert_eq!(request("alice", &encode(v.clone())), None, "{v}");
        }
        for bytes in [
            to_vec(&json!({"op":"get","namespace":"alice::n","version":2})).unwrap(),
            b"\xa4gversion\x01bopcgetinamespacehalice::ninamespacehalice::n".to_vec(),
            b"\xa4gversion\x01bopfcreateinamespacehalice::ndspec\xa2ctty\xf4ctty\xf5".to_vec(),
            [encode(json!({"op":"get"})), vec![0]].concat(),
            vec![0xff],
        ] {
            assert_eq!(request("alice", &bytes), None);
        }
    }

    #[test]
    fn only_client_frames_on_interactive_streams() {
        for v in [
            json!({"op":"exec","vm":"v","args":["sh"],"tty":true}),
            json!({"op":"attach","vm":"v"}),
        ] {
            let input = request("alice", &encode(v)).unwrap();
            assert_eq!(input, Input::Interactive);
            for item in [
                json!("Detach"),
                json!("Eof"),
                json!("Interrupt"),
                json!({"Data":[0,255]}),
                json!({"Size":[24,80]}),
            ] {
                let bytes = to_vec(&item).unwrap();
                assert!(frame(&bytes));
            }
            for item in [
                json!({"Exit":0}),
                json!({"Error":[]}),
                json!({"Size":[1]}),
                json!({"Data":[256]}),
                json!("Detached"),
                json!({"op":"get"}),
            ] {
                assert!(!frame(&to_vec(&item).unwrap()));
            }
        }
    }

    #[test]
    fn stream_is_bound_to_subject_and_operation() {
        let env = |sub: &str| -> Env {
            from_slice(&to_vec(&json!({"user":{"sub":sub,"claims":[]}})).unwrap()).unwrap()
        };
        let mut state = [0; 256];
        let first = encode(json!({"op":"exec","vm":"v","args":["sh"]}));
        let eof = to_vec(&"Eof").unwrap();
        assert_eq!(
            handle(Env::default(), &mut state, Event::Request(&first)),
            [Action::End]
        );
        assert_eq!(
            handle(env("bob"), &mut state, Event::Request(&first)),
            [Action::End]
        );
        for bytes in [&first, &eof] {
            assert_eq!(
                handle(env("alice"), &mut state, Event::Request(bytes)),
                [Action::Request {
                    upstream: 0,
                    id: 0,
                    data: bytes.clone()
                }]
            );
        }
        let response = Event::Response {
            id: 0,
            result: UpstreamResponse::Data(&eof[..]),
        };
        assert_eq!(
            handle(env("alice"), &mut state, response),
            [Action::Respond(eof.clone())]
        );
        assert_eq!(
            handle(env("bob"), &mut state, Event::Request(&eof)),
            [Action::End]
        );
        assert_eq!(
            handle(env("alice"), &mut state, Event::Request(&first)),
            [Action::End]
        );
        state.fill(0);
        let get = encode(json!({"op":"get","watch":true}));
        assert!(matches!(
            handle(env("alice"), &mut state, Event::Request(&get))[0],
            Action::Request { .. }
        ));
        assert_eq!(
            handle(env("alice"), &mut state, Event::Request(&eof)),
            [Action::End]
        );
    }
}
