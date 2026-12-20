use weirwall_weir::{Bytes, Value, to_vec};

pub fn request(namespace: &str, op: &str) -> Bytes {
    to_vec(&std::collections::BTreeMap::from([
        ("namespace", Value::Text(namespace.into())),
        ("version", Value::Integer(1)),
        ("op", Value::Text(op.into())),
    ]))
    .unwrap()
}
