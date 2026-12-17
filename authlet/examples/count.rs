use siev_authlet::{Action, Authlet, Bytes, Value, from_slice, request, to_vec};

#[derive(Default)]
pub struct Count;

impl Authlet for Count {
    fn request(&mut self, _: Bytes) -> Action {
        Action::Call {
            request: request("default", "metrics"),
            context: vec![],
        }
    }

    fn response(&mut self, _: Bytes, response: Bytes) -> Action {
        if let Ok(Value::Map(fields)) = from_slice(&response)
            && let Some(Value::Integer(count)) = fields.get(&Value::Text("vms".into()))
        {
            return Action::Reply(to_vec(count).unwrap());
        }
        Action::Deny
    }
}

siev_authlet::export!(Count);
