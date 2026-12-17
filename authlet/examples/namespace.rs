use siev_authlet::{Action, Authlet, Bytes, with_namespace};

#[derive(Default)]
pub struct Namespace(String);

impl Authlet for Namespace {
    fn init(&mut self, subject: Option<&str>) -> bool {
        let Some(sub) = subject else { return false };
        self.0 = format!("user-{sub}");
        self.0.len() <= 255
    }

    fn request(&mut self, request: Bytes) -> Action {
        with_namespace(&request, &self.0)
    }
}

siev_authlet::export!(Namespace);
