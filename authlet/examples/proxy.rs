use siev_authlet::{Action, Authlet, Bytes};

#[derive(Default)]
pub struct Proxy;

impl Authlet for Proxy {
    fn request(&mut self, request: Bytes) -> Action {
        Action::Forward(request)
    }
}

siev_authlet::export!(Proxy);
