use futures_util::future::{Either, select};
use inlet_weir::{Bytes, Session, UpstreamResponse};
use std::pin::pin;

// Both examples relay a single operation through the pasiv upstream.
pub async fn run(session: &Session, first: Bytes) {
    let connection = session.open("pasiv");
    connection.send(first);
    loop {
        match select(pin!(session.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((UpstreamResponse::Data(data), _)) => session.respond(data),
            Either::Right((UpstreamResponse::Denied { code, message }, _)) => {
                return session.deny(code, message);
            }
            Either::Right((UpstreamResponse::Error, _)) => {
                return session.deny(502, "upstream error");
            }
            Either::Right((UpstreamResponse::End, _)) => return,
        }
    }
}
