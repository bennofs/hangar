use http::{Request, Response};
use inlet_weir::{Bytes, Session, UpstreamResponse, from_slice, to_vec};
mod wire;
pub use wire::*;

pub async fn send(
    session: &Session,
    request: Request<Bytes>,
) -> Result<Response<Bytes>, &'static str> {
    let (parts, body) = request.into_parts();
    let stream = session.open("http");
    let data = to_vec(&Call {
        method: parts.method.to_string(),
        url: parts.uri.to_string(),
        headers: headers(&parts.headers),
        body,
    })
    .map_err(|_| "invalid request")?;
    stream.send(data);
    let UpstreamResponse::Data(bytes) = stream.recv().await else {
        return Err("HTTP upstream failed");
    };
    let reply: Reply = from_slice(&bytes).map_err(|_| "invalid reply")?;
    let mut response = Response::builder().status(reply.status);
    for (name, value) in reply.headers {
        response = response.header(name, value.into_vec());
    }
    response.body(reply.body).map_err(|_| "invalid response")
}

#[cfg(target_arch = "wasm32")]
async fn handle(session: &Session, input: Bytes) {
    let url: String = from_slice(&input).unwrap();
    let Ok(request) = Request::get(url).header("accept", "*/*").body(Vec::new()) else {
        return session.deny(400, "invalid URI");
    };
    match send(session, request).await {
        Ok(response) => {
            session.respond(to_vec(&(response.status().as_u16(), response.body().len())).unwrap())
        }
        Err(message) => session.deny(502, message),
    }
}

#[cfg(target_arch = "wasm32")]
inlet_weir::export!(handle);
