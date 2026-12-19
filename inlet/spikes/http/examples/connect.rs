//! Hyper HTTP/1 over a host-provided TLS stream. No executor or socket imports.
#![cfg(target_arch = "wasm32")]

use http::{Request, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::{
    body::Bytes,
    client::conn::http1,
    rt::{Read, ReadBufCursor, Write},
};
use inlet_weir::{Connection, Session, UpstreamResponse, from_slice, to_vec};
use std::{
    future::poll_fn,
    io,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};
#[path = "../src/connect.rs"]
mod connect;
use connect::Connect;

struct Tls<'a> {
    stream: Connection<'a>,
    buffered: Bytes,
    eof: bool,
}

impl Read for Tls<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut dst: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if self.buffered.is_empty() && !self.eof {
            let item = ready!(pin!(self.stream.recv()).poll(cx));
            match item {
                UpstreamResponse::Data(data) => {
                    let bytes: &[u8] = from_slice(&data).map_err(io::Error::other)?;
                    self.buffered = Bytes::copy_from_slice(bytes);
                }
                UpstreamResponse::End => self.eof = true,
                _ => return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
            }
        }
        let n = dst.remaining().min(self.buffered.len());
        dst.put_slice(&self.buffered.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl Write for Tls<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !data.is_empty() {
            self.stream
                .send(to_vec(&serde_bytes::Bytes::new(data)).unwrap());
        }
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // This demo owns one connection until the handler returns.
        Poll::Ready(Ok(()))
    }
}

async fn get(session: &Session, uri: Uri) -> Result<(u16, usize), &'static str> {
    if uri.scheme_str() != Some("https") {
        return Err("HTTPS required");
    }
    let authority = uri.authority().ok_or("missing host")?;
    let connect = Connect {
        host: authority.host().trim_matches(['[', ']']).to_owned(),
        port: authority.port_u16().unwrap_or(443),
    };
    let request = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header("host", authority.as_str())
        .header("accept", "*/*")
        .body(Empty::<Bytes>::new())
        .map_err(|_| "bad request")?;
    let stream = session.open("tls");
    stream.send(to_vec(&connect).unwrap());
    let io = Tls {
        stream,
        buffered: Bytes::new(),
        eof: false,
    };
    let (mut sender, driver) = http1::Builder::new()
        .max_buf_size(16384)
        .handshake(io)
        .await
        .map_err(|_| "handshake")?;
    let mut driver = pin!(driver);
    let mut response = pin!(async {
        let response = sender.send_request(request).await.map_err(|_| "request")?;
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut len = 0;
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|_| "body")?.into_data() {
                len += data.len();
            }
        }
        Ok((status, len))
    });
    // Drive Hyper in the same Weir task as the request, including body reads.
    let mut done = false;
    poll_fn(|cx| {
        if let Poll::Ready(result) = response.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if !done && let Poll::Ready(result) = driver.as_mut().poll(cx) {
            done = true;
            result.map_err(|_| "connection")?;
        }
        response.as_mut().poll(cx)
    })
    .await
}

async fn handle(session: &Session, input: Vec<u8>) {
    let url: String = from_slice(&input).unwrap();
    let Ok(uri) = url.parse() else {
        return session.deny(400, "invalid URI");
    };
    match get(session, uri).await {
        Ok(summary) => session.respond(to_vec(&summary).unwrap()),
        Err(message) => session.deny(502, message),
    }
}
inlet_weir::export!(handle);
