use super::*;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request as HttpRequest, Response, StatusCode,
    body::{Bytes, Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::sync::oneshot;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};

type Body = UnsyncBoxBody<Bytes, std::io::Error>;
pub(super) enum Reply {
    Json(Value),
    Export(Export),
    Audit(UnixStream, bool),
    Done,
}
pub(super) type Session = Option<oneshot::Sender<tokio::net::UnixStream>>;

pub(super) fn open(session: Session) -> Result<UnixStream> {
    let (stream, peer) = transport::pair()?;
    session
        .context("WebSocket required")?
        .send(peer)
        .map_err(|_| anyhow::anyhow!("client disconnected"))?;
    Ok(stream)
}

fn report(tag: &'static str, e: &anyhow::Error) {
    eprintln!("pasivd: operation={tag} {}", diagnostic(e));
}

fn json(status: StatusCode, value: Value) -> Response<Body> {
    let body = Full::new(Bytes::from(value.to_string()))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut res = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(body)
        .unwrap();
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut()
            .insert("www-authenticate", "Bearer".parse().unwrap());
    }
    res
}

pub(super) fn unavailable(mut s: &Socket, error: &dyn std::fmt::Display) {
    // At the descriptor or thread limit we cannot start an HTTP connection.
    let body = json!({"error":error.to_string()});
    let _ = write!(
        s,
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.to_string().len()
    );
}

async fn websocket(
    server: Arc<Server>,
    local: bool,
    mut q: Request,
    path: String,
    upgrade: hyper::upgrade::OnUpgrade,
) -> Result<()> {
    let mut ws = WebSocketStream::from_raw_socket(
        TokioIo::new(upgrade.await?),
        Role::Server,
        Some(
            WebSocketConfig::default()
                .max_message_size(Some(api::LIMIT))
                .max_frame_size(Some(api::LIMIT)),
        ),
    )
    .await;
    let mut decoded = false;
    let start = async {
        let msg = tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await?
            .context("missing WebSocket request")??;
        ensure!(
            msg.is_text() && msg.len() <= api::LIMIT,
            "expected JSON parameters"
        );
        let tag;
        (q.op, tag) = api::decode("WS", &path, serde_json::from_slice(&msg.into_data())?)?;
        decoded = true;
        let session = if matches!(q.op, Op::Tunnel { .. }) {
            transport::Session::Tunnel
        } else {
            transport::Session::Guest
        };
        let (tx, rx) = oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            server
                .handle(q, local, Some(tx))
                .inspect_err(|e| report(tag, e))
        });
        match rx.await {
            Ok(peer) => Ok((peer, session)),
            Err(_) => {
                task.await??;
                bail!("session did not start")
            }
        }
    }
    .await;
    match start {
        Ok((peer, session)) => {
            ws.send(Message::text(r#"{"ready":true}"#)).await?;
            transport::bridge(ws, peer, session).await
        }
        Err(e) => {
            if !decoded {
                report("WebSocket parameters", &e);
            }
            ws.send(Message::text(json!({"error":format!("{e:#}")}).to_string()))
                .await?;
            ws.close(None).await?;
            Ok(())
        }
    }
}

async fn dispatch(
    server: Arc<Server>,
    local: bool,
    mut req: HttpRequest<Incoming>,
    tag: &mut &'static str,
) -> Result<Response<Body>> {
    let headers = req.headers();
    let header = |name: &str| -> Result<Option<&str>> {
        let mut values = headers.get_all(name).iter();
        let value = values.next().map(|v| v.to_str()).transpose()?;
        ensure!(values.next().is_none(), "duplicate header");
        Ok(value)
    };
    let token = header("authorization")?
        .map(|v| {
            let (scheme, token) = v.split_once(' ').context("expected Bearer token")?;
            ensure!(
                scheme.eq_ignore_ascii_case("bearer") && !token.is_empty(),
                "expected Bearer token"
            );
            Ok::<_, anyhow::Error>(token.to_owned())
        })
        .transpose()?;
    let scope = header("x-pasiv-scope")?.map(str::to_owned);
    let path = req.uri().path().to_owned();
    let mut q = Request {
        token,
        scope,
        op: Op::Login,
    };
    if let Some(protocol) = header("upgrade")? {
        ensure!(
            req.method() == "GET"
                && protocol.eq_ignore_ascii_case("websocket")
                && header("connection")?.is_some_and(|s| s
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade")))
                && header("sec-websocket-version")? == Some("13"),
            "invalid WebSocket upgrade"
        );
        let key = header("sec-websocket-key")?.context("missing WebSocket key")?;
        let accept = derive_accept_key(key.as_bytes());
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Err(e) = websocket(server, local, q, path, upgrade).await {
                report("WebSocket", &e);
            }
        });
        return Ok(Response::builder()
            .status(101)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept)
            .body(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )?);
    }
    let follow = req.uri().query().map(str::to_owned);
    let method = req.method().clone();
    ensure!(
        matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE"),
        "unknown API route"
    );
    let body = tokio::time::timeout(
        Duration::from_secs(30),
        Limited::new(req.into_body(), api::LIMIT).collect(),
    )
    .await?
    .map_err(|_| anyhow::anyhow!("invalid or oversized request"))?
    .to_bytes();
    if method == "GET" && path == "/v1/ca.crt" {
        return Ok(Response::builder()
            .header("content-type", "application/x-pem-file")
            .header("cache-control", "no-store")
            .body(
                Full::new(server.ca_cert.clone())
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )?);
    }
    let mut params = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body)?
    };
    if let Some(query) = follow
        && (path.ends_with("/relai/logs") || path.ends_with("/relai/pcap"))
    {
        let follow = match query.as_str() {
            "follow=true" | "follow=1" => true,
            "follow=false" | "follow=0" => false,
            _ => bail!("expected follow=true or follow=false"),
        };
        params
            .as_object_mut()
            .context("expected JSON object")?
            .insert("follow".into(), json!(follow));
    }
    (q.op, *tag) = api::decode(method.as_str(), &path, params)?;
    match server.handle(q, local, None)? {
        Reply::Json(v) => Ok(json(StatusCode::OK, v)),
        Reply::Audit(stream, pcap) => {
            stream.set_nonblocking(true)?;
            let reader = tokio::net::UnixStream::from_std(stream)?;
            let stream = tokio_util::io::ReaderStream::new(reader).map(|r| r.map(Frame::data));
            Ok(Response::builder()
                .header(
                    "content-type",
                    if pcap {
                        "application/x-pcapng"
                    } else {
                        "application/x-ndjson"
                    },
                )
                .header("cache-control", "no-store")
                .header("x-accel-buffering", "no")
                .body(StreamBody::new(stream).boxed_unsync())?)
        }
        Reply::Export(export) => {
            let (writer, reader) = transport::pair()?;
            thread::Builder::new().spawn(move || {
                if let Err(e) = export.send(&writer) {
                    report("Export", &e);
                }
            })?;
            let stream = tokio_util::io::ReaderStream::new(reader).map(|r| r.map(Frame::data));
            Ok(Response::builder()
                .header("content-type", "application/octet-stream")
                .header("cache-control", "no-store")
                .body(StreamBody::new(stream).boxed_unsync())?)
        }
        Reply::Done => unreachable!(),
    }
}

pub(super) async fn serve(server: Arc<Server>, socket: Arc<Socket>, local: bool) -> Result<()> {
    let socket = match Arc::try_unwrap(socket) {
        Ok(s) => s,
        Err(s) => s.try_clone()?,
    };
    socket.set_nonblocking(true)?;
    let service = service_fn(move |req| {
        let server = server.clone();
        async move {
            let mut tag = "HTTP";
            let res = dispatch(server, local, req, &mut tag)
                .await
                .unwrap_or_else(|e| {
                    report(tag, &e);
                    let message = format!("{e:#}");
                    let status = match message.as_str() {
                        "authentication required" | "invalid OIDC token" => {
                            StatusCode::UNAUTHORIZED
                        }
                        DENIED | "unknown API route" => StatusCode::NOT_FOUND,
                        "human membership required" => StatusCode::FORBIDDEN,
                        _ if e.is::<UnitFailure>() => StatusCode::INTERNAL_SERVER_ERROR,
                        _ => StatusCode::BAD_REQUEST,
                    };
                    json(status, json!({"error":message}))
                });
            Ok::<_, std::convert::Infallible>(res)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30));
    if socket.local_addr()?.as_socket().is_some() {
        socket.set_tcp_nodelay(true)?;
        let io = tokio::net::TcpStream::from_std(socket.into())?;
        builder
            .serve_connection(TokioIo::new(io), service)
            .with_upgrades()
            .await?;
    } else {
        let io = tokio::net::UnixStream::from_std(socket.into())?;
        builder
            .serve_connection(TokioIo::new(io), service)
            .with_upgrades()
            .await?;
    }
    Ok(())
}
