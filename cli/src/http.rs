use super::*;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Uri,
    body::Bytes,
    client::conn::http1,
    header::{AUTHORIZATION, HOST, HeaderMap},
};
use hyper_util::rt::TokioIo;
use std::sync::{Arc, LazyLock};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
});

pub enum Reply {
    Json(Value),
    Stream(BufReader<UnixStream>),
}
impl Reply {
    pub fn json(self) -> Result<Value> {
        match self {
            Self::Json(v) => Ok(v),
            _ => bail!("expected JSON response"),
        }
    }
    pub fn stream(self) -> Result<BufReader<UnixStream>> {
        match self {
            Self::Stream(r) => Ok(r),
            _ => bail!("expected stream"),
        }
    }
}

pub fn origin(value: &str) -> Result<String> {
    let url = if value.contains("://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    let uri: Uri = url.parse().context("invalid Pasiv host")?;
    let scheme = uri.scheme_str().context("missing scheme")?;
    let authority = uri.authority().context("missing host")?;
    ensure!(
        matches!(scheme, "http" | "https")
            && !authority.as_str().contains('@')
            && !uri.host().unwrap_or("").is_empty()
            && uri.path() == "/"
            && uri.query().is_none()
            && !value.contains('#'),
        "expected http://host[:port] or https://host[:port]"
    );
    let suffix = &authority.as_str()[authority.host().len()..];
    ensure!(
        suffix.is_empty() || authority.port_u16().is_some(),
        "invalid broker port"
    );
    Ok(format!("{scheme}://{authority}"))
}

fn headers(map: &mut HeaderMap, q: &Request) -> Result<()> {
    if let Some(token) = &q.token {
        let mut bearer = format!("Bearer {token}").parse::<hyper::header::HeaderValue>()?;
        bearer.set_sensitive(true);
        map.insert(AUTHORIZATION, bearer);
    }
    if let Some(scope) = &q.scope {
        map.insert("x-pasiv-scope", scope.parse()?);
    }
    Ok(())
}

pub fn call(q: &Request) -> Result<Reply> {
    RUNTIME.block_on(connect(q))
}

pub fn reconnect(q: &Request, deadline: Instant) -> Result<BufReader<UnixStream>> {
    RUNTIME.block_on(async {
        tokio::time::timeout_at(deadline.into(), connect(q))
            .await
            .context("broker did not respond before reconnect deadline")??
            .stream()
    })
}

async fn connect(q: &Request) -> Result<Reply> {
    if let Some(address) = host() {
        let uri: Uri = address.parse()?;
        let tls = uri.scheme_str() == Some("https");
        let name = uri.host().unwrap().trim_matches(['[', ']']);
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let socket = tokio::net::TcpStream::connect((name, port))
            .await
            .with_context(|| format!("cannot connect to pasiv service at {address}"))?;
        socket.set_nodelay(true)?;
        if tls {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            ensure!(!roots.is_empty(), "no trusted TLS certificates found");
            // Use the workspace's ring provider to keep the static dependency set small.
            #[allow(deprecated)]
            let config = ClientConfig::builder_with_provider(
                tokio_rustls::rustls::crypto::ring::default_provider().into(),
            )
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let stream = TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from(name.to_owned())?, socket)
                .await
                .context("Pasiv TLS handshake failed")?;
            exchange(stream, q, &uri).await
        } else {
            exchange(socket, q, &uri).await
        }
    } else {
        let endpoint = if q.token.is_some() || matches!(q.op, Op::Login) {
            "api"
        } else {
            "local"
        };
        let path = sockets().join(endpoint);
        let socket = tokio::net::UnixStream::connect(&path)
            .await
            .with_context(|| format!("cannot connect to pasiv service at {}", path.display()))?;
        exchange(socket, q, &Uri::from_static("http://localhost")).await
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: S,
    q: &Request,
    origin: &Uri,
) -> Result<Reply> {
    let (method, mut path, params) = api::encode(&q.op)?;
    if params["follow"] == true {
        path.push_str("?follow=true");
    }
    let authority = origin.authority().unwrap().as_str();
    if method == "WS" {
        let scheme = if origin.scheme_str() == Some("https") {
            "wss"
        } else {
            "ws"
        };
        let mut req = format!("{scheme}://{authority}{path}").into_client_request()?;
        headers(req.headers_mut(), q)?;
        let (mut ws, _) = tokio_tungstenite::client_async(req, socket).await?;
        ws.send(Message::text(params.to_string())).await?;
        let msg = ws.next().await.context("missing session response")??;
        let status: Value = serde_json::from_slice(&msg.into_data())?;
        if let Some(e) = status["error"].as_str() {
            bail!("{e}");
        }
        ensure!(status["ready"] == true, "invalid session response");
        let session = if matches!(q.op, Op::Tunnel { .. }) {
            transport::Session::Tunnel
        } else {
            transport::Session::Client
        };
        let (stream, peer) = transport::pair()?;
        tokio::spawn(async move {
            if let Err(e) = transport::bridge(ws, peer, session).await {
                eprintln!("pasiv: WebSocket: {e}");
            }
        });
        return Ok(Reply::Stream(BufReader::new(stream)));
    }

    let (mut sender, connection) = http1::handshake(TokioIo::new(socket)).await?;
    tokio::spawn(connection);
    let body = if matches!(method, "POST" | "PUT") {
        serde_json::to_vec(&params)?
    } else {
        vec![]
    };
    let mut req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, authority)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))?;
    headers(req.headers_mut(), q)?;
    let response = sender.send_request(req).await?;
    let status = response.status();
    let mut body = response.into_body();
    if status.is_success()
        && matches!(
            q.op,
            Op::Export { .. } | Op::Relai(RelaiOp::Logs { .. } | RelaiOp::Pcap { .. })
        )
    {
        let (stream, mut peer) = transport::pair()?;
        tokio::spawn(async move {
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(data) = frame.into_data()
                    && peer.write_all(&data).await.is_err()
                {
                    break;
                }
            }
        });
        return Ok(Reply::Stream(BufReader::new(stream)));
    }
    let bytes = Limited::new(body, api::LIMIT)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid HTTP response ({status})"))?
        .to_bytes();
    let value: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("expected JSON from broker ({status})"))?;
    if !status.is_success() {
        bail!(
            "HTTP {status}: {}",
            value["error"].as_str().unwrap_or("broker request failed")
        );
    }
    Ok(Reply::Json(value))
}
