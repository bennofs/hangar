//! Test-only upstream bindings for Inlet's normal static-root and /call path.
#[path = "src/connect.rs"]
mod connect;
#[path = "src/socket.rs"]
mod socket;
#[path = "src/upstream.rs"]
mod upstream;
#[path = "src/wire.rs"]
mod wire;

use super::{Replies, Requests, Response};
use crate::{Config, Server, digest, router};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use inlet_weir::{Action, Event, RequestId, from_slice, to_vec};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;

#[derive(Clone)]
pub(crate) enum Backend {
    Http(reqwest::Client),
    Tls(TlsConnector),
}

impl Backend {
    pub(super) fn open(
        &self,
        name: &str,
        id: RequestId,
        tx: Replies,
        children: &mut JoinSet<()>,
    ) -> Result<mpsc::Sender<Vec<u8>>> {
        ensure!(matches!(
            (self, name),
            (Self::Http(_), "http") | (Self::Tls(_), "tls")
        ));
        let backend = self.clone();
        let (sender, rx) = mpsc::channel(8);
        children.spawn(async move {
            let result = timeout(Duration::from_secs(10), backend.serve(id, rx, &tx)).await;
            let end = match result {
                Ok(Ok(())) => Response::End,
                error => {
                    eprintln!("upstream failure {error:?}");
                    Response::Error
                }
            };
            let _ = tx.send((id, end)).await;
        });
        Ok(sender)
    }

    async fn serve(self, id: RequestId, mut rx: Requests, tx: &Replies) -> Result<()> {
        let first = rx.recv().await.context("missing request")?;
        match self {
            Self::Http(client) => {
                let reply = upstream::exchange(&client, first).await?;
                tx.send((id, Response::Data(reply))).await?;
            }
            Self::Tls(connector) => {
                let socket = socket::connect(connector, from_slice(&first)?).await?;
                let (mut reader, mut writer) = tokio::io::split(socket);
                let mut buf = [0; 8192];
                loop {
                    tokio::select! {
                        data = rx.recv() => {
                            let Some(data) = data else { break };
                            writer.write_all(from_slice::<&[u8]>(&data)?).await?;
                            writer.flush().await?;
                        }
                        read = reader.read(&mut buf) => {
                            let n = read?;
                            if n == 0 { break }
                            let data = to_vec(&serde_bytes::Bytes::new(&buf[..n]))?;
                            tx.send((id,Response::Data(data))).await?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn memory(label: &str) -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let fields = status
        .lines()
        .filter(|l| l.starts_with("VmRSS:") || l.starts_with("VmHWM:"))
        .collect::<Vec<_>>();
    eprintln!("{label} {}", fields.join(" "));
    Ok(())
}

fn cpu_ms() -> f64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) },
        0
    );
    time.tv_sec as f64 * 1000. + time.tv_nsec as f64 / 1e6
}

async fn probe(file: &str, backend: Backend) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = dir.path().join("key");
    fs::write(&key, rand::random::<[u8; 32]>())?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let config: Config = serde_json::from_value(serde_json::json!({
        "listen":"127.0.0.1:0","pasiv":dir.path().join("unused"),"key_file":key,
        "database":dir.path().join("grants.sqlite"),"max_instances":8,
        "access_ttl_seconds":300,
        "weirs":{"probe":{
            "weir": format!("spikes/http/target/wasm32-unknown-unknown/release/{file}.wasm"),
            "session_size":32768
        }},
        "static_tokens":{"probe":{
            "token_sha256":base64::engine::general_purpose::STANDARD.encode(digest("static_probe")),
            "weirs":["probe"]
        }}
    }))?;
    memory("before load")?;
    let start = Instant::now();
    let mut app = Server::open(config).await?;
    let tls = matches!(backend, Backend::Tls(_));
    Arc::get_mut(&mut app).unwrap().spike = Some(backend);
    let token = crate::tests::scoped(&app, "static_probe", "probe").await?;
    let instance = app.authenticate(&token).await.unwrap().instance;
    eprintln!("loaded {file} in {:?}", start.elapsed());
    memory("loaded")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/call", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build()?;
    for count in [1, 8] {
        let mut tasks = JoinSet::new();
        let cpu = cpu_ms();
        let start = Instant::now();
        for _ in 0..count {
            let request = client
                .post(&url)
                .bearer_auth(&token)
                .body(to_vec(&"https://example.com/")?);
            tasks.spawn(async move {
                let bytes = request.send().await?.error_for_status()?.bytes().await?;
                anyhow::Ok(from_slice::<(u16, usize)>(&bytes)?)
            });
        }
        let mut lengths = Vec::new();
        while let Some(task) = tasks.join_next().await {
            let (status, len) = task??;
            ensure!(status == 200 && len > 0);
            lengths.push(len);
        }
        eprintln!(
            "{count} calls {:?} CPU {:.2} ms body {lengths:?}",
            start.elapsed(),
            cpu_ms() - cpu
        );
        memory("completed")?;
    }
    replay(&instance, tls, 577).await?;
    instance
        .runtime
        .grow(if tls { 64 * 1024 } else { 192 * 1024 });
    replay(&instance, tls, 65536).await?;
    Ok(())
}

// Keep DNS, network jitter and TLS handshakes out of the cost of restoring
// and polling the real guest. Pre-encode the input to each upstream event.
async fn replay(instance: &Arc<crate::Instance>, tls: bool, len: usize) -> Result<()> {
    let chunks = if tls {
        let encode = |bytes: &[u8]| to_vec(&serde_bytes::Bytes::new(bytes)).unwrap();
        if len <= 8192 {
            let mut response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
            response.extend(vec![42; len]);
            vec![encode(&response)]
        } else {
            let mut chunks = vec![
                encode(b"HTTP/1.1 200 OK\r\nTransfer-Enc"),
                encode(b"oding: chunked\r\n\r\n10000\r\n"),
            ];
            chunks.extend(vec![encode(&[42; 8192]); 8]);
            chunks.push(encode(b"\r\n0\r\n\r\n"));
            chunks
        }
    } else {
        vec![to_vec(&wire::Reply {
            status: 200,
            headers: vec![],
            body: vec![42; len],
        })?]
    };
    let mut times = Vec::new();
    let mut cpus = Vec::new();
    for _ in 0..7 {
        let mut connection = instance.connect();
        let request = Event::Request(to_vec(&"https://example.com/")?);
        let cpu = cpu_ms();
        let start = Instant::now();
        let first = connection.invoke(&instance.env, request).await?;
        let Action::Request { id, .. } = first[0] else {
            anyhow::bail!("missing request")
        };
        for (index, data) in chunks.iter().enumerate() {
            let actions = connection
                .invoke(
                    &instance.env,
                    Event::Response {
                        id,
                        result: Response::Data(data.clone()),
                    },
                )
                .await?;
            if index + 1 == chunks.len() {
                ensure!(actions == [Action::Respond(to_vec(&(200, len))?), Action::End]);
            } else {
                ensure!(actions.is_empty());
            }
        }
        times.push(start.elapsed());
        cpus.push(cpu_ms() - cpu);
    }
    times.sort();
    cpus.sort_by(f64::total_cmp);
    eprintln!(
        "replay {len} bytes, {} polls, {} KiB state, median {:?}, CPU {:.2} ms",
        chunks.len() + 1,
        instance.runtime.size() / 1024,
        times[3],
        cpus[3]
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM, spike Wasm and public HTTPS"]
async fn host_http() -> Result<()> {
    probe("weir_http", Backend::Http(upstream::client()?)).await
}

#[tokio::test]
#[ignore = "requires KVM, spike Wasm and public HTTPS"]
async fn guest_http() -> Result<()> {
    probe("examples/connect", Backend::Tls(socket::connector()?)).await
}
