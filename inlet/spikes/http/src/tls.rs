use super::{cpu_ms, memory, poll, socket::connect};
use crate::connect::Connect;
use anyhow::{Result, bail, ensure};
use inlet_weir::{Action, Bytes, Event, RequestId, UpstreamResponse, from_slice, to_vec};
use std::{
    fs,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::client::TlsStream;
use wasmi::{Engine, Module};

const WASM: &str = "target/wasm32-unknown-unknown/release/examples/connect.wasm";

fn writes(id: RequestId, actions: &[Action]) -> Result<Bytes> {
    let mut output = Vec::new();
    for action in actions {
        let Action::Request {
            upstream,
            id: stream,
            data,
        } = action
        else {
            bail!("{action:?}")
        };
        ensure!(*stream == id && upstream == "tls");
        let bytes: &[u8] = from_slice(data)?;
        output.extend_from_slice(bytes);
    }
    Ok(output)
}

async fn transfer(socket: &mut TlsStream<TcpStream>, output: &[u8]) -> Result<UpstreamResponse> {
    socket.write_all(output).await?;
    socket.flush().await?;
    let mut buffer = vec![0; 8192];
    let n = socket.read(&mut buffer).await?;
    Ok(if n == 0 {
        UpstreamResponse::End
    } else {
        UpstreamResponse::Data(to_vec(&serde_bytes::Bytes::new(&buffer[..n]))?)
    })
}

pub async fn run(url: String, count: usize, size: usize) -> Result<()> {
    let wasm = fs::read(WASM)?;
    let module = Module::new(&Engine::default(), &wasm[..])?;
    println!("wasm={} session={size} concurrency={count}", wasm.len());
    let mut pending = Vec::new();
    for _ in 0..count {
        let mut state = vec![0; size];
        let actions = poll(&module, &mut state, Event::Request(to_vec(&url)?))?;
        let [Action::Request { upstream, id, data }, rest @ ..] = actions.as_slice() else {
            bail!("expected connect, got {actions:?}")
        };
        ensure!(upstream == "tls");
        pending.push((state, *id, from_slice::<Connect>(data)?, writes(*id, rest)?));
    }
    memory("suspended")?;
    let cpu = cpu_ms();
    let connector = super::socket::connector()?;
    let mut tasks = tokio::task::JoinSet::new();
    let start = Instant::now();
    for (state, id, target, output) in pending {
        let connector = connector.clone();
        tasks.spawn(async move {
            let result = timeout(Duration::from_secs(10), async {
                let mut socket = connect(connector, target).await?;
                let event = transfer(&mut socket, &output).await?;
                anyhow::Ok((socket, event))
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|result| result);
            (state, id, result)
        });
    }
    let mut replies = Vec::new();
    while let Some(task) = tasks.join_next().await {
        replies.push(task?);
    }
    println!(
        "first read batch {:?}, TLS + network CPU {:.2} ms",
        start.elapsed(),
        cpu_ms() - cpu
    );
    memory("received")?;
    for (mut state, id, result) in replies {
        let (mut socket, mut result) = match result {
            Ok((socket, event)) => (Some(socket), event),
            Err(error) => {
                eprintln!("{error:#}");
                (None, UpstreamResponse::Error)
            }
        };
        let mut polls = 1;
        loop {
            polls += 1;
            let actions = poll(&module, &mut state, Event::Response { id, result })?;
            if let [Action::Respond(bytes), Action::End] = actions.as_slice() {
                let (status, len): (u16, usize) = from_slice(bytes)?;
                println!("guest status={status} body={len} polls={polls}");
                break;
            }
            let output = writes(id, &actions)?;
            ensure!(polls < 128, "poll limit");
            let socket = socket
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("closed stream"))?;
            result = match timeout(Duration::from_secs(10), transfer(socket, &output)).await {
                Ok(Ok(response)) => response,
                _ => UpstreamResponse::Error,
            };
        }
    }
    memory("finished")
}

#[test]
#[ignore = "build the connect Wasm example first"]
fn fragmented_response() -> Result<()> {
    let wasm = fs::read(WASM)?;
    let module = Module::new(&Engine::default(), &wasm[..])?;
    let mut state = vec![0; 64 * 1024];
    let input = to_vec(&"https://example.com:8443/path?q=1")?;
    let actions = poll(&module, &mut state, Event::Request(input))?;
    let [Action::Request { upstream, id, data }, rest @ ..] = actions.as_slice() else {
        bail!("missing connect")
    };
    let target: Connect = from_slice(data)?;
    assert_eq!(upstream, "tls");
    assert_eq!(target.host, "example.com");
    assert_eq!(target.port, 8443);
    let request = String::from_utf8(writes(*id, rest)?)?;
    assert!(request.starts_with("GET /path?q=1 HTTP/1.1\r\n"));
    assert!(request.contains("host: example.com:8443\r\n"));
    let mut feed = |chunk: &[u8]| {
        let data = to_vec(&serde_bytes::Bytes::new(chunk))?;
        poll(
            &module,
            &mut state,
            Event::Response {
                id: *id,
                result: UpstreamResponse::Data(data),
            },
        )
    };
    assert!(feed(b"HTTP/1.1 404 Not Found\r\nTransfer-Enc")?.is_empty());
    assert!(feed(b"oding: chunked\r\n\r\n10000\r\n")?.is_empty());
    for _ in 0..8 {
        assert!(feed(&[42; 8192])?.is_empty());
    }
    assert_eq!(
        feed(b"\r\n0\r\n\r\n")?,
        [Action::Respond(to_vec(&(404, 65536))?), Action::End]
    );
    Ok(())
}

#[test]
#[ignore = "build the connect Wasm example first"]
fn truncated_body() -> Result<()> {
    let wasm = fs::read(WASM)?;
    let module = Module::new(&Engine::default(), &wasm[..])?;
    let mut state = vec![0; 64 * 1024];
    let input = to_vec(&"https://example.com/")?;
    let actions = poll(&module, &mut state, Event::Request(input))?;
    let Action::Request { id, .. } = actions[0] else {
        bail!("missing connect")
    };
    let data = to_vec(&serde_bytes::Bytes::new(
        b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nabc",
    ))?;
    let partial = poll(
        &module,
        &mut state,
        Event::Response {
            id,
            result: UpstreamResponse::Data(data),
        },
    )?;
    assert!(partial.is_empty());
    let actions = poll(
        &module,
        &mut state,
        Event::Response {
            id,
            result: UpstreamResponse::End,
        },
    )?;
    assert!(matches!(
        actions.as_slice(),
        [Action::Deny { code: 502, .. }, Action::End]
    ));
    Ok(())
}
