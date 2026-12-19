mod socket;
use weir_http as wire;
mod connect;
mod tls;
mod upstream;

use anyhow::{Result, bail, ensure};
use inlet_weir::{Action, Bytes, Env, Event, UpstreamResponse, from_slice, to_vec};
use std::{fs, time::Instant};
use wasmi::{Engine, Linker, Module, Store};

thread_local! {
    static GUEST_MS: std::cell::Cell<f64> = const { std::cell::Cell::new(0.0) };
}

// Reinstantiate for each poll to emulate restoring the post-init snapshot.
// Only the session image survives across the network await.
fn poll(module: &Module, state: &mut Bytes, event: Event) -> Result<Vec<Action>> {
    let mut store = Store::new(module.engine(), ());
    let guest = Linker::new(module.engine())
        .instantiate(&mut store, module)?
        .start(&mut store)?;
    let memory = guest.get_memory(&store, "memory").unwrap();
    let init = guest.get_typed_func::<i32, i32>(&store, "inlet_init")?;
    ensure!(init.call(&mut store, state.len() as i32)? == 1);
    let malloc = guest.get_typed_func::<i32, i32>(&store, "malloc")?;
    let mut put = |bytes: &[u8]| -> Result<i32> {
        let ptr = malloc.call(&mut store, bytes.len() as i32)?;
        memory.write(&mut store, ptr as usize, bytes)?;
        Ok(ptr)
    };
    let args = (
        put(state)?,
        put(&to_vec(&Env::default())?)?,
        put(&to_vec(&event)?)?,
    );
    let inlet = guest.get_typed_func::<(i32, i32, i32), i32>(&store, "inlet")?;
    let start = cpu_ms();
    let ptr = inlet.call(&mut store, args)? as usize;
    GUEST_MS.set(GUEST_MS.get() + (cpu_ms() - start));
    let out = &memory.data(&store)[ptr..];
    let len = u32::from_le_bytes(out[..4].try_into()?) as usize;
    let (image, actions) = out[4..4 + len].split_at(state.len());
    state.copy_from_slice(image);
    Ok(from_slice(actions)?)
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
    time.tv_sec as f64 * 1000.0 + time.tv_nsec as f64 / 1e6
}

fn memory(label: &str) -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let values: Vec<_> = status
        .lines()
        .filter(|l| l.starts_with("VmRSS:") || l.starts_with("VmHWM:"))
        .collect();
    println!(
        "{label} {} guest CPU {:.2} ms",
        values.join(" "),
        GUEST_MS.get()
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let url = args.next().unwrap_or_else(|| "https://example.com/".into());
    let count: usize = args.next().unwrap_or_else(|| "1".into()).parse()?;
    ensure!((1..=32).contains(&count));
    let size: usize = args.next().unwrap_or_else(|| "512".into()).parse()?;
    ensure!((1..=1024).contains(&size));
    if args.next().as_deref() == Some("tls") {
        return tls::run(url, count, size * 1024).await;
    }
    let wasm = fs::read("target/wasm32-unknown-unknown/release/weir_http.wasm")?;
    let module = Module::new(&Engine::default(), &wasm[..])?;
    println!(
        "wasm={} session={} concurrency={count}",
        wasm.len(),
        size * 1024
    );
    memory("loaded")?;
    let mut pending = Vec::new();
    for _ in 0..count {
        let mut state = vec![0; size * 1024];
        let mut actions = poll(&module, &mut state, Event::Request(to_vec(&url)?))?;
        let Some(Action::Request { upstream, id, data }) = actions.pop() else {
            bail!("expected request")
        };
        ensure!(actions.is_empty() && upstream == "http");
        pending.push((state, id, data));
    }
    memory("suspended")?;
    let cpu = cpu_ms();
    let client = upstream::client()?;
    memory("client")?;
    let mut tasks = tokio::task::JoinSet::new();
    let start = Instant::now();
    for (state, id, data) in pending {
        let client = client.clone();
        tasks.spawn(async move {
            let result = upstream::exchange(&client, data).await;
            (state, id, result)
        });
    }
    let mut replies = Vec::new();
    while let Some(task) = tasks.join_next().await {
        replies.push(task?);
    }
    println!(
        "network batch {:?}, client + network CPU {:.2} ms",
        start.elapsed(),
        cpu_ms() - cpu
    );
    memory("received")?;
    for (mut state, id, result) in replies {
        let result = match result {
            Ok(data) => {
                println!("encoded reply={} bytes", data.len());
                UpstreamResponse::Data(data)
            }
            Err(error) => {
                eprintln!("{error:#}");
                UpstreamResponse::Error
            }
        };
        let actions = poll(&module, &mut state, Event::Response { id, result })?;
        let [Action::Respond(bytes), Action::End] = actions.as_slice() else {
            bail!("{actions:?}")
        };
        let (status, len): (u16, usize) = from_slice(bytes)?;
        println!("guest status={status} body={len}");
    }
    memory("finished")
}

#[test]
#[ignore = "build the release Wasm library first"]
fn buffered_response() -> Result<()> {
    let wasm = fs::read("target/wasm32-unknown-unknown/release/weir_http.wasm")?;
    let module = Module::new(&Engine::default(), &wasm[..])?;
    for size in [128, 192, 256, 512] {
        let mut state = vec![0; size * 1024];
        let actions = poll(
            &module,
            &mut state,
            Event::Request(to_vec(&"https://example.com/")?),
        )?;
        let [Action::Request { id, .. }] = actions.as_slice() else {
            bail!("missing request")
        };
        let reply = weir_http::Reply {
            status: 404,
            headers: vec![
                ("x-test".into(), vec![0x80].into()),
                ("x-test".into(), vec![42].into()),
            ],
            body: vec![0; 65536],
        };
        let result = poll(
            &module,
            &mut state,
            Event::Response {
                id: *id,
                result: UpstreamResponse::Data(to_vec(&reply)?),
            },
        );
        eprintln!("{size} KiB session: {result:?}");
        if size == 512 {
            assert_eq!(
                result?,
                [Action::Respond(to_vec(&(404, 65536))?), Action::End]
            );
        }
    }
    Ok(())
}
