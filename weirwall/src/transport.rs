use crate::policy::{Instance, LIMIT};
use anyhow::{Result, ensure};
use serde::{Deserialize, de::IgnoredAny};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::Path,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use weirwall_weir::{Action, Event, MAX_EVENT, RequestId, UpstreamResponse as Response};

fn event_array_header(len: usize) -> usize {
    match len {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn event_fits(events: &[Event], bytes: usize, event: &Event) -> Result<Option<usize>> {
    let event_bytes = serde_cbor::to_vec(event)?.len();
    let total = bytes + event_bytes + event_array_header(events.len() + 1);
    Ok((total <= MAX_EVENT).then_some(bytes + event_bytes))
}

pub(crate) const IDLE: Duration = Duration::from_secs(30);

fn check(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= LIMIT);
    serde_cbor::from_slice::<IgnoredAny>(bytes)?;
    Ok(())
}

// Keep unconsumed input across select! cancellation and pipelined items.
#[derive(Default)]
struct Items(Vec<u8>);

impl Items {
    async fn next(&mut self, stream: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
        self.read_item(stream, false).await
    }

    async fn read_item(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
        first: bool,
    ) -> Result<Option<Vec<u8>>> {
        loop {
            let mut de = serde_cbor::Deserializer::from_slice(&self.0);
            match IgnoredAny::deserialize(&mut de) {
                Ok(_) => {
                    let end = de.byte_offset();
                    ensure!(end <= LIMIT);
                    let rest = self.0.split_off(end);
                    return Ok(Some(std::mem::replace(&mut self.0, rest)));
                }
                Err(e) if e.is_eof() && self.0.len() < LIMIT => (),
                Err(e) => return Err(e.into()),
            }
            let mut chunk = [0; 16384];
            let read = stream.read(&mut chunk);
            let n = if first {
                timeout(IDLE, read).await??
            } else {
                read.await?
            };
            if n == 0 {
                ensure!(self.0.is_empty(), "truncated CBOR item");
                return Ok(None);
            }
            self.0.extend_from_slice(&chunk[..n]);
        }
    }
}

fn denial(code: u16, message: String) -> Result<Response> {
    ensure!(
        (400..=599).contains(&code) && message.len() <= 4096,
        "invalid weir denial"
    );
    Ok(Response::Denied { code, message })
}

pub(crate) type Replies = mpsc::Sender<Reply>;
pub(crate) type Requests = mpsc::Receiver<Vec<u8>>;

type Reply = (RequestId, Response);

// A child may need to finish writing replies before it can read another
// request. Drain those replies in order while waiting for capacity. Bound
// the backlog so a cyclic producer cannot deadlock or grow memory forever.
async fn forward(
    requests: &mpsc::Sender<Vec<u8>>,
    data: Vec<u8>,
    replies: &mut mpsc::Receiver<Reply>,
    pending: &mut VecDeque<Reply>,
) -> Result<()> {
    loop {
        tokio::select! {
            biased;
            permit = requests.reserve() => {
                // A closed child already has a terminal event in flight.
                if let Ok(permit) = permit { permit.send(data); }
                return Ok(());
            }
            Some(reply) = replies.recv() => {
                ensure!(pending.len() < 2, "upstream reply backlog exceeded");
                pending.push_back(reply);
            }
        }
    }
}

async fn unix_socket(
    app: &crate::App,
    node: &Instance,
    socket: &Path,
    mut requests: Requests,
    replies: Replies,
    id: RequestId,
) -> Result<()> {
    let check_identity = || async {
        app.ensure_current(node)
            .await
            .map_err(|_| anyhow::anyhow!("identity unavailable"))
    };
    check_identity().await?;
    let (mut reader, mut writer) = UnixStream::connect(socket).await?.into_split();
    let send = async {
        while let Some(bytes) = requests.recv().await {
            check_identity().await?;
            writer.write_all(&bytes).await?;
        }
        writer.shutdown().await?;
        anyhow::Ok(())
    };
    let receive = async {
        let mut items = Items::default();
        while let Some(bytes) = items.next(&mut reader).await? {
            check_identity().await?;
            replies.send((id, Response::Data(bytes))).await?;
        }
        anyhow::Ok(())
    };
    tokio::pin!(receive);
    tokio::select! {
        result = send => { result?; receive.await }
        result = &mut receive => result,
    }
}

#[derive(serde::Serialize)]
struct LogRecord<'a> {
    timestamp: u64,
    #[serde(with = "serde_bytes")]
    weir_id: &'a [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<&'a str>,
    record: &'a weirwall_weir::Value,
}

#[derive(Clone)]
struct Operation {
    // Always the caller's token hash, even when running an upstream.
    weir_id: [u8; 32],
    app: crate::App,
    path: Vec<String>,
    callers: Vec<i64>,
    primary: bool,
    // Shared across the entire delegation tree, including sequential calls.
    remaining: Arc<AtomicUsize>,
}

impl Operation {
    fn new(app: crate::App, weir_id: [u8; 32]) -> Self {
        Self {
            weir_id,
            app,
            path: Vec::new(),
            callers: Vec::new(),
            primary: true,
            remaining: Arc::new(AtomicUsize::new(128)),
        }
    }

    // A single call can finish on the first Respond. Commit the entire log
    // batch before exposing any response or starting any upstream work.
    async fn commit_logs(&self, node: &Instance, actions: Vec<Action>) -> Result<Vec<Action>> {
        let weir_id = self.weir_id;
        let user = node.env.user.clone();
        let state_id = node.env.shared.id;
        let (actions, user, compressed) = tokio::task::spawn_blocking(move || {
            let timestamp = crate::store::now_ms();
            let mut bytes = Vec::new();
            for action in &actions {
                match action {
                    Action::End | Action::Deny { .. } => break,
                    Action::Log(record) => {
                        serde_cbor::to_writer(
                            &mut bytes,
                            &LogRecord {
                                timestamp,
                                weir_id: &weir_id,
                                sub: user.as_ref().map(|u| u.sub.as_str()),
                                record,
                            },
                        )?;
                        ensure!(
                            bytes.len() <= 2 * weirwall_weir::MAX_ACTIONS,
                            "log batch too large"
                        );
                    }
                    _ => {}
                }
            }
            anyhow::Ok((actions, user, zstd::bulk::compress(&bytes, 3)?))
        })
        .await??;
        self.app
            .database(move |store| store.append_logs(state_id, user.as_deref(), compressed))
            .await
            .map_err(|_| anyhow::anyhow!("log write failed"))?;
        Ok(actions)
    }

    fn open(
        &self,
        node: &Instance,
        upstream: &str,
        id: RequestId,
        tx: Replies,
        children: &mut JoinSet<()>,
        first: bool,
    ) -> Result<mpsc::Sender<Vec<u8>>> {
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| anyhow::anyhow!("operation budget exceeded"))?;
        let parent = node
            .upstreams
            .get(upstream)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream"))?
            .clone();
        let (sender, receiver) = mpsc::channel(2);
        let mut op = self.clone();
        op.primary &= first;
        op.path.push(upstream.to_owned());
        op.callers.push(node.env.shared.id);
        children.spawn(async move {
            let result = op.run(parent, receiver, tx.clone(), id).await;
            let _ = tx.send((id, result.unwrap_or(Response::Error))).await;
        });
        Ok(sender)
    }

    // Each active ID owns a child connection. Dropping this task aborts its
    // JoinSet, recursively closing every upstream on end, timeout or failure.
    fn run(
        self,
        node: Arc<Instance>,
        mut requests: Requests,
        replies: Replies,
        id: RequestId,
    ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send>> {
        Box::pin(async move {
            // Admission already covers a single chain of forwarded calls.
            // Charge parallel fan-out separately so it cannot block a
            // delegator's own route through the same upstream.
            let _slot = (!self.primary)
                .then(|| node.branch.upstream())
                .transpose()?;
            if matches!(&*node.runtime, crate::policy::Runtime::Connect) {
                let subject = node.env.user.clone().map(|user| (self.app, user));
                return crate::connect::run(requests, replies, id, subject).await;
            }
            if let crate::policy::Runtime::UnixSocket(path) = &*node.runtime {
                unix_socket(&self.app, &node, path, requests, replies, id).await?;
                return Ok(Response::End);
            }
            let mut connection = node.connection(&self.callers);
            let (tx, mut rx) = mpsc::channel(2);
            let mut children = JoinSet::new();
            let mut streams = HashMap::<RequestId, (String, _)>::new();
            let mut pending = VecDeque::new();
            let mut open = true;
            let mut updated = None;
            let mut forked = None;
            loop {
                let event = if let Some(result) = forked.take() {
                    Event::Forked(result)
                } else if let Some(result) = updated.take() {
                    Event::Updated(result)
                } else if let Some((id, result)) = pending.pop_front() {
                    if !matches!(result, Response::Data(_)) {
                        streams.remove(&id);
                    }
                    Event::Response { id, result }
                } else {
                    tokio::select! {
                        request = requests.recv(), if open => match request {
                            Some(bytes) => Event::Request(bytes),
                            None => { open = false; continue }
                        },
                        Some((id, result)) = rx.recv(), if !streams.is_empty() => {
                            if !matches!(result, Response::Data(_)) { streams.remove(&id); }
                            Event::Response { id, result }
                        }
                        Some(result) = children.join_next(), if !children.is_empty() => {
                            result?;
                            continue
                        }
                        else => return Ok(Response::End),
                    }
                };
                let mut events = vec![event];
                let mut event_bytes = serde_cbor::to_vec(&events[0])?.len();
                ensure!(event_bytes + event_array_header(1) <= MAX_EVENT);
                loop {
                    let next = if let Some((id, result)) = pending.pop_front() {
                        Some(Event::Response { id, result })
                    } else {
                        match rx.try_recv() {
                            Ok((id, result)) => Some(Event::Response { id, result }),
                            Err(_) => None,
                        }
                    };
                    let Some(next) = next else { break };
                    if let Some(bytes) = event_fits(&events, event_bytes, &next)? {
                        event_bytes = bytes;
                        if let Event::Response { id, result } = &next
                            && !matches!(result, Response::Data(_))
                        {
                            streams.remove(id);
                        }
                        events.push(next);
                    } else {
                        if let Event::Response { id, result } = next {
                            pending.push_front((id, result));
                        }
                        break;
                    }
                }
                self.app
                    .ensure_current(&node)
                    .await
                    .map_err(|_| anyhow::anyhow!("identity unavailable"))?;
                let mut actions = connection.invoke(&node.env, events).await?;
                if actions
                    .iter()
                    .take_while(|a| !matches!(a, Action::End | Action::Deny { .. }))
                    .any(|a| matches!(a, Action::Log(_)))
                {
                    actions = match self.commit_logs(&node, actions).await {
                        Ok(actions) => actions,
                        Err(_) => return denial(500, "log write failed".into()),
                    };
                }
                for action in actions {
                    match action {
                        Action::Log(_) => continue,
                        Action::Fork { state } => {
                            ensure!(forked.is_none(), "multiple forks in one invocation");
                            let source = node.clone();
                            let app = self.app.clone();
                            let caller = self.weir_id;
                            let path = self.path.clone();
                            forked = Some(
                                self.app
                                    .database(move |store| {
                                        store.fork(caller, &path, &source, state, &app.config)
                                    })
                                    .await
                                    .unwrap_or_else(|_| {
                                        Err(weirwall_weir::Denial::new(500, "fork failed"))
                                    }),
                            );
                        }
                        Action::Update { revision, value } => {
                            ensure!(updated.is_none(), "multiple updates in one invocation");
                            let instance = node.clone();
                            let result = self
                                .app
                                .database(move |store| {
                                    store.update_state(&instance.env, revision, value)
                                })
                                .await
                                .map_err(|_| anyhow::anyhow!("state update failed"))?;
                            updated = Some(result);
                        }
                        Action::End => return Ok(Response::End),
                        Action::Deny { code, message } => return denial(code, message),
                        Action::Respond(bytes) => {
                            check(&bytes)?;
                            replies.send((id, Response::Data(bytes))).await?;
                        }
                        Action::Request { upstream, id, data } => {
                            check(&data)?;
                            let first = streams.is_empty();
                            let stream = match streams.entry(id) {
                                std::collections::hash_map::Entry::Occupied(e) => {
                                    ensure!(
                                        upstream == e.get().0,
                                        "ID bound to different upstream"
                                    );
                                    e.into_mut()
                                }
                                std::collections::hash_map::Entry::Vacant(e) => {
                                    let sender = self.open(
                                        &node,
                                        &upstream,
                                        id,
                                        tx.clone(),
                                        &mut children,
                                        first,
                                    )?;
                                    e.insert((upstream, sender))
                                }
                            };
                            forward(&stream.1, data, &mut rx, &mut pending).await?;
                        }
                    }
                }
            }
        })
    }
}

pub async fn single(
    app: crate::App,
    node: Arc<Instance>,
    weir_id: [u8; 32],
    bytes: Vec<u8>,
) -> Result<Response> {
    check(&bytes)?;
    let (tx, requests) = mpsc::channel(1);
    tx.send(bytes).await?;
    drop(tx);
    let (replies, mut rx) = mpsc::channel(1);
    let run = Operation::new(app, weir_id).run(node, requests, replies, 0);
    tokio::select! {
        // A weir may emit data and terminate in the same invocation.
        result = run => {
            let end = result?;
            Ok(rx.try_recv().map(|(_, data)| data).unwrap_or(end))
        }
        Some((_, data)) = rx.recv() => Ok(data),
    }
}

pub async fn tunnel(
    client: impl AsyncRead + AsyncWrite + Unpin,
    app: crate::App,
    node: Arc<Instance>,
    weir_id: [u8; 32],
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(client);
    let (tx, requests) = mpsc::channel(2);
    let (replies, mut rx) = mpsc::channel::<(RequestId, Response)>(2);
    let mut items = Items::default();
    let Some(first) = items.read_item(&mut reader, true).await? else {
        return Ok(());
    };
    tx.send(first).await?;
    let read = async move {
        while let Some(data) = items.next(&mut reader).await? {
            tx.send(data).await?;
        }
        anyhow::Ok(())
    };
    let write = async {
        while let Some((_, Response::Data(bytes))) = rx.recv().await {
            writer.write_all(&bytes).await?;
        }
        anyhow::Ok(())
    };
    let run = Operation::new(app, weir_id).run(node, requests, replies, 0);
    let drive = async {
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => result,
            result = read => { result?; run.await }
        }
    };
    let (end, ()) = tokio::try_join!(drive, write)?;
    if let Response::Denied { code, message } = end {
        #[derive(serde::Serialize)]
        struct StreamError {
            code: u16,
            error: String,
        }
        let item = StreamError {
            code,
            error: message,
        };
        writer.write_all(&serde_cbor::to_vec(&item)?).await?;
    }
    Ok(())
}

// The server closes after one operation. Don't wait for the client to
// close first. A client half-close still permits reading the response.
pub async fn relay(
    client: impl AsyncRead + AsyncWrite + Unpin,
    server: impl AsyncRead + AsyncWrite + Unpin,
) -> Result<()> {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    let response = tokio::io::copy(&mut sr, &mut cw);
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => { result?; }
        result = tokio::io::copy(&mut cr,&mut sw) => {
            result?;
            sw.shutdown().await?;
            response.await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denial_limits() {
        assert!(denial(399, "private".into()).is_err());
        assert!(denial(400, "é".repeat(2048)).is_ok());
        assert!(denial(599, "error".into()).is_ok());
        assert!(denial(600, "private".into()).is_err());
        assert!(denial(403, "é".repeat(2049)).is_err());
    }

    #[tokio::test]
    async fn backpressure_drains_replies_and_bounds_cycles() -> Result<()> {
        let (tx, mut requests) = mpsc::channel(1);
        let (replies, mut rx) = mpsc::channel(1);
        let mut pending = VecDeque::new();
        tx.send(vec![1]).await?;
        let child = async {
            replies.send((1, Response::Data(vec![3]))).await?;
            replies.send((1, Response::End)).await?;
            assert_eq!(requests.recv().await, Some(vec![1]));
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(1), async {
            tokio::try_join!(child, forward(&tx, vec![2], &mut rx, &mut pending))
        })
        .await??;
        assert_eq!(pending.pop_front(), Some((1, Response::Data(vec![3]))));
        assert_eq!(rx.recv().await, Some((1, Response::End)));
        // A producer that never reads cannot leave the tree stuck.
        let producer = async {
            for _ in 0..3 {
                replies.send((2, Response::Data(vec![4]))).await.unwrap();
            }
        };
        let (_, result) = timeout(Duration::from_secs(1), async {
            tokio::join!(producer, forward(&tx, vec![5], &mut rx, &mut pending))
        })
        .await?;
        assert!(result.is_err());
        assert_eq!(requests.recv().await, Some(vec![2]));
        Ok(())
    }

    #[tokio::test]
    async fn item_boundary() {
        let data = b"\x82\x01\x02\x63Eof";
        assert!(check(data).is_err());
        assert!(check(&data[..2]).is_err());
        let mut reader = data.as_slice();
        let mut items = Items::default();
        assert_eq!(items.next(&mut reader).await.unwrap().unwrap(), &data[..3]);
        assert_eq!(items.next(&mut reader).await.unwrap().unwrap(), &data[3..]);
        assert!(items.next(&mut reader).await.unwrap().is_none());
        assert!(items.next(&mut &data[..2]).await.is_err());
    }

    #[test]
    fn event_batches_respect_the_serialized_limit() {
        let first = Event::Request(vec![1]);
        let mut events = vec![first];
        let first_bytes = serde_cbor::to_vec(&events[0]).unwrap().len();
        let second = Event::Response {
            id: 1,
            result: Response::Data(vec![2]),
        };
        let bytes = event_fits(&events, first_bytes, &second).unwrap().unwrap();
        events.push(second);
        assert!(bytes + event_array_header(events.len()) <= MAX_EVENT);
        assert_eq!(
            serde_cbor::to_vec(&events).unwrap().len(),
            bytes + event_array_header(2)
        );

        let oversized = Event::Request(vec![0; MAX_EVENT]);
        assert!(event_fits(&events, bytes, &oversized).unwrap().is_none());
    }
}
