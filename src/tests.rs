use super::*;
use axum::Form;
use serde_json::{Value, json};
use siev_authlet::{Action, Event, UpstreamResponse, request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn start(listener: TcpListener, routes: Router) -> String {
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    url
}

fn profile() -> Value {
    json!({"sub":"alice", "email_verified":true, "name":"Alice", "address":{"country":"DE"},
           "groups":["one","two"], "updated_at":1234, "nickname":null})
}

fn login_env(value: Value) -> Env {
    serde_json::from_value::<oauth::UserInfo>(value)
        .unwrap()
        .into_env()
        .unwrap()
}

async fn fixture(root: Module) -> Result<(App, String, tempfile::TempDir)> {
    let provider = Router::new()
        .route(
            "/token",
            post(|Form(fields): Form<HashMap<String, String>>| async move {
                assert_eq!(fields["code"], "test-code");
                assert_eq!(fields["code_verifier"].len(), 43);
                Json(json!({"access_token":"provider-token"}))
            }),
        )
        .route(
            "/userinfo",
            get(|headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer provider-token");
                Json(profile())
            }),
        );
    let provider = start(TcpListener::bind("127.0.0.1:0").await?, provider).await;
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let config = serde_json::from_value(json!({
        "listen":addr,"pasiv":dir.path().join("pasiv.sock"),"authlet":"unused",
        "session_size":65536,"ttl_seconds":300,"max_instances":8,
        "oauth":{"authorize_url":format!("{provider}/authorize"),"token_url":format!("{provider}/token"),
            "userinfo_url":format!("{provider}/userinfo"),"client_id":"test","client_secret":"secret",
            "scope":"openid","redirect_uri":format!("http://{addr}/callback")}
    }))?;
    let app = Arc::new(Server {
        config,
        root,
        sessions: Mutex::default(),
        pending: Mutex::default(),
        client: client()?,
        builds: Arc::new(Semaphore::new(2)),
    });
    let url = start(listener, router(app.clone())).await;
    Ok((app, url, dir))
}

async fn login(app: &App, url: &str) -> Result<(String, String)> {
    let response = app.client.get(format!("{url}/login")).send().await?;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let redirect = reqwest::Url::parse(response.headers()[header::LOCATION].to_str()?)?;
    let fields: HashMap<_, _> = redirect.query_pairs().collect();
    let pending = app.pending.lock().unwrap();
    let login = &pending[fields["state"].as_ref()];
    assert_eq!(
        fields["code_challenge"],
        URL_SAFE_NO_PAD.encode(digest(&login.verifier))
    );
    Ok((
        format!("{url}/callback?state={}&code=test-code", fields["state"]),
        cookie.into(),
    ))
}

#[tokio::test]
async fn unauthenticated_requests_fail_closed() -> Result<()> {
    let (app, url, _dir) = fixture(Arc::default()).await?;
    {
        let response = app
            .client
            .post(format!("{url}/call"))
            .bearer_auth("bogus")
            .send()
            .await?;
        assert_eq!(response.status(), Status::UNAUTHORIZED);
    }
    assert_eq!(
        app.client
            .get(format!("{url}/stream"))
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    let (callback, _) = login(&app, &url).await?;
    assert_eq!(
        app.client
            .get(callback)
            .header(header::COOKIE, "siev=wrong")
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    assert!(app.sessions.lock().unwrap().is_empty());
    Ok(())
}

#[test]
fn rejects_native_code_and_start_functions() {
    assert!(policy::compile(b"\x7fELF").is_err());
    assert!(
        policy::compile(b"\0asm\x01\0\0\0\x08\x01\0")
            .unwrap_err()
            .to_string()
            .contains("start functions")
    );
}

fn example(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(format!(
        "{}/wasm32-unknown-unknown/release/examples/{name}.wasm",
        env::var("CARGO_TARGET_DIR").unwrap_or("target".into())
    ))?)
}

async fn token(response: reqwest::Response) -> Result<String> {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    Ok(response.error_for_status()?.json::<Value>().await?["token"]
        .as_str()
        .unwrap()
        .into())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn delegation() -> Result<()> {
    let (app, url, _dir) = fixture(policy::compile(&example("namespace")?)?).await?;
    let listener = UnixListener::bind(&app.config.pasiv)?;
    let (callback, cookie) = login(&app, &url).await?;
    let sign_in = || {
        app.client
            .get(&callback)
            .header(header::COOKIE, &cookie)
            .send()
    };
    let root = token(sign_in().await?).await?;
    assert_eq!(sign_in().await?.status(), Status::UNAUTHORIZED);
    let register = |name: &str, upstreams: Vec<String>, session_size| {
        app.client
            .post(format!("{url}/authlets"))
            .body(
                serde_cbor::to_vec(&RegisterAuthlet {
                    wasm: example(name).unwrap(),
                    upstreams,
                    session_size,
                })
                .unwrap(),
            )
            .send()
    };
    assert_eq!(
        register("proxy", vec![], 65536).await?.status(),
        Status::BAD_REQUEST
    );
    assert_eq!(
        register("proxy", vec![root.clone(), "bogus".into()], 65536)
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    assert_eq!(
        register("proxy", vec![root.clone()], policy::MAX_SESSION as u32 + 1)
            .await?
            .status(),
        Status::BAD_REQUEST
    );
    let count = token(register("count", vec![root.clone()], 65536).await?).await?;
    let child = token(register("proxy", vec![count.clone()], 5 << 20).await?).await?;
    // A maximum-size CBOR byte string must survive both directions of the guest ABI.
    let mut large = vec![0x5a, 0x00, 0x3f, 0xff, 0xfb];
    large.resize(LIMIT, 42);
    let proxy = app.sessions.lock().unwrap()[&digest(&child)]
        .instance
        .clone();
    let user = proxy.env.user.as_ref().unwrap();
    assert_eq!(user.sub, "alice");
    assert_eq!(serde_cbor::from_slice::<Value>(&user.claims)?, profile());
    let actions = proxy
        .connect()
        .invoke(&proxy.env, Event::Request(large.clone()))
        .await?;
    ensure!(
        matches!(&actions[..], [Action::Request { upstream: 0, id: 0, data }] if *data == large)
    );
    let invalid = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(&child)
        .body(vec![1, 2])
        .send()
        .await?;
    assert_eq!(invalid.status(), Status::FORBIDDEN);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let expected = request("user-alice", "metrics");
        let mut bytes = vec![0; expected.len()];
        socket.read_exact(&mut bytes).await?;
        assert_eq!(
            serde_cbor::from_slice::<Value>(&bytes)?,
            serde_cbor::from_slice::<Value>(&expected)?
        );
        socket
            .write_all(&serde_cbor::to_vec(&json!({"vms":7,"pods":1}))?)
            .await?;
        let (mut socket, _) = listener.accept().await?;
        let mut expected = request("user-alice", "attach");
        expected.extend_from_slice(b"\x63Eof");
        let mut bytes = vec![0; expected.len()];
        socket.read_exact(&mut bytes).await?;
        let (head, tail) = bytes.split_at(bytes.len() - 4);
        assert_eq!(tail, b"\x63Eof");
        assert_eq!(
            serde_cbor::from_slice::<Value>(head)?,
            json!({"version":1,"namespace":"user-alice","op":"attach"})
        );
        socket.write_all(b"\x01\x02").await?;
        drop(socket);
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await?;
            let mut item = vec![0; request("user-alice", "metrics").len()];
            socket.read_exact(&mut item).await?;
            let op = serde_cbor::from_slice::<Value>(&item)?;
            match op["op"].as_str() {
                Some("metrics") => {
                    socket
                        .write_all(&serde_cbor::to_vec(&json!({"vms":8}))?)
                        .await?
                }
                Some("inspect") => socket.write_all(&[9]).await?,
                _ => anyhow::bail!("unexpected operation"),
            }
        }
        anyhow::Ok(())
    });
    let result = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(&child)
        .body(request("foreign", "kill"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    assert_eq!(&result[..], &[7]);
    let earlier = Instant::now() + Duration::from_secs(90);
    app.sessions
        .lock()
        .unwrap()
        .get_mut(&digest(&count))
        .unwrap()
        .expires = earlier;
    let combined = token(register("combine", vec![count, root.clone()], 65536).await?).await?;
    assert_eq!(
        app.sessions.lock().unwrap()[&digest(&combined)].expires,
        earlier
    );
    let socket_path = _dir.path().join("bridge.sock");
    let socket = UnixListener::bind(&socket_path)?;
    let bridge = tokio::spawn(run_bridge(url.clone(), root.clone(), socket));
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await?;
    let mut bytes = request("foreign", "attach");
    bytes.extend_from_slice(b"\x63Eof");
    stream.write_all(&bytes).await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await??;
    assert_eq!(response, [1, 2]);
    let input = request("foreign", "inspect");
    let result = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(combined)
        .body(input.clone())
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    assert_eq!(
        &result[..],
        serde_cbor::to_vec(&("alice", input, vec![8], vec![9]))?
    );
    server.await??;
    bridge.abort();
    let mut sessions = app.sessions.lock().unwrap();
    assert_eq!(
        sessions[&digest(&child)].expires,
        sessions[&digest(&root)].expires
    );
    sessions.get_mut(&digest(&child)).unwrap().expires = Instant::now();
    drop(sessions);
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, format!("Bearer {child}").parse()?);
    assert!(app.authenticate(&headers).is_err());
    Ok(())
}

#[test]
fn userinfo_reaches_sdk_as_cbor() -> Result<()> {
    let wire = serde_cbor::to_vec(&login_env(profile()))?;
    let env: siev_authlet::Env = serde_cbor::from_slice(&wire)?;
    let user = env.user.unwrap();
    assert_eq!(user.sub, "alice");
    assert_eq!(
        siev_authlet::from_slice::<Value>(&user.claims)?,
        profile()
    );
    Ok(())
}

#[test]
fn identity_follows_every_root() {
    let alice = login_env(profile());
    let bob = login_env(json!({"sub":"bob"}));
    let renamed = login_env(json!({"sub":"alice","name":"Alicia"}));
    let same = Env::delegated([&alice, &renamed].into_iter());
    assert_eq!(same.user, alice.user);
    let mixed = Env::delegated([&same, &bob].into_iter());
    assert_eq!(mixed.user, None);
    assert_eq!(Env::delegated([&alice, &mixed].into_iter()).user, None);
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn interleaved_futures() -> Result<()> {
    let instance = Instance::new(
        policy::compile(&example("combine")?)?,
        vec![],
        login_env(profile()),
        65536,
    )
    .await?;
    let mut a = instance.connect();
    let mut b = instance.connect();
    let reply = |id, n| Event::Response {
        id,
        result: UpstreamResponse::Data(vec![n]),
    };
    for (session, n) in [(&mut a, 1), (&mut b, 2)] {
        assert_eq!(
            session
                .invoke(&instance.env, Event::Request(vec![n]))
                .await?,
            [
                Action::Request {
                    upstream: 0,
                    id: 0,
                    data: vec![n]
                },
                Action::Request {
                    upstream: 1,
                    id: 1,
                    data: vec![n]
                },
            ]
        );
        assert!(
            session
                .invoke(&instance.env, reply(1, n + 2))
                .await?
                .is_empty()
        );
    }
    // Exhaust a third session's heap. The next invocation must recover
    // from the trap without losing either pending task.
    assert!(
        instance
            .connect()
            .invoke(&instance.env, Event::Request(vec![0; 100000]))
            .await
            .is_err()
    );
    // The future was created with Alice's environment. Change the
    // environment only on B's final poll without changing either image.
    let anonymous = Env::default();
    for (session, n, env, subject) in [
        (&mut b, 2u8, &anonymous, None),
        (&mut a, 1, &instance.env, Some("alice")),
    ] {
        assert_eq!(
            session.invoke(env, reply(0, n + 4)).await?,
            [
                Action::Respond(serde_cbor::to_vec(&(
                    subject,
                    vec![n],
                    vec![n + 4],
                    vec![n + 2]
                ))?),
                Action::End,
            ]
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn one_byte_sessions() -> Result<()> {
    let instance = Instance::new(
        policy::compile(&example("sequence")?)?,
        vec![],
        Env::default(),
        1,
    )
    .await?;
    let mut a = instance.connect();
    let mut b = instance.connect();
    for (session, n) in [(&mut a, 1), (&mut b, 1)] {
        assert_eq!(
            session
                .invoke(&instance.env, Event::Request(vec![42]))
                .await?,
            [Action::Respond(vec![0x82, n, 0x41, 42])]
        );
    }
    assert_eq!(
        a.invoke(&instance.env, Event::Request(vec![43])).await?,
        [Action::Respond(vec![0x82, 2, 0x41, 43])]
    );
    Ok(())
}
