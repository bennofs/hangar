use super::*;
use axum::Form;
use serde_json::{Value, json};
use siev_authlet::{Action, Event, UpstreamResponse, request};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{collections::HashMap, sync::RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn start(listener: TcpListener, routes: Router) -> String {
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    url
}

fn profile() -> Value {
    json!({"active":true, "sub":"alice", "aud":["siev"], "groups":["one","two"], "name":"Alice"})
}

fn login_env(value: Value) -> Env {
    let user = Arc::new(policy::User::new(value["sub"].as_str().unwrap().into()));
    user.update(Some(oauth::Claims {
        data: serde_cbor::to_vec(&value).unwrap().into(),
        until: oauth::now() + 300,
    }));
    Env {
        user: Some(user),
        configuration: None,
    }
}

fn claims(env: &Env) -> Result<Value> {
    let wire = serde_cbor::to_vec(env)?;
    let env: siev_authlet::Env = serde_cbor::from_slice(&wire)?;
    Ok(siev_authlet::from_slice(&env.user.unwrap().claims)?)
}

struct Provider {
    profile: RwLock<Value>,
    refreshes: AtomicUsize,
    invalid: AtomicBool,
    unavailable: AtomicBool,
}

fn code() -> Value {
    json!({"code":"test-code","code_verifier":"v".repeat(43)})
}

async fn fixture() -> Result<(Config, Arc<Provider>, tempfile::TempDir)> {
    let provider = Arc::new(Provider {
        profile: RwLock::new(profile()),
        refreshes: AtomicUsize::new(0),
        invalid: AtomicBool::new(false),
        unavailable: AtomicBool::new(false),
    });
    let server = Router::new()
        .route(
            "/token",
            post(
                |State(state): State<Arc<Provider>>,
                 headers: HeaderMap,
                 Form(form): Form<HashMap<String, String>>| async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Basic dGVzdDpzZWNyZXQ=");
                    let n = match form["grant_type"].as_str() {
                        "authorization_code" => {
                            assert_eq!(form["code"], "test-code");
                            assert_eq!(form["code_verifier"], "v".repeat(43));
                            assert_eq!(form["redirect_uri"], "http://localhost/cb");
                            state.refreshes.load(Ordering::SeqCst)
                        }
                        "refresh_token" => {
                            let old = state.refreshes.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(form["refresh_token"], format!("upstream-secret-{old}"));
                            if state.invalid.load(Ordering::SeqCst) {
                                return (
                                    Status::BAD_REQUEST,
                                    Json(json!({"error":"invalid_grant"})),
                                )
                                    .into_response();
                            }
                            old + 1
                        }
                        _ => panic!("unexpected grant"),
                    };
                    Json(
                        json!({"access_token":format!("upstream-access-{n}"),"token_type":"Bearer",
                "refresh_token":format!("upstream-secret-{n}")}),
                    )
                    .into_response()
                },
            ),
        )
        .route(
            "/introspect",
            post(
                |State(state): State<Arc<Provider>>,
                 headers: HeaderMap,
                 Form(form): Form<HashMap<String, String>>| async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Basic dGVzdDpzZWNyZXQ=");
                    assert_eq!(form["token_type_hint"], "access_token");
                    assert!(form["token"].starts_with("upstream-access-"));
                    if state.unavailable.load(Ordering::SeqCst) {
                        return Status::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(state.profile.read().unwrap().clone()).into_response()
                },
            ),
        )
        .with_state(provider.clone());
    let url = start(TcpListener::bind("127.0.0.1:0").await?, server).await;
    let dir = tempfile::tempdir()?;
    let key = dir.path().join("key");
    fs::write(&key, rand::random::<[u8; 32]>())?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let config = serde_json::from_value(json!({
        "listen":"127.0.0.1:0","pasiv":dir.path().join("pasiv.sock"),"authlet":"unused",
        "database":dir.path().join("siev.db"), "key_file":key, "claims_ttl_seconds":60,
        "access_ttl_seconds":300, "refresh_ttl_seconds":3600,
        "session_size":65536,"max_instances":8,
        "oauth":{"introspection_url":format!("{url}/introspect"),"token_url":format!("{url}/token"),"redirect_uri":"http://localhost/cb","client_id":"test","client_secret":"secret","audience":"siev"}
    }))?;
    Ok((config, provider, dir))
}

#[tokio::test]
async fn bearer_validation_and_refresh() -> Result<()> {
    let (config, provider, _dir) = fixture().await?;
    let client = client()?;
    for invalid in [
        json!({"active":false}),
        json!({"active":true,"sub":"alice","aud":"other"}),
        json!({"active":true,"aud":"siev"}),
        json!({"active":true,"sub":"alice","aud":"siev","exp":1}),
    ] {
        *provider.profile.write().unwrap() = invalid;
        assert!(matches!(
            config
                .oauth
                .introspect(
                    &client,
                    &oauth::Pending::new("upstream-access-0".into(), None),
                    60
                )
                .await,
            Err(Status::UNAUTHORIZED)
        ));
    }
    *provider.profile.write().unwrap() = profile();
    let (sub, credentials) = config
        .oauth
        .login(&client, serde_json::from_value(code())?, 60)
        .await
        .unwrap();
    let mut store = Store::open(&config)?;
    let user = store.user(sub);
    let pair = Pair::new(&config);
    store.login(&user, credentials, &pair)?;
    let wire = fs::read(&config.database)?;
    for secret in [
        "upstream-secret-0",
        &pair.access_token,
        &pair.refresh_token,
        "groups",
    ] {
        assert!(!wire.windows(secret.len()).any(|s| s == secret.as_bytes()));
    }
    drop(store);
    let mut store = Store::open(&config)?;
    let rotated = Pair::new(&config);
    assert!(store.rotate(digest(&pair.refresh_token), &rotated)?);
    assert!(
        store
            .refresh_user(digest(&rotated.refresh_token))?
            .is_some()
    );
    assert!(!store.rotate(digest(&pair.refresh_token), &rotated)?);
    assert!(
        store
            .refresh_user(digest(&rotated.refresh_token))?
            .is_none()
    );
    drop(store);
    fs::write(&config.key_file, rand::random::<[u8; 32]>())?;
    assert!(Store::open(&config).is_err());
    Ok(())
}

#[test]
fn configuration_is_a_local_cbor_value() -> Result<()> {
    use siev_authlet::Value::{Bytes, Integer, Map, Null};
    let configuration = Map([(Integer(7), Bytes(vec![0, 255]))].into());
    let registration = RegisterAuthlet {
        wasm: vec![],
        upstreams: vec![],
        session_size: 1,
        configuration: configuration.clone(),
    };
    let decoded: RegisterAuthlet = serde_cbor::from_slice(&serde_cbor::to_vec(&registration)?)?;
    let env = Env {
        user: None,
        configuration: Some(decoded.configuration),
    };
    let guest = |env: &Env| -> Result<siev_authlet::Env> {
        Ok(serde_cbor::from_slice(&serde_cbor::to_vec(env)?)?)
    };
    assert_eq!(guest(&env)?.configuration, configuration);
    assert_eq!(
        guest(&Env::delegated([&env].into_iter()))?.configuration,
        Null
    );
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
    let (config, provider, _dir) = fixture().await?;
    let app = Server::open(config, policy::compile(&example("namespace")?)?).await?;
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let listener = UnixListener::bind(&app.config.pasiv)?;
    let login = app
        .client
        .post(format!("{url}/session"))
        .json(&code())
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(login.headers()[header::CACHE_CONTROL], "no-store");
    let pair = login.json::<Value>().await?;
    assert!(!pair.to_string().contains("upstream-"));
    let refresh_token = pair["refresh_token"].as_str().unwrap();
    assert!(app.authenticate(refresh_token).await.is_err());
    let renewed = app
        .client
        .post(format!("{url}/refresh"))
        .bearer_auth(refresh_token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_ne!(renewed["refresh_token"], pair["refresh_token"]);
    assert!(
        app.authenticate(pair["access_token"].as_str().unwrap())
            .await
            .is_err()
    );
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 0);
    let root = renewed["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        app.client
            .get(format!("{url}/login"))
            .send()
            .await?
            .status(),
        Status::NOT_FOUND
    );
    assert_eq!(
        app.client
            .get(format!("{url}/stream"))
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    assert_eq!(
        app.client
            .post(format!("{url}/call"))
            .bearer_auth("bogus")
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    let register = |name: &str, upstreams: Vec<String>, session_size| {
        app.client
            .post(format!("{url}/authlets"))
            .body(
                serde_cbor::to_vec(&RegisterAuthlet {
                    wasm: example(name).unwrap(),
                    configuration: siev_authlet::Value::Null,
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
    let proxy = app.authenticate(&child).await.unwrap().instance;
    assert_eq!(claims(&proxy.env)?, profile());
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
    let combined =
        token(register("combine", vec![count.clone(), root.clone()], 65536).await?).await?;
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
    assert_eq!(
        app.client
            .delete(format!("{url}/session"))
            .bearer_auth(renewed["refresh_token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        Status::NO_CONTENT
    );
    assert_eq!(
        app.client
            .post(format!("{url}/refresh"))
            .bearer_auth(renewed["refresh_token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    assert!(app.authenticate(&root).await.is_err());
    let access = app.authenticate(&count).await.unwrap();
    assert_eq!(
        app.client
            .delete(format!("{url}/authlets"))
            .bearer_auth(&count)
            .send()
            .await?
            .status(),
        Status::NO_CONTENT
    );
    timeout(Duration::from_secs(1), access.lifetime.ended()).await?;
    assert!(app.authenticate(&count).await.is_err());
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
    assert!(app.authenticate(&child).await.is_ok());
    Ok(())
}

#[test]
fn identity_follows_every_root() {
    let alice = login_env(profile());
    let bob = login_env(json!({"sub":"bob"}));
    let renamed = login_env(json!({"sub":"alice","name":"Alicia"}));
    let same = Env::delegated([&alice, &renamed].into_iter());
    assert!(Arc::ptr_eq(
        same.user.as_ref().unwrap(),
        alice.user.as_ref().unwrap()
    ));
    let mixed = Env::delegated([&same, &bob].into_iter());
    assert!(mixed.user.is_none());
    assert!(Env::delegated([&alice, &mixed].into_iter()).user.is_none());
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
async fn grow_one_byte_session_to_maximum() -> Result<()> {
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
    instance.runtime.grow(64 << 20);
    let actions = a
        .invoke(&instance.env, Event::Request(vec![44; LIMIT]))
        .await?;
    let [Action::Respond(data)] = &actions[..] else {
        panic!("missing response")
    };
    let (n, payload): (u8, &serde_bytes::Bytes) = serde_cbor::from_slice(data)?;
    assert_eq!(n, 3);
    assert_eq!(payload.len(), LIMIT);
    assert!(payload.iter().all(|byte| *byte == 44));
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn persisted_delegation() -> Result<()> {
    async fn issue(
        app: &App,
        name: &str,
        upstreams: Vec<String>,
        configuration: siev_authlet::Value,
        session_size: u32,
    ) -> Result<String> {
        let registration = RegisterAuthlet {
            wasm: example(name)?,
            configuration,
            upstreams,
            session_size,
        };
        let response = delegate(
            State(app.clone()),
            serde_cbor::to_vec(&registration)?.into(),
        )
        .await
        .unwrap()
        .into_response();
        let body = axum::body::to_bytes(response.into_body(), 1024).await?;
        Ok(serde_json::from_slice::<Value>(&body)?["token"]
            .as_str()
            .unwrap()
            .into())
    }
    let (config, provider, _dir) = fixture().await?;
    let module = policy::compile(&example("namespace")?)?;

    let app = Server::open(config.clone(), module.clone()).await?;
    let login = |app: App| async move {
        session(State(app), Json(serde_json::from_value(code()).unwrap()))
            .await
            .unwrap()
            .0
    };
    let pair = login(app.clone()).await;
    let root = pair.access_token;
    use siev_authlet::Value::{Null, Text};
    let count = issue(
        &app,
        "count",
        vec![root.clone()],
        Text("first".into()),
        65536,
    )
    .await?;
    let first = app.authenticate(&count).await.unwrap().instance;
    let original = app.store.lock().await.runtime(&example("count")?).unwrap();
    let mut pending = first.connect();
    let actions = pending
        .invoke(&first.env, Event::Request(vec![0xf6]))
        .await?;
    assert!(
        matches!(&actions[..], [Action::Request {data,..}] if data == &request("first","metrics"))
    );
    let second = issue(
        &app,
        "count",
        vec![root.clone()],
        Text("second".into()),
        262144,
    )
    .await?;
    let larger = app.store.lock().await.runtime(&example("count")?).unwrap();
    assert_eq!(larger.size(), 262144);
    assert!(Arc::ptr_eq(&original, &larger));
    let smaller = issue(&app, "count", vec![root.clone()], Null, 1).await?;
    assert!(Arc::ptr_eq(
        &larger,
        &app.store.lock().await.runtime(&example("count")?).unwrap()
    ));
    assert_eq!(
        pending
            .invoke(
                &first.env,
                Event::Response {
                    id: 0,
                    result: UpstreamResponse::Data(serde_cbor::to_vec(
                        &json!({"vms": 3, "padding": "x".repeat(80000)})
                    )?)
                }
            )
            .await?,
        [Action::Respond(vec![3]), Action::End]
    );
    drop((pending, first, original, larger));
    app.store.lock().await.revoke(digest(&smaller))?;
    let combined = issue(
        &app,
        "combine",
        vec![count.clone(), root.clone()],
        Null,
        65536,
    )
    .await?;
    assert_eq!(
        app.store.lock().await.revoke(digest(&count))?,
        Status::NO_CONTENT
    );
    drop(app);
    // Expire only the client's access token. Persisted grants are independent.
    rusqlite::Connection::open(&config.database)?
        .execute("UPDATE sessions SET access_exp=0", [])?;
    *provider.profile.write().unwrap() =
        json!({"active":true,"sub":"alice","aud":"siev","groups":["new"]});
    let app = Server::open(config.clone(), module.clone()).await?;
    let db = rusqlite::Connection::open(&config.database)?;
    assert_eq!(
        db.query_row(
            "SELECT count(*),max(session_size) FROM modules WHERE wasm=?",
            [example("count")?],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        )?,
        (1, 262144)
    );
    drop(db);
    let other = app.authenticate(&second).await.unwrap().instance;
    let actions = other
        .connect()
        .invoke(&other.env, Event::Request(vec![0xf6]))
        .await?;
    assert!(
        matches!(&actions[..], [Action::Request {data,..}] if data == &request("second","metrics"))
    );
    app.store.lock().await.revoke(digest(&second))?;
    assert!(app.authenticate(&count).await.is_err());
    assert!(app.authenticate(&root).await.is_err());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", pair.refresh_token).parse()?,
    );
    let renewed = refresh(State(app.clone()), headers).await.unwrap().0;
    assert!(app.authenticate(&renewed.access_token).await.is_ok());
    let access = app.authenticate(&combined).await.unwrap();
    assert_eq!(claims(&access.instance.env)?, profile());
    access.instance.env.user.as_ref().unwrap().update(None);
    let (a, b) = tokio::join!(app.authenticate(&combined), app.authenticate(&combined));
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(claims(&access.instance.env)?["groups"], json!(["new"]));
    assert_eq!(access.instance.upstreams[0].upstreams.len(), 1);
    assert!(access.instance.upstreams[1].upstreams.is_empty());
    let parent = &access.instance.upstreams[0];
    let actions = parent
        .connect()
        .invoke(&parent.env, Event::Request(vec![0xf6]))
        .await?;
    assert!(
        matches!(&actions[..], [Action::Request { data, .. }] if data == &request("first", "metrics"))
    );
    access.instance.env.user.as_ref().unwrap().update(None);
    provider.unavailable.store(true, Ordering::SeqCst);
    assert!(matches!(
        app.authenticate(&combined).await,
        Err(Status::BAD_GATEWAY)
    ));
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 2);
    drop(access);
    drop(app);
    let app = Server::open(config.clone(), module).await?;
    provider.unavailable.store(false, Ordering::SeqCst);
    let access = app.authenticate(&combined).await.unwrap();
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 2);
    access.instance.env.user.as_ref().unwrap().update(None);
    provider.invalid.store(true, Ordering::SeqCst);
    assert!(matches!(
        app.authenticate(&combined).await,
        Err(Status::UNAUTHORIZED)
    ));
    assert!(app.authenticate(&renewed.access_token).await.is_err());
    assert!(app.authenticate(&combined).await.is_err());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 3);
    provider.invalid.store(false, Ordering::SeqCst);
    login(app.clone()).await;
    assert!(app.authenticate(&combined).await.is_ok());
    assert_eq!(
        app.store.lock().await.revoke(digest(&combined))?,
        Status::NO_CONTENT
    );
    drop(app);
    let db = rusqlite::Connection::open(config.database)?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM modules", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM authlets", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and spikes/unison/build.sh output"]
async fn unison_probe() -> Result<()> {
    let dir = std::path::Path::new("target/unison");
    if !dir.exists() {
        eprintln!("Skipping Unison spike. Run spikes/unison/build.sh first.");
        return Ok(());
    }
    let raw = std::fs::read(dir.join("warp.wasm"))?;
    let error = policy::compile(&raw).expect_err("raw Warp imports must be rejected");
    assert!(error.to_string().contains("imports.count()"), "{error:#}");
    eprintln!("raw Warp rejected: {error:#}");

    let env = Env::default();
    for (name, expected) in [
        ("identity", [0, 42, 127, 128, 254, 255]),
        ("bump", [1, 43, 128, 129, 255, 0]),
        ("clamp", [0, 42, 127, 127, 127, 127]),
    ] {
        let wasm = std::fs::read(dir.join(format!("{name}.wasm")))?;
        let module = match policy::compile(&wasm) {
            Err(error) if name == "clamp" => {
                assert!(format!("{error:#}").contains("`gc` proposal"), "{error:#}");
                eprintln!("clamp rejected: {error:#}");
                continue;
            }
            result => result?,
        };
        let mut conn = policy::Instance::new(module, vec![], env.clone(), 0)
            .await?
            .connect();
        for (byte, result) in [0, 42, 127, 128, 254, 255].into_iter().zip(expected) {
            let actions = conn.invoke(&env, Event::Request(vec![byte])).await?;
            assert_eq!(actions, [Action::Respond(vec![result])], "{name}({byte})");
        }
        eprintln!("{name} passed");
    }
    Ok(())
}
