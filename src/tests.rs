use super::*;
use axum::Form;
use serde_json::{Value, json};
use siev_authlet::{Action, request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn start(listener: TcpListener, routes: Router) -> String {
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    url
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
                Json(json!({"sub":"alice"}))
            }),
        );
    let provider = start(TcpListener::bind("127.0.0.1:0").await?, provider).await;
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let config = serde_json::from_value(json!({
        "listen":addr,"pasiv":dir.path().join("pasiv.sock"),"authlet":"unused",
        "ttl_seconds":300,"max_instances":8,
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
    for route in ["authlets", "call"] {
        let response = app
            .client
            .post(format!("{url}/{route}"))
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
    // The namespace example requires a provider subject. Uploading the same
    // Wasm must not reproduce a root instance or inherit its identity.
    let denied = app
        .client
        .post(format!("{url}/authlets"))
        .bearer_auth(&root)
        .body(example("namespace")?)
        .send()
        .await?;
    assert_eq!(denied.status(), Status::FORBIDDEN);
    assert_eq!(app.sessions.lock().unwrap().len(), 1);
    let mut child = root.clone();
    for name in ["count", "proxy"] {
        child = token(
            app.client
                .post(format!("{url}/authlets"))
                .bearer_auth(child)
                .body(example(name)?)
                .send()
                .await?,
        )
        .await?;
    }
    // A maximum-size CBOR byte string must survive both directions of the guest ABI.
    let mut large = vec![0x5a, 0x00, 0x3f, 0xff, 0xfb];
    large.resize(LIMIT, 42);
    let proxy = app.sessions.lock().unwrap()[&digest(&child)]
        .instance
        .clone();
    let Action::Forward(bytes) = proxy.invoke(Event::Request(large.clone())).await? else {
        anyhow::bail!("proxy refused input")
    };
    assert_eq!(bytes.len(), large.len());
    ensure!(bytes == large);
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
    let socket_path = _dir.path().join("bridge.sock");
    let socket = UnixListener::bind(&socket_path)?;
    let bridge = tokio::spawn(run_bridge(url, root.clone(), socket));
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await?;
    let mut bytes = request("foreign", "attach");
    bytes.extend_from_slice(b"\x63Eof");
    stream.write_all(&bytes).await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await??;
    assert_eq!(response, [1, 2]);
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
