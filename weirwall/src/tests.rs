use super::*;
use axum::Form;
use weirwall_weir::{Action, Event, UpstreamResponse};
#[path = "../weir/examples/pasiv/mod.rs"]
mod pasiv;
use pasiv::request;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{collections::HashMap, sync::RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn start(listener: TcpListener, routes: Router) -> String {
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    url
}

#[test]
fn listen_config() -> Result<()> {
    let mut config = json!({"database": "db", "key_file": "key"});
    assert_eq!(
        serde_json::from_value::<Config>(config.clone())?.listen,
        None
    );
    let local: SocketAddr = "127.0.0.1:8080".parse()?;
    config["listen"] = json!(local);
    assert_eq!(
        serde_json::from_value::<Config>(config.clone())?.listen,
        Some(local)
    );
    config["listen"] = json!([local]);
    assert!(serde_json::from_value::<Config>(config).is_err());
    Ok(())
}

#[tokio::test]
async fn listen_requires_one_source() -> Result<()> {
    let local = "127.0.0.1:0".parse()?;
    assert!(listeners(None, vec![]).await.is_err());
    let activated = std::net::TcpListener::bind(local)?;
    assert!(listeners(Some(local), vec![activated]).await.is_err());
    let bound = listeners(Some(local), vec![]).await?;
    let address = bound[0].local_addr()?;
    let error = listeners(Some(address), vec![]).await.unwrap_err();
    assert!(error.to_string().contains(&address.to_string()));
    Ok(())
}

#[tokio::test]
async fn listeners_share_sessions() -> Result<()> {
    let (mut config, _provider, _dir) = fixture().await?;
    config.weirs.clear();
    config.oidc.as_mut().unwrap().weirs = [connect::NAME.to_owned()].into();
    config.listen = None;
    let activated = vec![
        std::net::TcpListener::bind("127.0.0.1:0")?,
        std::net::TcpListener::bind("[::1]:0")?,
    ];
    let listeners = listeners(config.listen, activated).await?;
    let ipv4 = listeners[0].local_addr()?;
    let ipv6 = listeners[1].local_addr()?;
    let app = Server::open(config).await?;
    let server = tokio::spawn(serve_listeners(listeners, router(app)));
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()?;
    let session: Value = client
        .post(format!("http://{ipv4}/session"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let response = client
        .get(format!("http://{ipv6}/session"))
        .bearer_auth(session["access_token"].as_str().unwrap())
        .send()
        .await?;
    assert_eq!(response.status(), Status::ACCEPTED);
    server.abort();
    Ok(())
}

fn profile() -> Value {
    json!({"sub":"alice", "groups":["one","two"], "name":"Alice"})
}

fn login_env(value: Value) -> Env {
    let user = Arc::new(policy::User::new(value["sub"].as_str().unwrap().into()));
    user.update(Some(oauth::Claims {
        data: serde_cbor::to_vec(&value).unwrap().into(),
        until: oauth::now() + 300,
    }));
    Env {
        user: Some(user),
        ..Env::default()
    }
}

fn claims(env: &Env) -> Result<Value> {
    let wire = serde_cbor::to_vec(env)?;
    let env: weirwall_weir::Env = serde_cbor::from_slice(&wire)?;
    Ok(weirwall_weir::from_slice(&env.user.unwrap().claims)?)
}

struct Provider {
    issuer: String,
    signing_key: ring::signature::EcdsaKeyPair,
    invalid_signature: AtomicBool,
    wrong_nonce: AtomicBool,
    profile: RwLock<Value>,
    refreshes: AtomicUsize,
    invalid: AtomicBool,
    unavailable: AtomicBool,
}

fn signing_key() -> ring::signature::EcdsaKeyPair {
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
    };
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap()
}

fn signed_token(provider: &Provider, verifier: &str) -> String {
    let nonce = if provider.wrong_nonce.load(Ordering::SeqCst) {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(digest(&format!("nonce:{verifier}")))
    };
    let claims = json!({"sub":"alice","aud":"test","iss":provider.issuer,"nonce":nonce,"iat":oauth::now(),"exp":oauth::now()+300});
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"test"}"#);
    let data = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let key = if provider.invalid_signature.load(Ordering::SeqCst) {
        &signing_key()
    } else {
        &provider.signing_key
    };
    let signature = key
        .sign(&ring::rand::SystemRandom::new(), data.as_bytes())
        .unwrap();
    format!("{data}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

async fn fixture() -> Result<(Config, Arc<Provider>, tempfile::TempDir)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let provider = Arc::new(Provider {
        issuer,
        signing_key: signing_key(),
        invalid_signature: AtomicBool::new(false),
        wrong_nonce: AtomicBool::new(false),
        profile: RwLock::new(profile()),
        refreshes: AtomicUsize::new(0),
        invalid: AtomicBool::new(false),
        unavailable: AtomicBool::new(false),
    });
    let server =
        Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(|State(state): State<Arc<Provider>>| async move {
                    let url = &state.issuer;
                    Json(json!({
                        "issuer": url,
                        "authorization_endpoint": format!("{url}/authorize"),
                        "token_endpoint": format!("{url}/token"),
                        "userinfo_endpoint": format!("{url}/userinfo"),
                        "jwks_uri": format!("{url}/keys")
                    }))
                }),
            )
            .route(
                "/keys",
                get(|State(state): State<Arc<Provider>>| async move {
                    use ring::signature::KeyPair;
                    let point = state.signing_key.public_key().as_ref();
                    Json(json!({"keys":[{"kid":"test","kty":"EC","crv":"P-256","alg":"ES256","use":"sig",
                        "x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..])}]}))
                }),
            )
            .route(
                "/token",
                post(
                    |State(state): State<Arc<Provider>>,
                     headers: HeaderMap,
                     Form(form): Form<HashMap<String, String>>| async move {
                        if let Some(auth) = headers.get(header::AUTHORIZATION) {
                            assert_eq!(auth, "Basic dGVzdDpzZWNyZXQ=");
                        } else {
                            assert_eq!(form["client_id"], "test");
                            assert!(!form.contains_key("client_secret"));
                        }
                        let n = match form["grant_type"].as_str() {
                            "authorization_code" => {
                                assert_eq!(form["code"],"test-code");
                                assert!(form["redirect_uri"].ends_with("/callback"));
                                assert_eq!(form["code_verifier"].len(),43);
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
                        Json(json!({
                            "id_token": form.get("code_verifier").map(|v| signed_token(&state,v)),
                            "access_token": format!("upstream-access-{n}"),
                            "token_type": "Bearer",
                            "refresh_token": format!("upstream-secret-{n}")
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/userinfo",
                get(
                    |State(state): State<Arc<Provider>>, headers: HeaderMap| async move {
                        assert!(
                            headers[header::AUTHORIZATION]
                                .to_str()
                                .unwrap()
                                .starts_with("Bearer upstream-access-")
                        );
                        if state.unavailable.load(Ordering::SeqCst) {
                            return Status::SERVICE_UNAVAILABLE.into_response();
                        }
                        Json(state.profile.read().unwrap().clone()).into_response()
                    },
                ),
            )
            .with_state(provider.clone());
    let url = start(listener, server).await;
    let dir = tempfile::tempdir()?;
    let key = dir.path().join("key");
    fs::write(&key, rand::random::<[u8; 32]>())?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let config = serde_json::from_value(json!({
        "listen":"127.0.0.1:0","public_url":"https://weirwall.test",
        "database":dir.path().join("weirwall.db"), "key_file":key, "claims_ttl_seconds":60,
        "access_ttl_seconds":300, "refresh_ttl_seconds":3600,
        "weirs":{
            "socket":{"wasm":"builtin:unixsocket","configuration":dir.path().join("pasiv.sock")},
            "pasiv":{"wasm":dir.path().join("namespace.wasm"),"memory_size":65536,"upstreams":{"pasiv":"socket"}}
        },
        "oidc":{"issuer":url,"weirs":["pasiv"],"client_id":"test","client_secret":"secret","scopes":["openid","offline_access"]}
    }))?;
    Ok((config, provider, dir))
}

fn pending(store: &mut Store, pair: &Pair) -> Result<[u8; 32]> {
    let link = digest("test-login");
    let state = digest("test-state");
    store.begin(pair, link)?;
    let access = digest(&pair.access_token);
    assert_eq!(
        store.identity(store::Credential::Access(access))?,
        Some(None)
    );
    assert!(store.refresh_user(digest(&pair.refresh_token))?.is_none());
    assert_eq!(store.advance(link, Some(state))?, Some(access));
    assert_eq!(store.advance(link, Some(state))?, None);
    assert_eq!(store.advance(state, None)?, Some(access));
    assert_eq!(store.advance(state, None)?, None);
    Ok(access)
}

#[tokio::test]
async fn cancelled_login_cannot_save_a_grant() -> Result<()> {
    let (mut config, _, _dir) = fixture().await?;
    let client = client()?;
    config.oidc = serde_json::from_value(json!({
        "issuer": config.oidc.as_ref().unwrap().issuer, "client_id": "test", "weirs":["pasiv"], "scopes": ["openid","offline_access"]
    }))?;
    let oidc = config.oidc.as_ref().unwrap().discover(&client).await?;
    let pair = Pair::new(&config);
    let mut store = Store::open(&config)?;
    let access = pending(&mut store, &pair)?;
    let (sub, credentials) = oidc
        .login(
            &client,
            "https://weirwall.test/callback",
            "test-code",
            &secret(""),
            60,
        )
        .await
        .unwrap();
    assert_eq!(store.logout(access)?, Status::NO_CONTENT);
    let user = store.user(sub);
    assert!(!store.login(&user, credentials, access)?);
    assert_eq!(store.identity(store::Credential::Access(access))?, None);
    let db = rusqlite::Connection::open(&config.database)?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM subjects", [], |r| r
            .get::<_, usize>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn bearer_validation_and_refresh() -> Result<()> {
    let (config, provider, _dir) = fixture().await?;
    let client = client()?;
    let oidc = config.oidc.as_ref().unwrap().discover(&client).await?;
    let verifier = secret("");
    let login = || {
        oidc.login(
            &client,
            "https://weirwall.test/callback",
            "test-code",
            &verifier,
            60,
        )
    };
    *provider.profile.write().unwrap() = json!({"sub":"bob"});
    assert!(matches!(login().await, Err(Status::UNAUTHORIZED)));
    *provider.profile.write().unwrap() = profile();
    for flag in [&provider.invalid_signature, &provider.wrong_nonce] {
        flag.store(true, Ordering::SeqCst);
        assert!(matches!(login().await, Err(Status::UNAUTHORIZED)));
        flag.store(false, Ordering::SeqCst);
    }
    let (sub, credentials) = login().await.unwrap();
    assert_eq!(sub, "alice");
    let mut store = Store::open(&config)?;
    let user = store.user(sub);
    let pair = Pair::new(&config);
    let access = pending(&mut store, &pair)?;
    assert!(store.login(&user, credentials, access)?);
    assert_eq!(
        store.identity(store::Credential::Access(access))?,
        Some(Some(store::Identity {
            sub: "alice".into(),
            is_static: false,
            weir: None
        }))
    );
    let wire = fs::read(&config.database)?;
    for secret in [
        "upstream-secret-0",
        "upstream-access-0",
        &pair.access_token,
        &pair.refresh_token,
        "groups",
    ] {
        assert!(!wire.windows(secret.len()).any(|s| s == secret.as_bytes()));
    }
    drop(store);
    let mut other = config.clone();
    other.oidc.as_mut().unwrap().issuer.push_str("/other");
    assert!(Store::open(&other).is_err());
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

#[tokio::test]
async fn scoped_session_keepalive_extends_access_without_rotation() -> Result<()> {
    let (mut config, _provider, _dir) = fixture().await?;
    config.access_ttl_seconds = 2;
    config.refresh_ttl_seconds = 5;
    let client = client()?;
    let oidc = config.oidc.as_ref().unwrap().discover(&client).await?;
    let (sub, credentials) = oidc
        .login(
            &client,
            "https://weirwall.test/callback",
            "test-code",
            &secret(""),
            60,
        )
        .await
        .unwrap();
    let mut store = Store::open(&config)?;
    let pair = Pair::new(&config);
    let access = pending(&mut store, &pair)?;
    let user = store.user(sub);
    assert!(store.login(&user, credentials, access)?);
    let scope = digest("scope-keepalive");
    assert_eq!(
        store.mint(store::Credential::Access(access), "pasiv", scope, &config)?,
        Ok(2)
    );
    assert_eq!(
        store.session_keepalive(access, &config)?,
        Err(Status::UNAUTHORIZED)
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(store.session_keepalive(scope, &config)?, Ok(2));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(store.identity(store::Credential::Access(scope))?.is_some());
    assert_eq!(
        store.session_keepalive(digest("unknown"), &config)?,
        Err(Status::UNAUTHORIZED)
    );
    Ok(())
}

#[test]
fn configuration_and_secrets_are_local_cbor_values() -> Result<()> {
    use weirwall_weir::Value::{Bytes, Integer, Map, Null};
    let configuration = Map([(Integer(7), Bytes(vec![0, 255]))].into());
    let secrets = Map([(Integer(1), weirwall_weir::Value::Text("private-key".into()))].into());
    let registration = RegisterWeir {
        keepalive_seconds: None,
        ttl_seconds: None,
        spec: WeirSpec {
            secrets: secrets.clone(),
            wasm: vec![].into(),
            upstreams: [("pasiv".into(), "token".into())].into(),
            memory_size: 1,
            configuration: configuration.clone(),
        },
    };
    let decoded: RegisterWeir = serde_cbor::from_slice(&serde_cbor::to_vec(&registration)?)?;
    assert_eq!(decoded.spec.upstreams, registration.spec.upstreams);
    let env = Env {
        user: None,
        configuration: Some(decoded.spec.configuration),
        secrets: Some(decoded.spec.secrets),
        ..Env::default()
    };
    let guest = |env: &Env| -> Result<weirwall_weir::Env> {
        Ok(serde_cbor::from_slice(&serde_cbor::to_vec(env)?)?)
    };
    let local = guest(&env)?;
    assert_eq!(local.configuration, configuration);
    assert_eq!(local.secrets, secrets);
    assert!(!format!("{local:?}").contains("private-key"));
    let child = guest(&Env::delegated([&env].into_iter()))?;
    assert_eq!(child.configuration, Null);
    assert_eq!(child.secrets, Null);
    let omitted: RegisterWeir = serde_cbor::from_slice(&serde_cbor::to_vec(&json!({
        "wasm": [], "upstreams": {}, "memory_size": 1
    }))?)?;
    assert_eq!(omitted.spec.secrets, Null);
    assert_eq!(omitted.ttl_seconds, None);
    assert_eq!(omitted.keepalive_seconds, None);
    assert!(
        serde_cbor::from_slice::<RegisterWeir>(&serde_cbor::to_vec(&json!({
            "wasm": [], "upstreams": {}, "memory_size": 1, "keepalive_seconds": 0
        }))?)
        .is_err()
    );
    assert!(
        serde_cbor::from_slice::<RegisterWeir>(&serde_cbor::to_vec(&json!({
            "wasm": [], "upstreams": {}, "memory_size": 1, "ttl_seconds": 0
        }))?)
        .is_err()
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

fn pasiv_upstream(token: &str) -> BTreeMap<String, String> {
    [("pasiv".into(), token.into())].into()
}

pub(crate) async fn scoped(app: &App, login: &str, name: &str) -> Result<String> {
    let token = secret("access_");
    app.store
        .lock()
        .await
        .mint(
            store::Credential::parse(login).unwrap(),
            name,
            digest(&token),
            &app.config,
        )?
        .unwrap();
    Ok(token)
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
async fn oidc_weir_tokens() -> Result<()> {
    use weirwall_weir::Value::Null;
    let (mut config, _provider, dir) = fixture().await?;
    let http = TcpListener::bind("127.0.0.1:0").await?;
    config.public_url = format!("http://{}", http.local_addr()?);
    let path = dir.path().join("namespace.wasm");
    fs::write(&path, example("namespace")?)?;
    let app = Server::open(config.clone()).await?;
    let routes = router(app.clone());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(http, routes)
            .with_graceful_shutdown(async { stopped.await.unwrap() })
            .await
    });
    let url = &config.public_url;
    let client = app.client.clone();
    let pair = client
        .post(format!("{url}/session"))
        .send()
        .await?
        .json::<Value>()
        .await?;
    let access = pair["access_token"].as_str().unwrap();
    let refresh = pair["refresh_token"].as_str().unwrap();
    let redirect = client
        .get(pair["login_url"].as_str().unwrap())
        .send()
        .await?;
    let cookie = redirect.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let target = reqwest::Url::parse(redirect.headers()[header::LOCATION].to_str()?)?;
    let query: HashMap<_, _> = target.query_pairs().into_owned().collect();
    let state = query["state"].as_str();
    let page = client
        .get(&query["redirect_uri"])
        .query(&[("state", state), ("code", "test-code")])
        .header(header::COOKIE, cookie)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(page.contains("authorized"));
    assert!(!page.contains(access) && !page.contains(refresh));
    let mint = |bearer: &str, name: &str| {
        client
            .post(format!("{url}/session/token"))
            .bearer_auth(bearer)
            .json(&json!({"weir":name}))
            .send()
    };
    let initial = mint(access, "pasiv")
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert!(initial.get("access_token").is_none());
    assert!(initial["expires_in"].as_u64().unwrap() > 0);
    let old = initial["token"].as_str().unwrap();
    assert!(app.authenticate(old).await.is_ok());
    stop.send(()).unwrap();
    server.await??;
    drop(app);

    // Reuse the same login even when the original deployment is replaced entirely.
    let http = TcpListener::bind(url.trim_start_matches("http://")).await?;
    config.oidc.as_mut().unwrap().weirs = ["personal".into(), "team".into()].into();
    config.weirs = serde_json::from_value(json!({
        "personal": {"wasm":path,"memory_size":65536},
        "team": {"wasm":path,"memory_size":131072},
        "private": {"wasm":path,"memory_size":65536}
    }))?;
    let app = Server::open(config.clone()).await?;
    let routes = router(app.clone());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(http, routes)
            .with_graceful_shutdown(async { stopped.await.unwrap() })
            .await
    });
    let identity = |token: &str| {
        client
            .get(format!("{url}/session"))
            .bearer_auth(token)
            .send()
    };
    assert_eq!(
        identity(access).await?.json::<Value>().await?,
        json!({"sub":"alice","weirs":["personal","team"]})
    );
    assert!(app.authenticate(access).await.is_err());
    assert!(app.authenticate(old).await.is_err());
    assert_eq!(mint(access, "private").await?.status(), Status::FORBIDDEN);
    let mut tokens = Vec::new();
    for weir in ["team", "personal"] {
        let issued = mint(access, weir)
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert!(issued.get("refresh_token").is_none());
        assert!((1..=300).contains(&issued["expires_in"].as_u64().unwrap()));
        let token = issued["token"].as_str().unwrap().to_owned();
        assert_eq!(
            identity(&token).await?.json::<Value>().await?,
            json!({"sub":"alice","weir":weir})
        );
        assert_eq!(
            mint(&token, "personal").await?.status(),
            Status::UNAUTHORIZED
        );
        let size = if weir == "team" { 131072 } else { 65536 };
        assert_eq!(
            app.authenticate(&token)
                .await
                .unwrap()
                .instance
                .runtime
                .size(),
            size
        );
        tokens.push(token);
    }
    let team = &tokens[0];
    let personal = &tokens[1];
    let child = issue(&app, "proxy", pasiv_upstream(team), Null, Null, 65536).await?;
    stop.send(()).unwrap();
    server.await??;
    drop(app);
    let app = Server::open(config.clone()).await?;
    let grant = app.authenticate(&child).await.unwrap();
    assert_eq!(grant.instance.upstreams["pasiv"].runtime.size(), 131072);
    assert_eq!(
        app.authenticate(team)
            .await
            .unwrap()
            .instance
            .runtime
            .size(),
        131072
    );
    drop(grant);
    drop(app);
    config.oidc.as_mut().unwrap().weirs.remove("team");
    let app = Server::open(config).await?;
    assert!(app.authenticate(team).await.is_err());
    assert!(app.authenticate(&child).await.is_err());
    let session = app.authenticate(personal).await.unwrap();
    let pair = Pair::new(&app.config);
    assert!(app.store.lock().await.rotate(digest(refresh), &pair)?);
    assert!(!session.lifetime.valid());
    assert!(app.authenticate(personal).await.is_err());
    assert!(app.authenticate(&child).await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn delegation() -> Result<()> {
    let (mut config, provider, _dir) = fixture().await?;
    let http = TcpListener::bind("127.0.0.1:0").await?;
    config.public_url = format!("http://{}", http.local_addr()?);
    fs::write(&config.weirs["pasiv"].spec.wasm, example("namespace")?)?;
    let app = Server::open(config).await?;
    let url = start(http, router(app.clone())).await;
    let login = app
        .client
        .post(format!("{url}/session"))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(login.headers()[header::CACHE_CONTROL], "no-store");
    let pair = login.json::<Value>().await?;
    assert!(!pair.to_string().contains("upstream-"));
    let token_value = pair["access_token"].as_str().unwrap();
    let status = || {
        app.client
            .get(format!("{url}/session"))
            .bearer_auth(token_value)
            .send()
    };
    assert_eq!(status().await?.status(), Status::ACCEPTED);
    assert!(app.authenticate(token_value).await.is_err());
    let link = pair["login_url"].as_str().unwrap();
    assert!(!link.contains(token_value));
    assert_eq!(
        app.client.head(link).send().await?.status(),
        Status::METHOD_NOT_ALLOWED
    );
    for (name, value) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-purpose", "prefetch"),
    ] {
        assert_eq!(
            app.client
                .get(link)
                .header(name, value)
                .send()
                .await?
                .status(),
            Status::FORBIDDEN
        );
    }
    let authorize = || app.client.get(link).send();
    let redirect = authorize().await?;
    assert_eq!(redirect.status(), Status::SEE_OTHER);
    assert_eq!(authorize().await?.status(), Status::GONE);
    let cookie = redirect.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let verifier = cookie.split_once('=').unwrap().1;
    let target = reqwest::Url::parse(redirect.headers()[header::LOCATION].to_str()?)?;
    assert_eq!(
        target.as_str().split('?').next().unwrap(),
        format!("{}/authorize", provider.issuer)
    );
    let query: HashMap<_, _> = target.query_pairs().into_owned().collect();
    assert_eq!(query["scope"], "openid offline_access");
    assert_eq!(query["redirect_uri"], format!("{url}/callback"));
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["code_challenge"],
        URL_SAFE_NO_PAD.encode(digest(verifier))
    );
    assert_eq!(
        query["nonce"],
        URL_SAFE_NO_PAD.encode(digest(&format!("nonce:{verifier}")))
    );
    let callback = || {
        app.client
            .get(&query["redirect_uri"])
            .query(&[("state", &query["state"][..]), ("code", "test-code")])
    };
    assert_eq!(callback().send().await?.status(), Status::FORBIDDEN);
    let finish = || callback().header(header::COOKIE, cookie).send();
    assert_eq!(
        callback()
            .header(header::COOKIE, format!("{cookie}x"))
            .send()
            .await?
            .status(),
        Status::GONE
    );
    assert_eq!(finish().await?.status(), Status::OK);
    assert_eq!(finish().await?.status(), Status::GONE);
    assert_eq!(
        status().await?.json::<Value>().await?,
        json!({"sub":"alice","weirs":["pasiv"]})
    );
    assert!(app.authenticate(token_value).await.is_err());
    let token_value = &scoped(&app, token_value, "pasiv").await?;
    let session = app.authenticate(token_value).await.unwrap();
    // With a known remaining lifetime, claims can be refreshed without token rotation.
    let user = session.instance.env.user.as_ref().unwrap();
    {
        let mut store = app.store.lock().await;
        let mut grant = store.credentials(&user.sub)?.unwrap();
        grant.access.expires = Some(oauth::now() + 300);
        grant.claims = None;
        store.save(user, grant)?;
    }
    assert!(app.authenticate(token_value).await.is_ok());
    drop(session);
    let refresh_token = pair["refresh_token"].as_str().unwrap();
    assert!(app.authenticate(refresh_token).await.is_err());
    let renewed = app
        .client
        .post(format!("{url}/session/refresh"))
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
    let root = scoped(&app, renewed["access_token"].as_str().unwrap(), "pasiv").await?;
    assert_eq!(
        app.client
            .get(format!("{url}/login"))
            .send()
            .await?
            .status(),
        Status::BAD_REQUEST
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
    let register = |name: &str, upstreams: BTreeMap<String, String>, memory_size| {
        app.client
            .post(format!("{url}/weir"))
            .body(
                serde_cbor::to_vec(&RegisterWeir {
                    keepalive_seconds: None,
                    ttl_seconds: None,
                    spec: WeirSpec {
                        wasm: example(name).unwrap().into(),
                        configuration: weirwall_weir::Value::Null,
                        secrets: weirwall_weir::Value::Null,
                        upstreams,
                        memory_size,
                    },
                })
                .unwrap(),
            )
            .send()
    };
    let oversized = RegisterWeir {
        keepalive_seconds: None,
        ttl_seconds: None,
        spec: WeirSpec {
            wasm: vec![].into(),
            configuration: weirwall_weir::Value::Bytes(vec![0; MAX_CONFIGURATION / 2]),
            secrets: weirwall_weir::Value::Bytes(vec![0; MAX_CONFIGURATION / 2]),
            upstreams: pasiv_upstream(&root),
            memory_size: 1,
        },
    };
    assert_eq!(
        app.client
            .post(format!("{url}/weir"))
            .body(serde_cbor::to_vec(&oversized)?)
            .send()
            .await?
            .status(),
        Status::BAD_REQUEST
    );
    assert_eq!(
        register("proxy", BTreeMap::new(), 65536).await?.status(),
        Status::BAD_REQUEST
    );
    assert_eq!(
        register("proxy", [(String::new(), root.clone())].into(), 65536)
            .await?
            .status(),
        Status::BAD_REQUEST
    );
    // A missing name must not fall back to the only registered upstream.
    let unbound =
        token(register("proxy", [("Pasiv".into(), root.clone())].into(), 65536).await?).await?;
    assert_eq!(
        app.client
            .post(format!("{url}/call"))
            .bearer_auth(&unbound)
            .body(vec![1])
            .send()
            .await?
            .status(),
        Status::FORBIDDEN
    );
    assert_eq!(
        register(
            "proxy",
            [
                ("pasiv".into(), root.clone()),
                ("other".into(), "bogus".into())
            ]
            .into(),
            65536
        )
        .await?
        .status(),
        Status::UNAUTHORIZED
    );
    assert_eq!(
        register(
            "proxy",
            pasiv_upstream(&root),
            policy::MAX_MEMORY as u32 + 1
        )
        .await?
        .status(),
        Status::BAD_REQUEST
    );
    let count = token(register("count", pasiv_upstream(&root), 65536).await?).await?;
    let child = token(register("proxy", pasiv_upstream(&count), 5 << 20).await?).await?;
    // A maximum-size CBOR byte string must survive both directions of the guest ABI.
    let mut large = vec![0x5a, 0x00, 0x3f, 0xff, 0xfb];
    large.resize(LIMIT, 42);
    let proxy = app.authenticate(&child).await.unwrap().instance;
    assert_eq!(claims(&proxy.env)?, profile());
    let actions = proxy
        .connect()
        .invoke(&proxy.env, vec![Event::Request(large.clone())])
        .await?;
    ensure!(
        matches!(&actions[..], [Action::Request { upstream, id: 0, data }] if upstream == "pasiv" && *data == large)
    );
    let invalid = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(&child)
        .body(vec![1, 2])
        .send()
        .await?;
    assert_eq!(invalid.status(), Status::FORBIDDEN);
    assert!(invalid.bytes().await?.is_empty());

    let policy = app.authenticate(&root).await.unwrap().instance;
    let actions = policy
        .connect()
        .invoke(&Env::default(), vec![Event::Request(vec![1])])
        .await?;
    assert_eq!(
        actions.first(),
        Some(&Action::Deny {
            code: 403,
            message: "authorization denied".into(),
        })
    );

    // A proxy can relay a policy denial or a sanitized transport error.
    let relay = token(register("proxy", pasiv_upstream(&root), 65536).await?).await?;
    for (body, status, message) in [
        (vec![1], Status::BAD_REQUEST, "expected a request map"),
        (
            request("foreign", "metrics"),
            Status::BAD_GATEWAY,
            "upstream error",
        ),
    ] {
        let response = app
            .client
            .post(format!("{url}/call"))
            .bearer_auth(&relay)
            .body(body)
            .send()
            .await?;
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.text().await?, message);
    }

    let listener = UnixListener::bind(_dir.path().join("pasiv.sock"))?;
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
    let combined = token(
        register(
            "combine",
            [
                ("pasiv".into(), root.clone()),
                ("count".into(), count.clone()),
            ]
            .into(),
            65536,
        )
        .await?,
    )
    .await?;
    let socket_path = _dir.path().join("bridge.sock");
    let socket = UnixListener::bind(&socket_path)?;
    let bridge = tokio::spawn(run_bridge(url.clone(), relay, socket));
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await?;
    stream.write_all(&[1]).await?;
    let mut denial = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut denial)).await??;
    assert_eq!(
        serde_cbor::from_slice::<Value>(&denial)?,
        json!({"code": 400, "error": "expected a request map"})
    );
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
            .post(format!("{url}/session/refresh"))
            .bearer_auth(renewed["refresh_token"].as_str().unwrap())
            .send()
            .await?
            .status(),
        Status::UNAUTHORIZED
    );
    assert!(app.authenticate(&root).await.is_err());
    let input = request("foreign", "inspect");
    let result = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(&combined)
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
    let descendant = app.authenticate(&combined).await.unwrap();
    let access = app.authenticate(&count).await.unwrap();
    assert_eq!(
        app.client
            .delete(format!("{url}/weir"))
            .bearer_auth(&count)
            .send()
            .await?
            .status(),
        Status::NO_CONTENT
    );
    timeout(Duration::from_secs(1), access.lifetime.ended()).await?;
    assert!(app.authenticate(&count).await.is_err());
    timeout(Duration::from_secs(1), descendant.lifetime.ended()).await?;
    assert!(app.authenticate(&combined).await.is_err());
    assert!(app.authenticate(&child).await.is_err());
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
        BTreeMap::new(),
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
                .invoke(&instance.env, vec![Event::Request(vec![n])])
                .await?,
            [
                Action::Request {
                    upstream: "count".into(),
                    id: 0,
                    data: vec![n]
                },
                Action::Request {
                    upstream: "pasiv".into(),
                    id: 1,
                    data: vec![n]
                },
            ]
        );
        assert!(
            session
                .invoke(&instance.env, vec![reply(1, n + 2)])
                .await?
                .is_empty()
        );
    }
    assert!((4..32768).contains(&a.image_len()));
    // Exhaust a third session's heap. The next invocation must recover
    // from the trap without losing either pending task.
    assert!(
        instance
            .connect()
            .invoke(&instance.env, vec![Event::Request(vec![0; 100000])])
            .await
            .is_err()
    );
    // A trap during a resume must leave the previous compact image usable.
    // Reload the baseline and grow the heap before resuming both futures.
    assert!(
        a.invoke(
            &instance.env,
            vec![Event::Response {
                id: 0,
                result: UpstreamResponse::Data(vec![0; 100000]),
            }]
        )
        .await
        .is_err()
    );
    assert!(instance.runtime.evict());
    instance.runtime.grow(4 << 20);
    // The future was created with Alice's environment. Change the
    // environment only on B's final poll without changing either image.
    let anonymous = Env::default();
    for (session, n, env, subject) in [
        (&mut b, 2u8, &anonymous, None),
        (&mut a, 1, &instance.env, Some("alice")),
    ] {
        assert_eq!(
            session.invoke(env, vec![reply(0, n + 4)]).await?,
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
        BTreeMap::new(),
        Env::default(),
        1,
    )
    .await?;
    let mut a = instance.connect();
    let mut b = instance.connect();
    for (session, n) in [(&mut a, 1), (&mut b, 1)] {
        assert_eq!(
            session
                .invoke(&instance.env, vec![Event::Request(vec![42])])
                .await?,
            [Action::Respond(vec![0x82, n, 0x41, 42])]
        );
    }
    assert_eq!(
        a.invoke(&instance.env, vec![Event::Request(vec![43])])
            .await?,
        [Action::Respond(vec![0x82, 2, 0x41, 43])]
    );
    instance.runtime.grow(64 << 20);
    let actions = a
        .invoke(&instance.env, vec![Event::Request(vec![44; LIMIT])])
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
async fn restore_idle_sandbox() -> Result<()> {
    let instance = Instance::new(
        policy::compile(&example("sequence")?)?,
        BTreeMap::new(),
        Env::default(),
        1,
    )
    .await?;
    let mut session = instance.connect();
    for n in 1..=3 {
        assert_eq!(
            session
                .invoke(&instance.env, vec![Event::Request(vec![42])])
                .await?,
            [Action::Respond(vec![0x82, n, 0x41, 42])]
        );
        assert!(instance.runtime.evict());
        assert!(!instance.runtime.evict());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn persisted_delegation() -> Result<()> {
    let (config, provider, _dir) = fixture().await?;
    fs::write(&config.weirs["pasiv"].spec.wasm, example("namespace")?)?;

    let app = Server::open(config.clone()).await?;
    let pair = test_login(&app).await;
    let root = scoped(&app, &pair.access_token, "pasiv").await?;
    {
        let policy = app.authenticate(&root).await.unwrap().instance;
        let cpu = serde_cbor::to_vec(&json!({"op":"cpu","vm":"dev","weight":250}))?;
        let actions = policy
            .connect()
            .invoke(&policy.env, vec![Event::Request(cpu)])
            .await?;
        let [Action::Request { data, .. }] = &actions[..] else {
            anyhow::bail!("expected an upstream CPU request");
        };
        assert_eq!(
            serde_cbor::from_slice::<Value>(data)?,
            json!({"namespace":"user-alice","op":"cpu","vm":"dev","weight":250})
        );
        let copy = serde_cbor::to_vec(&json!({
            "version": 1, "op": "copy", "namespace": "foreign", "to_namespace": "other"
        }))?;
        let actions = policy
            .connect()
            .invoke(&policy.env, vec![Event::Request(copy)])
            .await?;
        let [Action::Request { data, .. }] = &actions[..] else {
            anyhow::bail!("expected a single upstream copy request");
        };
        assert_eq!(
            serde_cbor::from_slice::<Value>(data)?,
            json!({"version": 1, "op": "copy", "namespace": "user-alice"})
        );
    }
    use weirwall_weir::Value::{Null, Text};
    let count = issue(
        &app,
        "count",
        pasiv_upstream(&root),
        Text("first".into()),
        Text("first-secret".into()),
        65536,
    )
    .await?;
    let first = app.authenticate(&count).await.unwrap().instance;
    assert_eq!(first.env.secrets, Some(Text("first-secret".into())));
    let original = app.store.lock().await.runtime(&example("count")?)?.unwrap();
    let mut pending = first.connect();
    let actions = pending
        .invoke(&first.env, vec![Event::Request(vec![0xf6])])
        .await?;
    assert!(
        matches!(&actions[..], [Action::Request {data,..}] if data == &request("first","metrics"))
    );
    let second = issue(
        &app,
        "count",
        pasiv_upstream(&root),
        Text("second".into()),
        Text("second-secret".into()),
        262144,
    )
    .await?;
    let larger = app.store.lock().await.runtime(&example("count")?)?.unwrap();
    assert_eq!(larger.size(), 262144);
    assert!(Arc::ptr_eq(&original, &larger));
    let smaller = issue(&app, "count", pasiv_upstream(&root), Null, Null, 1).await?;
    assert!(Arc::ptr_eq(
        &larger,
        &app.store.lock().await.runtime(&example("count")?)?.unwrap()
    ));
    assert_eq!(
        pending
            .invoke(
                &first.env,
                vec![Event::Response {
                    id: 0,
                    result: UpstreamResponse::Data(serde_cbor::to_vec(
                        &json!({"vms": 3, "padding": "x".repeat(80000)})
                    )?)
                }]
            )
            .await?,
        [Action::Respond(vec![3]), Action::End]
    );
    drop((pending, first, original, larger));
    app.store.lock().await.revoke(digest(&smaller))?;
    let combined = issue(
        &app,
        "combine",
        [
            ("pasiv".into(), root.clone()),
            ("count".into(), count.clone()),
        ]
        .into(),
        Null,
        Null,
        65536,
    )
    .await?;
    drop(app);
    // Simulate an upgrade from the subject/grant-only upstream schema and
    // pre-sha256 modules table.
    rusqlite::Connection::open(&config.database)?.execute_batch(
        "CREATE TABLE previous AS SELECT child,name,parent,subject FROM upstreams;
         DROP TABLE upstreams;
         ALTER TABLE previous RENAME TO upstreams;
         DROP INDEX modules_sha256;
         ALTER TABLE modules DROP COLUMN sha256;
         DROP VIEW session_access;
         DROP TABLE scoped_tokens;
         UPDATE sessions SET access_exp=0;",
    )?;
    *provider.profile.write().unwrap() = json!({"sub":"alice","groups":["new"]});
    let app = Server::open(config.clone()).await?;
    let db = rusqlite::Connection::open(&config.database)?;
    assert_eq!(
        db.query_row(
            "SELECT count(*),max(memory_size) FROM modules WHERE wasm=?",
            [example("count")?],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        )?,
        (1, 262144)
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM weir_secrets WHERE instr(sealed, 'secret') = 0",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        2
    );
    drop(db);
    let other = app.authenticate(&second).await.unwrap().instance;
    assert_eq!(other.env.secrets, Some(Text("second-secret".into())));
    assert!(other.runtime.idle_since().is_none());
    let actions = other
        .connect()
        .invoke(&other.env, vec![Event::Request(vec![0xf6])])
        .await?;
    assert!(other.runtime.idle_since().is_some());
    assert!(
        matches!(&actions[..], [Action::Request {data,..}] if data == &request("second","metrics"))
    );
    app.store.lock().await.revoke(digest(&second))?;
    assert!(app.authenticate(&count).await.is_ok());
    assert!(app.authenticate(&root).await.is_err());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", pair.refresh_token).parse()?,
    );
    let renewed = refresh(State(app.clone()), headers).await.unwrap().0;
    let renewed_scope = scoped(&app, &renewed.access_token, "pasiv").await?;
    assert!(app.authenticate(&renewed_scope).await.is_ok());
    let access = app.authenticate(&combined).await.unwrap();
    assert_eq!(claims(&access.instance.env)?, profile());
    access.instance.env.user.as_ref().unwrap().update(None);
    let (a, b) = tokio::join!(app.authenticate(&combined), app.authenticate(&combined));
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(claims(&access.instance.env)?["groups"], json!(["new"]));
    assert_eq!(access.instance.upstreams["count"].upstreams.len(), 1);
    assert!(matches!(
        &*access.instance.upstreams["pasiv"].upstreams["pasiv"].runtime,
        policy::Runtime::UnixSocket(_)
    ));
    assert_eq!(access.instance.env.secrets, None);
    let parent = &access.instance.upstreams["count"];
    assert_eq!(parent.env.secrets, Some(Text("first-secret".into())));
    let actions = parent
        .connect()
        .invoke(&parent.env, vec![Event::Request(vec![0xf6])])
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
    let app = Server::open(config.clone()).await?;
    provider.unavailable.store(false, Ordering::SeqCst);
    let access = app.authenticate(&combined).await.unwrap();
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 2);
    access.instance.env.user.as_ref().unwrap().update(None);
    provider.invalid.store(true, Ordering::SeqCst);
    assert!(matches!(
        app.authenticate(&combined).await,
        Err(Status::UNAUTHORIZED)
    ));
    assert!(app.authenticate(&renewed_scope).await.is_err());
    assert!(app.authenticate(&combined).await.is_err());
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 3);
    provider.invalid.store(false, Ordering::SeqCst);
    test_login(&app).await;
    assert!(app.authenticate(&combined).await.is_ok());
    let grandchild = issue(&app, "proxy", pasiv_upstream(&combined), Null, Null, 65536).await?;
    let access = app.authenticate(&grandchild).await.unwrap();
    assert_eq!(
        app.store.lock().await.revoke(digest(&count))?,
        Status::NO_CONTENT
    );
    assert!(!access.lifetime.valid());
    assert!(app.authenticate(&combined).await.is_err());
    assert!(app.authenticate(&grandchild).await.is_err());
    assert_eq!(
        app.store.lock().await.revoke(digest(&count))?,
        Status::UNAUTHORIZED
    );
    drop(app);
    let app = Server::open(config.clone()).await?;
    for token in [&count, &combined, &grandchild] {
        assert!(app.authenticate(token).await.is_err());
    }
    drop(app);
    let db = rusqlite::Connection::open(config.database)?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM modules", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM weir_secrets", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM weirs", [], |row| row.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

async fn issue(
    app: &App,
    name: &str,
    upstreams: BTreeMap<String, String>,
    configuration: weirwall_weir::Value,
    secrets: weirwall_weir::Value,
    memory_size: u32,
) -> Result<String> {
    register_weir(
        app,
        RegisterWeir {
            keepalive_seconds: None,
            ttl_seconds: None,
            spec: WeirSpec {
                wasm: example(name)?.into(),
                configuration,
                secrets,
                upstreams,
                memory_size,
            },
        },
    )
    .await
}

async fn register_weir(app: &App, registration: RegisterWeir) -> Result<String> {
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

async fn expiry_fixture() -> Result<(Config, tempfile::TempDir)> {
    let (mut config, _, dir) = fixture().await?;
    config.oidc = None;
    config.weirs.clear();
    config.static_tokens.insert(
        "net".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_client")),
            weirs: [(connect::NAME.into(), connect::NAME.into())].into(),
        },
    );
    Ok((config, dir))
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn delegation_keepalive() -> Result<()> {
    use std::num::NonZeroU32;
    use weirwall_weir::Value::Null;
    let (config, _dir) = expiry_fixture().await?;
    let app = Server::open(config.clone()).await?;
    let root = scoped(&app, "static_client", connect::NAME).await?;
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let ping = |token: &str| {
        app.client
            .post(format!("{url}/weir/keepalive"))
            .bearer_auth(token)
            .send()
    };
    let registration = |ttl_seconds, keepalive_seconds| RegisterWeir {
        ttl_seconds,
        keepalive_seconds,
        spec: WeirSpec {
            wasm: example("proxy").unwrap().into(),
            configuration: Null,
            secrets: Null,
            upstreams: pasiv_upstream(&root),
            memory_size: 65536,
        },
    };
    assert_eq!(ping(&root).await?.status(), Status::UNAUTHORIZED);
    let parent = register_weir(&app, registration(None, NonZeroU32::new(2))).await?;
    let child = issue(&app, "proxy", pasiv_upstream(&parent), Null, Null, 65536).await?;
    let access = app.authenticate(&child).await.unwrap();
    assert_eq!(ping(&child).await?.status(), Status::BAD_REQUEST);
    let capped = register_weir(&app, registration(NonZeroU32::new(2), NonZeroU32::new(3))).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(ping(&parent).await?.status(), Status::NO_CONTENT);
    assert_eq!(ping(&capped).await?.status(), Status::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // The parent's original deadline has passed, but its renewal protects the child.
    assert!(app.authenticate(&child).await.is_ok());
    assert_eq!(ping(&capped).await?.status(), Status::UNAUTHORIZED);
    timeout(Duration::from_secs(3), access.lifetime.ended()).await?;
    assert_eq!(ping(&parent).await?.status(), Status::UNAUTHORIZED);
    assert!(app.authenticate(&child).await.is_err());
    let db = rusqlite::Connection::open(config.database)?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM weirs", [], |row| row.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn delegation_expiry() -> Result<()> {
    use weirwall_weir::Value::Null;
    let (config, _dir) = expiry_fixture().await?;
    let app = Server::open(config.clone()).await?;
    let root = scoped(&app, "static_client", connect::NAME).await?;
    let registration = |seconds| RegisterWeir {
        keepalive_seconds: None,
        ttl_seconds: std::num::NonZeroU32::new(seconds),
        spec: WeirSpec {
            wasm: example("proxy").unwrap().into(),
            configuration: Null,
            secrets: Null,
            upstreams: pasiv_upstream(&root),
            memory_size: 65536,
        },
    };
    let later = register_weir(&app, registration(3600)).await?;
    let parent = register_weir(&app, registration(1)).await?;
    let child = issue(&app, "proxy", pasiv_upstream(&parent), Null, Null, 65536).await?;
    let access = app.authenticate(&child).await.unwrap();
    timeout(Duration::from_secs(3), access.lifetime.ended()).await?;
    // Check SQLite directly so no request can trigger lazy cleanup.
    let db = rusqlite::Connection::open(&config.database)?;
    timeout(Duration::from_secs(3), async {
        while db
            .query_row("SELECT count(*) FROM weirs", [], |row| row.get::<_, i64>(0))
            .unwrap()
            != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(app.authenticate(&parent).await.is_err());
    assert!(app.authenticate(&child).await.is_err());
    assert!(app.authenticate(&later).await.is_ok());
    // The timer may still hold the database lock after committing the deletion.
    let store = Arc::downgrade(&app.store);
    drop(app);
    timeout(Duration::from_secs(3), async {
        while store.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    // Simulate the remaining deadline passing while Weirwall is offline.
    db.execute("UPDATE weirs SET expires_ms=0", [])?;
    let app = Server::open(config).await?;
    assert!(app.authenticate(&later).await.is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM modules", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn static_credential_and_scope_expiry() -> Result<()> {
    let (mut config, _, _dir) = fixture().await?;
    let key = digest("static_reader");
    config.static_tokens.insert(
        "reader".into(),
        serde_json::from_value(json!({
            "token_sha256": base64::engine::general_purpose::STANDARD.encode(key),
            "weirs": ["counts"]
        }))?,
    );
    let mut store = Store::open(&config)?;
    assert!(
        load_roots(&mut config, &store)
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("unknown weir")
    );
    config
        .weirs
        .insert("counts".into(), config.weirs["pasiv"].clone());
    let hash = digest("access_scoped");
    let login = || store::Credential::Static(key);
    assert_eq!(
        store.mint(login(), "pasiv", hash, &config)?,
        Err(Status::FORBIDDEN)
    );
    assert_eq!(store.mint(login(), "counts", hash, &config)?, Ok(300));
    let scope = || store::Credential::Access(hash);
    assert_eq!(store.identity(scope())?.flatten().unwrap().sub, "reader");
    let db = rusqlite::Connection::open(&config.database)?;
    db.execute("UPDATE static_scopes SET expires=?", [oauth::now() + 1])?;
    assert_eq!(store.session_keepalive(hash, &config)?, Ok(300));
    let expires: u64 = db.query_row(
        "SELECT expires FROM static_scopes WHERE hash=?",
        [hash],
        |r| r.get(0),
    )?;
    assert!(expires > oauth::now() + 1);
    db.execute("UPDATE static_scopes SET expires=0", [])?;
    assert_eq!(
        store.session_keepalive(hash, &config)?,
        Err(Status::UNAUTHORIZED)
    );
    assert_eq!(store.identity(scope())?, None);
    assert!(store.session(hash, &config)?.is_none());
    assert!(store.identity(login())?.is_some());
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn static_tokens() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pasiv = dir.path().join("pasiv.sock");
    let weir = dir.path().join("count.wasm");
    fs::write(&weir, example("count")?)?;
    let entry = |name: &str| {
        json!({
            "upstreams":{"pasiv":"socket"}, "wasm":weir, "memory_size":65536, "configuration":name, "secrets":{"key":name}
        })
    };
    let key = dir.path().join("key");
    fs::write(&key, rand::random::<[u8; 32]>())?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let mut config: Config = serde_json::from_value(json!({
        "listen":"127.0.0.1:0","key_file":key,
        "database":dir.path().join("grants.sqlite"),
        "access_ttl_seconds":300,
        "weirs":{"crimson":entry("red"),"blue":entry("blue"),"socket":{"wasm":"builtin:unixsocket","configuration":pasiv}},
        "static_tokens":{
            "both":{"token_sha256":base64::engine::general_purpose::STANDARD.encode(digest("static_red")), "weirs":{"red":"crimson","blue":"blue"}},
            "reader":{"token_sha256":base64::engine::general_purpose::STANDARD.encode(digest("static_blue")), "weirs":{"pasiv":"blue"}}
        }
    }))?;
    let app = Server::open(config.clone()).await?;
    assert!(app.authenticate("static_red").await.is_err());
    let red_token = scoped(&app, "static_red", "red").await?;
    let blue_token = scoped(&app, "static_red", "blue").await?;
    let red = app.authenticate(&red_token).await.unwrap().instance;
    let blue = app.authenticate(&blue_token).await.unwrap().instance;
    assert!(Arc::ptr_eq(&red.runtime, &blue.runtime));
    assert!(red.env.user.is_none());
    assert_eq!(
        serde_json::to_value(&red.env.secrets)?,
        json!({"key":"red"})
    );
    assert!(app.authenticate("static_unknown").await.is_err());
    use weirwall_weir::Value::{Null, Text};
    let child = issue(&app, "proxy", pasiv_upstream(&red_token), Null, Null, 65536).await?;
    let mut parents = pasiv_upstream(&child);
    parents.insert("other".into(), blue_token.clone());
    let grandchild = issue(&app, "proxy", parents, Null, Null, 65536).await?;
    assert!(app.authenticate(&grandchild).await.is_ok());
    drop(app);

    let mut removed = config.clone();
    removed
        .static_tokens
        .get_mut("both")
        .unwrap()
        .weirs
        .remove("red");
    let app = Server::open(removed).await?;
    for token in [&red_token, &child, &grandchild] {
        assert!(matches!(
            app.authenticate(token).await,
            Err(Status::UNAUTHORIZED)
        ));
    }
    assert!(app.authenticate(&blue_token).await.is_ok());
    drop(app);

    config.weirs.get_mut("crimson").unwrap().spec.configuration = Text("restored".into());
    config
        .static_tokens
        .get_mut("both")
        .unwrap()
        .weirs
        .insert("red".into(), "blue".into());
    let app = Server::open(config.clone()).await?;
    assert!(app.authenticate(&child).await.is_err());
    assert!(app.authenticate(&grandchild).await.is_err());
    drop(app);

    config
        .static_tokens
        .get_mut("both")
        .unwrap()
        .weirs
        .insert("renamed".into(), "crimson".into());
    let app = Server::open(config).await?;
    assert!(app.authenticate(&child).await.is_ok());
    assert!(app.authenticate(&red_token).await.is_err());
    let listener = UnixListener::bind(&pasiv)?;
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app)).await;
    let client = client()?;
    assert_eq!(
        client.post(format!("{url}/session")).send().await?.status(),
        Status::METHOD_NOT_ALLOWED
    );
    let identity = |token: &str| {
        client
            .get(format!("{url}/session"))
            .bearer_auth(token)
            .send()
    };
    let mint = |token: &str, name: &str| {
        client
            .post(format!("{url}/session/token"))
            .bearer_auth(token)
            .json(&json!({"weir":name}))
            .send()
    };
    assert_eq!(
        identity("static_red").await?.json::<Value>().await?,
        json!({"sub":"both","weirs":["blue","red","renamed"]})
    );
    assert_eq!(
        mint("static_blue", "blue").await?.status(),
        Status::FORBIDDEN
    );
    assert_eq!(
        mint("static_unknown", "blue").await?.status(),
        Status::UNAUTHORIZED
    );
    assert_eq!(
        identity("static_blue").await?.json::<Value>().await?,
        json!({"sub":"reader","weirs":["pasiv"]})
    );
    let response = mint("static_blue", "pasiv")
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(response["expires_in"], 300);
    let scoped_blue = response["token"].as_str().unwrap();
    assert_eq!(
        identity(scoped_blue).await?.json::<Value>().await?,
        json!({"sub":"reader","weir":"pasiv"})
    );
    assert_eq!(
        mint(scoped_blue, "pasiv").await?.status(),
        Status::UNAUTHORIZED
    );
    for (token, name) in [(scoped_blue, "blue"), (grandchild.as_str(), "restored")] {
        let reply = async {
            let (mut socket, _) = listener.accept().await?;
            let expected = request(name, "metrics");
            let mut bytes = vec![0; expected.len()];
            socket.read_exact(&mut bytes).await?;
            assert_eq!(bytes, expected);
            socket
                .write_all(&serde_cbor::to_vec(&json!({"vms":7}))?)
                .await?;
            anyhow::Ok(())
        };
        let call = async {
            let response = client
                .post(format!("{url}/call"))
                .bearer_auth(token)
                .body(vec![0xf6])
                .send()
                .await?
                .error_for_status()?;
            assert_eq!(response.bytes().await?[..], [7]);
            anyhow::Ok(())
        };
        timeout(Duration::from_secs(10), async {
            tokio::try_join!(reply, call)
        })
        .await??;
    }
    Ok(())
}

#[tokio::test]
async fn unix_socket_requires_operator_binding_and_valid_cbor() -> Result<()> {
    let (mut config, dir) = expiry_fixture().await?;
    let path = dir.path().join("service.sock");
    config.static_tokens.get_mut("net").unwrap().weirs =
        [("pasiv".into(), "service".into())].into();
    for invalid in [json!(null), json!(""), json!({"path":path})] {
        config.weirs = serde_json::from_value(json!({
            "service":{"wasm":"builtin:unixsocket","configuration":invalid}
        }))?;
        assert!(Server::open(config.clone()).await.is_err());
    }
    config.weirs = serde_json::from_value(json!({
        "service":{"wasm":"builtin:unixsocket","configuration":path}
    }))?;
    let listener = UnixListener::bind(&path)?;
    let app = Server::open(config).await?;
    let token = scoped(&app, "static_client", "pasiv").await?;
    let node = app.authenticate(&token).await.unwrap().instance;
    let call = |input| transport::single(app.clone(), node.clone(), digest(&token), input);
    assert!(call(vec![0xff]).await.is_err());
    for bytes in [vec![0x82, 1, 2], vec![0x82, 1]] {
        let reply = async {
            let (mut stream, _) = listener.accept().await?;
            assert_eq!(stream.read_u8().await?, 1);
            stream.write_all(&bytes).await?;
            anyhow::Ok(())
        };
        let (response, sent) = timeout(Duration::from_secs(3), async {
            tokio::join!(call(vec![1]), reply)
        })
        .await?;
        sent?;
        if bytes.len() == 3 {
            assert_eq!(response?, UpstreamResponse::Data(bytes));
        } else {
            assert!(response.is_err());
        }
    }
    // A delegate cannot use the operator's module selector as Wasm.
    let body = serde_cbor::to_vec(&json!({
        "wasm":"builtin:unixsocket","configuration":path,
        "upstreams":{"service":token},"memory_size":65536
    }))?;
    assert!(matches!(
        delegate(State(app), body.into()).await,
        Err(Status::BAD_REQUEST)
    ));
    Ok(())
}

#[tokio::test]
async fn connect_config() -> Result<()> {
    let (mut config, _, _dir) = fixture().await?;
    config.oidc = None;
    let mut a = config.weirs.remove("pasiv").unwrap();
    config.weirs.clear();
    a.spec.upstreams.clear();
    a.spec.upstreams.insert("net".into(), "missing".into());
    config.weirs.insert("A".into(), a.clone());
    assert!(root_order(&config).is_err());
    config
        .weirs
        .get_mut("A")
        .unwrap()
        .spec
        .upstreams
        .insert("net".into(), "B".into());
    a.spec.upstreams.insert("net".into(), "A".into());
    config.weirs.insert("B".into(), a.clone());
    assert!(root_order(&config).is_err());
    config
        .weirs
        .get_mut("B")
        .unwrap()
        .spec
        .upstreams
        .insert("net".into(), connect::NAME.into());
    assert_eq!(root_order(&config)?, ["B", "A"]);
    config.weirs.insert(connect::NAME.into(), a);
    assert!(root_order(&config).is_err());

    config.weirs.clear();
    config.static_tokens.insert(
        "net".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_client")),
            weirs: [(connect::NAME.into(), connect::NAME.into())].into(),
        },
    );
    let app = Server::open(config).await?;
    let token = scoped(&app, "static_client", connect::NAME).await?;
    let access = app.authenticate(&token).await.unwrap();
    assert!(matches!(
        &*access.instance.runtime,
        policy::Runtime::Connect
    ));
    // A direct scope can also drive the builtin over the standard upgrade.
    use weirwall_weir::connect::{Command, Event as NetEvent, Transport};
    let address = TcpListener::bind("127.0.0.1:0").await?;
    let port = address.local_addr()?.port();
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let response = app
        .client
        .get(format!("{url}/stream"))
        .bearer_auth(token)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "weirwall/1")
        .send()
        .await?;
    assert_eq!(response.status(), Status::SWITCHING_PROTOCOLS);
    assert_eq!(response.headers()[header::UPGRADE], "weirwall/1");
    let mut stream = response.upgrade().await?;
    let ip = std::net::IpAddr::from([127, 0, 0, 1]);
    for (command, event) in [
        (
            Command::Open {
                host: ip.to_string(),
                port,
                transport: Transport::Tcp,
            },
            NetEvent::Resolved(vec![ip]),
        ),
        (
            Command::Select(vec![ip]),
            NetEvent::Connected {
                address: ip,
                ssh_session_id: None,
            },
        ),
    ] {
        stream.write_all(&serde_cbor::to_vec(&command)?).await?;
        let expected = serde_cbor::to_vec(&event)?;
        let mut bytes = vec![0; expected.len()];
        timeout(Duration::from_secs(3), stream.read_exact(&mut bytes)).await??;
        assert_eq!(bytes, expected);
    }
    let (mut peer, _) = address.accept().await?;
    stream
        .write_all(&serde_cbor::to_vec(&Command::Data(vec![57].into()))?)
        .await?;
    assert_eq!(timeout(Duration::from_secs(3), peer.read_u8()).await??, 57);
    stream
        .write_all(&serde_cbor::to_vec(&Command::Close)?)
        .await?;
    assert_eq!(
        timeout(Duration::from_secs(3), peer.read(&mut [0])).await??,
        0
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn connect_graph() -> Result<()> {
    let (mut config, _, dir) = fixture().await?;
    config.oidc = None;
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let guest = dir.path().join("connect.wasm");
    let proxy = dir.path().join("proxy.wasm");
    fs::write(&guest, example("connect")?)?;
    fs::write(&proxy, example("proxy")?)?;
    config.weirs = serde_json::from_value(json!({
        "entry":{"wasm":proxy,"memory_size":65536,"upstreams":{"pasiv":"service"}},
        "service":{"wasm":guest,"memory_size":65536,"configuration":echo.local_addr()?.port(),
            "upstreams":{"network":"builtin:connect"}},
        "socket":{"wasm":"builtin:unixsocket","configuration":dir.path().join("pasiv.sock")},
        "unbound":{"wasm":proxy,"memory_size":65536}
    }))?;
    config.static_tokens.insert(
        "client".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_client")),
            weirs: [
                ("entry".into(), "entry".into()),
                ("unbound".into(), "unbound".into()),
            ]
            .into(),
        },
    );
    let app = Server::open(config).await?;
    assert_eq!(
        app.store.lock().await.mint(
            store::Credential::Static(digest("static_client")),
            connect::NAME,
            digest("forbidden"),
            &app.config
        )?,
        Err(Status::FORBIDDEN)
    );
    let entry = scoped(&app, "static_client", "entry").await?;
    let unbound = scoped(&app, "static_client", "unbound").await?;
    let template = app.authenticate(&entry).await.unwrap().instance;
    let user = Arc::new(policy::User::new("guest".into()));
    let bound = template.bind_root(user.clone());
    assert!(Arc::ptr_eq(
        bound.upstreams["pasiv"].env.user.as_ref().unwrap(),
        &user
    ));
    assert!(template.upstreams["pasiv"].env.user.is_none());
    assert!(Arc::ptr_eq(
        &template.upstreams["pasiv"].env.shared,
        &bound.upstreams["pasiv"].env.shared,
    ));
    assert!(!Arc::ptr_eq(
        &bound.env.shared,
        &bound.upstreams["pasiv"].env.shared
    ));
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let call = |token| {
        app.client
            .post(format!("{url}/call"))
            .bearer_auth(token)
            .body(vec![0])
            .send()
    };
    // Even the example's "pasiv" alias must be explicitly bound.
    assert_eq!(call(unbound).await?.status(), Status::FORBIDDEN);
    let server = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        assert_eq!(bytes, b"ping");
        stream.write_all(b"pong").await?;
        anyhow::Ok(())
    });
    let result = call(entry).await?.error_for_status()?.bytes().await?;
    assert_eq!(serde_cbor::from_slice::<Vec<u8>>(&result)?, b"pong");
    server.await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn connect_ssh_guest() -> Result<()> {
    use puressh::hostkey::{Ed25519HostKey, HostKey};
    let (mut config, _, dir) = fixture().await?;
    config.oidc = None;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let key = Ed25519HostKey::from_seed(rand::random());
    let guest = dir.path().join("ssh.wasm");
    fs::write(&guest, example("ssh")?)?;
    config.weirs = serde_json::from_value(json!({
        "ssh":{"wasm":guest,"memory_size":65536,
            "configuration":[listener.local_addr()?.port(),key.public_blob()],
            "upstreams":{"network":"builtin:connect"}}
    }))?;
    config.static_tokens.insert(
        "client".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_client")),
            weirs: [("ssh".into(), "ssh".into())].into(),
        },
    );
    let app = Server::open(config).await?;
    let token = scoped(&app, "static_client", "ssh").await?;
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let server = tokio::spawn(async move {
        let socket = listener.accept().await?.0;
        connect::ssh_server::Server::accept(socket, Box::new(key))
            .await?
            .service_request()
            .await
    });
    let reply = app
        .client
        .post(format!("{url}/call"))
        .bearer_auth(token)
        .body(vec![0])
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    assert_eq!(
        serde_cbor::from_slice::<Vec<u8>>(&reply)?,
        b"\x06\0\0\0\x0cssh-userauth"
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn state_is_durable_and_versioned_per_root() -> Result<()> {
    use weirwall_weir::{
        UpdateResult::{Conflict, Success},
        Value::{Bytes, Integer, Null, Text},
    };
    let (config, _, _dir) = fixture().await?;
    let mut store = Store::open(&config)?;
    let root = Env {
        shared: store.root_state("a")?,
        ..Env::default()
    };
    let other = Env {
        shared: store.root_state("b")?,
        ..Env::default()
    };
    let snapshot = |env: &Env| -> Result<weirwall_weir::Env> {
        Ok(serde_cbor::from_slice(
            &env.encode(&env.shared.current.read().unwrap())?,
        )?)
    };
    assert_eq!(snapshot(&root)?.state.value, Null);
    assert_eq!(store.update_state(&root, 0, Integer(7))?, Success);
    assert_eq!(store.update_state(&root, 1, Null)?, Success);
    assert_eq!(store.update_state(&root, 0, Integer(8))?, Conflict);
    assert_eq!(snapshot(&root)?.state.value, Null);
    assert!(
        store
            .update_state(&root, 2, Bytes(vec![0; weirwall_weir::MAX_ENV]))
            .is_err()
    );
    let value = Text("private state".into());
    assert_eq!(store.update_state(&root, 2, value.clone())?, Success);
    assert_eq!(snapshot(&other)?.state.revision, 0);
    drop(store);
    rusqlite::Connection::open(&config.database)?
        .execute_batch("ALTER TABLE modules RENAME COLUMN memory_size TO session_size")?;
    let store = Store::open(&config)?;
    assert!(rusqlite::Connection::open(&config.database)?.column_exists(
        None,
        "modules",
        "memory_size"
    )?);
    let restored = snapshot(&Env {
        shared: store.root_state("a")?,
        ..Env::default()
    })?;
    assert_eq!((restored.state.revision, restored.state.value), (3, value));
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn state_conflicts_across_session_awaits() -> Result<()> {
    use tokio::io::DuplexStream;
    use weirwall_weir::{
        UpdateResult::{self, Conflict, Success},
        Value::{self, Integer, Null},
    };
    async fn exchange(
        stream: &mut DuplexStream,
        input: Value,
        expected: (u64, Option<UpdateResult>, u64, Value),
    ) -> Result<()> {
        stream.write_all(&serde_cbor::to_vec(&input)?).await?;
        let mut bytes = vec![0; serde_cbor::to_vec(&expected)?.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut bytes)).await??;
        assert_eq!(
            serde_cbor::from_slice::<(u64, Option<UpdateResult>, u64, Value)>(&bytes)?,
            expected
        );
        Ok(())
    }

    let (mut config, _, _dir) = fixture().await?;
    fs::write(&config.weirs["pasiv"].spec.wasm, example("state")?)?;
    config.static_tokens.insert(
        "reader".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_reader")),
            weirs: [("pasiv".into(), "pasiv".into())].into(),
        },
    );
    let app = Server::open(config.clone()).await?;
    let token = scoped(&app, "static_reader", "pasiv").await?;
    let grant = issue(&app, "state", pasiv_upstream(&token), Null, Null, 65536).await?;
    let other = issue(&app, "state", pasiv_upstream(&token), Null, Null, 65536).await?;
    let node = app.authenticate(&grant).await.unwrap().instance;
    let (mut a, left) = tokio::io::duplex(1024);
    let (mut b, right) = tokio::io::duplex(1024);
    let first = tokio::spawn(transport::tunnel(
        left,
        app.clone(),
        node.clone(),
        digest(&grant),
    ));
    let second = tokio::spawn(transport::tunnel(right, app.clone(), node, digest(&grant)));
    exchange(&mut a, Null, (0, None, 0, Null)).await?;
    exchange(&mut b, Integer(1), (0, Some(Success), 1, Integer(1))).await?;
    exchange(&mut b, Integer(2), (1, Some(Success), 2, Integer(2))).await?;
    exchange(&mut a, Integer(3), (2, Some(Conflict), 2, Integer(2))).await?;
    exchange(&mut a, Integer(4), (2, Some(Success), 3, Integer(4))).await?;
    drop((a, b));
    first.await??;
    second.await??;
    drop(app);
    let app = Server::open(config).await?;
    for (token, revision, state) in [(grant, 3u64, Integer(4)), (other, 0, Null)] {
        let node = app.authenticate(&token).await.unwrap().instance;
        let response = transport::single(app.clone(), node, digest(&token), vec![0xf6]).await?;
        assert_eq!(
            response,
            UpstreamResponse::Data(serde_cbor::to_vec(&(
                revision,
                None::<UpdateResult>,
                revision,
                state
            ))?)
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn private_weir_logs() -> Result<()> {
    use weirwall_weir::Value::Null;
    let (mut config, _, _dir) = fixture().await?;
    let spec = config.weirs.get_mut("pasiv").unwrap();
    fs::write(&spec.spec.wasm, example("log")?)?;
    spec.log_token_sha256 =
        Some(base64::engine::general_purpose::STANDARD.encode(digest("log_root")));
    config.static_tokens.insert(
        "reader".into(),
        StaticToken {
            token_sha256: base64::engine::general_purpose::STANDARD.encode(digest("static_reader")),
            weirs: [("pasiv".into(), "pasiv".into())].into(),
        },
    );
    let app = Server::open(config.clone()).await?;
    let pair = Pair::new(&config);
    let (sub, credentials) = app
        .provider
        .as_ref()
        .unwrap()
        .login(
            &app.client,
            "https://weirwall.test/callback",
            "test-code",
            &secret(""),
            60,
        )
        .await
        .unwrap();
    {
        let mut store = app.store.lock().await;
        let access = pending(&mut store, &pair)?;
        let user = store.user(sub);
        assert!(store.login(&user, credentials, access)?);
    }
    let root = scoped(&app, &pair.access_token, "pasiv").await?;
    let static_root = scoped(&app, "static_reader", "pasiv").await?;
    let url = start(TcpListener::bind("127.0.0.1:0").await?, router(app.clone())).await;
    let registration = RegisterWeir {
        keepalive_seconds: None,
        ttl_seconds: None,
        spec: WeirSpec {
            wasm: example("log")?.into(),
            upstreams: pasiv_upstream(&root),
            memory_size: 65536,
            configuration: Null,
            secrets: Null,
        },
    };
    let issued = app
        .client
        .post(format!("{url}/weir"))
        .body(serde_cbor::to_vec(&registration)?)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let grant = issued["token"].as_str().unwrap();
    let reader = issued["log_token"].as_str().unwrap();
    let leaf = issue(&app, "proxy", pasiv_upstream(grant), Null, Null, 65536).await?;
    let read = |token: &str, after: u64| {
        app.client
            .get(format!("{url}/weir/logs?after={after}"))
            .bearer_auth(token)
            .send()
    };
    let record = json!({"sub":"forged", "items":[1,true]});
    let body = serde_cbor::to_vec(&record)?;
    let invoke = |token: &str| {
        app.client
            .post(format!("{url}/call"))
            .bearer_auth(token)
            .body(body.clone())
            .send()
    };
    let before = store::now_ms();
    assert_eq!(
        invoke(&leaf).await?.error_for_status()?.bytes().await?,
        body
    );
    for token in [
        &root[..],
        grant,
        &leaf,
        "log_invalid",
        &static_root,
        "static_reader",
    ] {
        assert_eq!(read(token, 0).await?.status(), Status::UNAUTHORIZED);
    }
    assert_eq!(invoke(reader).await?.status(), Status::UNAUTHORIZED);
    assert_eq!(read("log_root", 0).await?.status(), Status::NO_CONTENT);
    assert_eq!(
        invoke(&static_root)
            .await?
            .error_for_status()?
            .bytes()
            .await?,
        body
    );
    for (token, caller, expected_sub) in [
        (reader, &leaf, Some("alice")),
        ("log_root", &static_root, None),
    ] {
        let response = read(token, 0).await?.error_for_status()?;
        assert_eq!(response.headers()["content-encoding"], "zstd");
        assert_eq!(response.headers()["weirwall-log-sequence"], "1");
        let bytes = zstd::decode_all(&response.bytes().await?[..])?;
        let entry: BTreeMap<String, weirwall_weir::Value> = serde_cbor::from_slice(&bytes)?;
        assert_eq!(
            entry["weir_id"],
            weirwall_weir::Value::Bytes(digest(caller).to_vec())
        );
        assert_eq!(
            entry.get("sub"),
            expected_sub
                .map(|s| weirwall_weir::Value::Text(s.into()))
                .as_ref()
        );
        assert_eq!(entry["record"], serde_cbor::from_slice(&body)?);
        assert!(
            matches!(entry["timestamp"], weirwall_weir::Value::Integer(t) if (before..=store::now_ms()).contains(&(t as u64)))
        );
        assert_eq!(read(token, 1).await?.status(), Status::NO_CONTENT);
    }
    let node = app.authenticate(grant).await.unwrap().instance;
    let (mut client, server) = tokio::io::duplex(1024);
    client.write_all(&body).await?;
    transport::tunnel(server, app.clone(), node.clone(), digest(grant)).await?;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await?;
    assert_eq!(reply, body);
    let response = read(reader, 1).await?.error_for_status()?;
    assert_eq!(response.headers()["weirwall-log-sequence"], "2");
    let bytes = zstd::decode_all(&response.bytes().await?[..])?;
    let entry: BTreeMap<String, weirwall_weir::Value> = serde_cbor::from_slice(&bytes)?;
    assert_eq!(
        entry["weir_id"],
        weirwall_weir::Value::Bytes(digest(grant).to_vec())
    );

    rusqlite::Connection::open(&config.database)?.execute_batch(
        "CREATE TRIGGER fail_log BEFORE INSERT ON weir_logs BEGIN SELECT RAISE(ABORT,'full'); END;",
    )?;
    // The guest queued Respond before Log. No response may escape on failure.
    assert_eq!(invoke(grant).await?.status(), Status::INTERNAL_SERVER_ERROR);
    let (mut client, server) = tokio::io::duplex(1024);
    client.write_all(&body).await?;
    transport::tunnel(server, app.clone(), node, digest(grant)).await?;
    reply.clear();
    client.read_to_end(&mut reply).await?;
    assert_eq!(
        serde_cbor::from_slice::<Value>(&reply)?,
        json!({"code":500,"error":"log write failed"})
    );
    assert_eq!(read(reader, 2).await?.status(), Status::NO_CONTENT);
    assert_eq!(
        app.store.lock().await.revoke(digest(grant))?,
        Status::NO_CONTENT
    );
    assert_eq!(read(reader, 0).await?.status(), Status::OK);
    // The unscoped session retains access after revocation, with its own cursor.
    for after in 0..2 {
        let owner = read(&pair.access_token, after).await?.error_for_status()?;
        assert_eq!(
            owner.headers()["weirwall-log-sequence"],
            (after + 1).to_string()
        );
        assert_eq!(
            owner.bytes().await?,
            read(reader, after).await?.bytes().await?
        );
    }
    assert_eq!(
        read(&pair.access_token, 2).await?.status(),
        Status::NO_CONTENT
    );
    app.store.lock().await.logout(digest(&pair.access_token))?;
    assert_eq!(
        read(&pair.access_token, 0).await?.status(),
        Status::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn subject_log_isolation_and_upgrade() -> Result<()> {
    let (config, _, _dir) = fixture().await?;
    let mut store = Store::open(&config)?;
    let mut sessions = Vec::new();
    let mut batches = Vec::new();
    for sub in ["alice", "bob"] {
        let pair = Pair::new(&config);
        let access = pending(&mut store, &pair)?;
        assert_eq!(store.subject_logs(access, 0)?, Err(Status::UNAUTHORIZED));
        let user = store.user(sub.into());
        let credentials = oauth::Credentials {
            refresh: "refresh".into(),
            access: oauth::AccessToken::new("access".into(), None),
            claims: None,
        };
        assert!(store.login(&user, credentials, access)?);
        let record = serde_cbor::to_vec(&json!({"sub":sub,"record":{"sub":"alice"}}))?;
        let batch = zstd::bulk::compress(&record, 3)?;
        store.append_logs(1, Some(&user), batch.clone())?;
        sessions.push(access);
        batches.push(batch);
    }
    let check = |store: &Store| -> Result<()> {
        for (&hash, batch) in sessions.iter().zip(&batches) {
            assert_eq!(store.subject_logs(hash, 0)?, Ok(Some((1, batch.clone()))));
            assert_eq!(store.subject_logs(hash, 1)?, Ok(None));
        }
        Ok(())
    };
    check(&store)?;
    drop(store);
    // Simulate a database from before subject reads were supported.
    rusqlite::Connection::open(&config.database)?.execute_batch("DROP TABLE subject_logs")?;
    check(&Store::open(&config)?)
}

async fn test_login(app: &App) -> Pair {
    let pair = Pair::new(&app.config);
    let (sub, credentials) = app
        .provider
        .as_ref()
        .unwrap()
        .login(
            &app.client,
            "https://weirwall.test/callback",
            "test-code",
            &secret(""),
            60,
        )
        .await
        .unwrap();
    let mut store = app.store.lock().await;
    let access = pending(&mut store, &pair).unwrap();
    let user = store.user(sub);
    assert!(store.login(&user, credentials, access).unwrap());
    pair
}

#[tokio::test]
#[ignore = "requires KVM and release wasm examples"]
async fn fork_registrations() -> Result<()> {
    use weirwall_weir::Value::{Null, Text};
    async fn call(app: &App, token: &str, id: &str) -> Result<UpstreamResponse> {
        let node = app.authenticate(token).await.unwrap().instance;
        transport::single(app.clone(), node, digest(token), serde_cbor::to_vec(&id)?).await
    }
    async fn provision(app: &App, token: &str, id: &str) -> Result<String> {
        let UpstreamResponse::Data(bytes) = call(app, token, id).await? else {
            anyhow::bail!("fork failed")
        };
        Ok(serde_cbor::from_slice(&bytes)?)
    }

    let (mut config, _, _dir) = fixture().await?;
    fs::write(&config.weirs["pasiv"].spec.wasm, example("fork")?)?;
    config.weirs.get_mut("pasiv").unwrap().spec.configuration = Text("config".into());
    config.weirs.get_mut("pasiv").unwrap().spec.secrets = Text("secret".into());
    let app = Server::open(config.clone()).await?;
    let pair = test_login(&app).await;
    let root = scoped(&app, &pair.access_token, "pasiv").await?;
    let first = provision(&app, &root, "a").await?;
    let second = provision(&app, &root, "b").await?;
    assert_ne!(first, second);
    let proxy = issue(&app, "proxy", pasiv_upstream(&root), Null, Null, 65536).await?;
    let nested = provision(&app, &proxy, "c").await?;
    let grant = issue(&app, "fork", pasiv_upstream(&first), Null, Null, 65536).await?;
    let descendant = provision(&app, &grant, "d").await?;
    drop(app);
    let app = Server::open(config.clone()).await?;
    let parent = app.authenticate(&root).await.unwrap().instance;
    let child = app.authenticate(&first).await.unwrap().instance;
    assert_eq!(child.env.configuration, parent.env.configuration);
    assert_eq!(child.env.secrets, parent.env.secrets);
    assert_eq!(
        child.env.user.as_ref().unwrap().sub,
        parent.env.user.as_ref().unwrap().sub
    );
    assert_eq!(parent.env.shared.current.read().unwrap().value, Null);
    assert_eq!(child.env.shared.current.read().unwrap().revision, 0);
    for (token, id) in [
        (&first, "a"),
        (&second, "b"),
        (&nested, "c"),
        (&descendant, "d"),
    ] {
        assert_eq!(
            call(&app, token, id).await?,
            UpstreamResponse::Data(serde_cbor::to_vec(&id)?)
        );
        assert!(matches!(
            call(&app, token, "other").await?,
            UpstreamResponse::Denied { code: 403, .. }
        ));
    }
    let live = app.authenticate(&descendant).await.unwrap();
    let next = Pair::new(&config);
    assert!(
        app.store
            .lock()
            .await
            .rotate(digest(&pair.refresh_token), &next)?
    );
    assert!(!live.lifetime.valid());
    for token in [&first, &second, &grant, &descendant] {
        assert!(app.authenticate(token).await.is_err());
    }
    // A configured upstream called through a grant follows that grant.
    assert!(app.authenticate(&nested).await.is_ok());
    assert_eq!(
        app.store.lock().await.revoke(digest(&proxy))?,
        Status::NO_CONTENT
    );
    assert!(app.authenticate(&nested).await.is_err());
    let renewed = scoped(&app, &next.access_token, "pasiv").await?;
    let last = provision(&app, &renewed, "e").await?;
    app.store.lock().await.logout(digest(&next.access_token))?;
    assert!(app.authenticate(&last).await.is_err());
    Ok(())
}

#[tokio::test]
async fn fork_scope_expiry_and_limits() -> Result<()> {
    use weirwall_weir::Value::{Bytes, Null};
    let (mut config, _dir) = expiry_fixture().await?;
    // Reopen a database with the pre-fork module constraint.
    drop(Store::open(&config)?);
    let db = rusqlite::Connection::open(&config.database)?;
    db.execute_batch("DROP TABLE forks; ALTER TABLE weirs ALTER COLUMN module SET NOT NULL")?;
    let app = Server::open(config.clone()).await?;
    let caller = scoped(&app, "static_client", connect::NAME).await?;
    let source = app.authenticate(&caller).await.unwrap().instance;
    let mut store = app.store.lock().await;
    let fork = |store: &mut Store, state| store.fork(digest(&caller), &[], &source, state, &config);
    assert_eq!(
        fork(&mut store, Bytes(vec![0; weirwall_weir::MAX_ENV]))?
            .unwrap_err()
            .code,
        400
    );
    let token = fork(&mut store, Null)?.unwrap();
    let access = store.lookup(digest(&token)).unwrap();
    let second = fork(&mut store, Null)?.unwrap();
    assert!(store.lookup(digest(&second)).is_ok());
    assert!(db.query_row(
        "SELECT expires_ms = expires * 1000 FROM weirs JOIN static_scopes
        WHERE token_hash=? AND hash=?",
        rusqlite::params![digest(&token), digest(&caller)],
        |row| row.get::<_, bool>(0)
    )?);
    db.execute("UPDATE weirs SET expires_ms=0", [])?;
    store.expire()?;
    assert!(!access.lifetime.valid());
    assert!(store.lookup(digest(&token)).is_err());
    let replacement = fork(&mut store, Null)?.unwrap();
    drop(store);
    drop(app);
    config.static_tokens.clear();
    let app = Server::open(config).await?;
    assert!(app.authenticate(&replacement).await.is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM weirs", [], |row| row
            .get::<_, usize>(0))?,
        0
    );
    Ok(())
}
