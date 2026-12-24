mod compiler;
mod connect;
mod fair;
mod login;
mod oauth;
mod policy;
mod pressure;
mod store;
#[cfg(test)]
mod tests;
mod transport;

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{HeaderMap, StatusCode as Status, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper_util::rt::TokioIo;
use policy::{Env, Instance, LIMIT};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use store::{Access, Store};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::{Mutex, Semaphore},
};
use weirwall_weir::{RegisterWeir, Value as Cbor, WeirSpec};

#[derive(Clone, Deserialize)]
struct Weir {
    #[serde(flatten)]
    spec: WeirSpec<PathBuf, String, Option<u32>>,
    log_token_sha256: Option<String>,
}

const UNIX_SOCKET: &str = "builtin:unixsocket";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticToken {
    token_sha256: String,
    #[serde(deserialize_with = "static_weirs")]
    weirs: BTreeMap<String, String>,
}

fn static_weirs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Weirs {
        Names(Vec<String>),
        Aliases(BTreeMap<String, String>),
    }
    Ok(match Weirs::deserialize(deserializer)? {
        Weirs::Names(names) => names.into_iter().map(|name| (name.clone(), name)).collect(),
        Weirs::Aliases(aliases) => aliases,
    })
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: Option<SocketAddr>,
    #[serde(default)]
    public_url: String,
    oidc: Option<oauth::Config>,
    #[serde(default)]
    weirs: BTreeMap<String, Weir>,
    #[serde(default)]
    static_tokens: BTreeMap<String, StaticToken>,
    database: PathBuf,
    key_file: PathBuf,
    #[serde(default)]
    claims_ttl_seconds: u32,
    #[serde(default)]
    access_ttl_seconds: u32,
    #[serde(default)]
    refresh_ttl_seconds: u32,
}

impl Config {
    fn oidc_allows(&self, name: &str) -> bool {
        self.oidc
            .as_ref()
            .is_some_and(|oidc| oidc.weirs.contains(name))
    }
}

const MAX_CONFIGURATION: usize = 256 << 10;
const PREFIX: &str = "weirwall_";

struct Server {
    config: Config,
    store: Arc<Mutex<Store>>,
    client: reqwest::Client,
    provider: Option<oauth::Provider>,
    builds: Arc<Semaphore>,
    building: Mutex<std::collections::HashMap<[u8; 32], Arc<Mutex<()>>>>,
}
type App = Arc<Server>;
type Http<T> = Result<T, Status>;

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token).into()
}

fn bearer(headers: &HeaderMap) -> Http<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty())
        .map(|(_, token)| token)
        .ok_or(Status::UNAUTHORIZED)
}

fn valid_weir_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

// Validate the graph before opening any sandboxes. Resolve leaves first.
fn root_order(config: &Config) -> Result<Vec<String>> {
    let mut pending = BTreeSet::new();
    for (name, weir) in &config.weirs {
        let spec = &weir.spec;
        ensure!(valid_weir_name(name), "invalid weir name {name:?}");
        ensure!(spec.upstreams.len() <= 128, "too many upstreams for {name}");
        for (alias, target) in &spec.upstreams {
            ensure!(!alias.is_empty(), "empty upstream name for {name}");
            ensure!(
                target == connect::NAME || config.weirs.contains_key(target),
                "unknown upstream {target:?} for {name}"
            );
        }
        pending.insert(name.clone());
    }
    let mut order = Vec::new();
    let mut depth = BTreeMap::from([(connect::NAME.to_owned(), 1)]);
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|name| {
            let targets = &config.weirs[name].spec.upstreams;
            if !targets.values().all(|target| depth.contains_key(target)) {
                return true;
            }
            let level = targets
                .values()
                .map(|target| depth[target])
                .max()
                .unwrap_or(0)
                + 1;
            depth.insert(name.clone(), level);
            order.push(name.clone());
            false
        });
        ensure!(
            pending.len() < before,
            "cycle in weir upstreams: {pending:?}"
        );
    }
    ensure!(
        depth.values().all(|d| *d <= 129),
        "weir graph exceeds operation budget"
    );
    Ok(order)
}

async fn load_roots(config: &mut Config, store: &Store) -> Result<BTreeMap<String, Arc<Instance>>> {
    for token in config.static_tokens.values() {
        for alias in token.weirs.keys() {
            ensure!(
                alias == connect::NAME || valid_weir_name(alias),
                "invalid weir name {alias:?}"
            );
        }
    }
    for name in config.oidc.iter().flat_map(|o| &o.weirs).chain(
        config
            .static_tokens
            .values()
            .flat_map(|token| token.weirs.values()),
    ) {
        ensure!(
            name == connect::NAME || config.weirs.contains_key(name),
            "unknown weir {name:?}"
        );
    }
    let mut roots = BTreeMap::from([(
        connect::NAME.to_owned(),
        Instance::bind(
            Arc::new(policy::Runtime::Connect),
            BTreeMap::new(),
            Env::default(),
        ),
    )]);
    let mut runtimes = BTreeMap::<_, Arc<policy::Runtime>>::new();
    for name in root_order(config)? {
        let spec = &mut config.weirs.get_mut(&name).unwrap().spec;
        if spec.wasm.as_os_str() == UNIX_SOCKET {
            let Cbor::Text(path) = &spec.configuration else {
                anyhow::bail!("expected a socket path for {name}");
            };
            ensure!(
                !path.is_empty() && !path.contains('\0'),
                "invalid socket path for {name}"
            );
            ensure!(
                spec.upstreams.is_empty()
                    && spec.memory_size.is_none()
                    && spec.secrets == Cbor::Null,
                "unixsocket {name} only accepts configuration"
            );
            roots.insert(
                name,
                Instance::bind(
                    Arc::new(policy::Runtime::UnixSocket(path.into())),
                    BTreeMap::new(),
                    Env::default(),
                ),
            );
            continue;
        }
        let size = spec
            .memory_size
            .with_context(|| format!("missing memory_size for {name}"))?;
        let upstreams = spec
            .upstreams
            .iter()
            .map(|(alias, target)| (alias.clone(), roots[target].clone()))
            .collect();
        let env = Env {
            user: None,
            configuration: Some(std::mem::replace(&mut spec.configuration, Cbor::Null)),
            secrets: Some(std::mem::replace(&mut spec.secrets, Cbor::Null)),
            shared: store.root_state(&name)?,
        };
        env.encode(&env.shared.current.read().unwrap())?;
        let key = (spec.wasm.clone(), size as usize);
        let runtime = match runtimes.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.get().clone(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let (path, size) = entry.key();
                ensure!(
                    fs::metadata(path)
                        .with_context(|| format!("reading {}", path.display()))?
                        .is_file(),
                    "{} is not a file",
                    path.display()
                );
                let path = path.clone();
                let runtime = policy::Runtime::lazy(*size, move || {
                    fs::read(&path).with_context(|| format!("reading {}", path.display()))
                })?;
                entry.insert(runtime.clone());
                runtime
            }
        };
        roots.insert(name, Instance::bind(runtime, upstreams, env));
    }
    Ok(roots)
}

impl Server {
    async fn open(mut config: Config) -> Result<App> {
        let client = client()?;
        ensure!(
            config.access_ttl_seconds > 0,
            "access_ttl_seconds must be positive"
        );
        let provider = if let Some(oidc) = &config.oidc {
            ensure!(
                config.claims_ttl_seconds > 0
                    && config.refresh_ttl_seconds > config.access_ttl_seconds
            );
            let public_url = oauth::validate_url(&config.public_url)?;
            ensure!(
                public_url.origin().ascii_serialization() == config.public_url,
                "public_url must be an origin without a trailing slash"
            );
            Some(oidc.discover(&client).await?)
        } else {
            None
        };
        let mut store = Store::open(&config)?;
        let roots = load_roots(&mut config, &store).await?;
        store.restore(roots, &config).await?;
        let mut expiry = store.expiry_schedule();
        let app = Arc::new(Self {
            config,
            store: Arc::new(Mutex::new(store)),
            client,
            provider,
            builds: Arc::new(Semaphore::new(2)),
            building: Mutex::default(),
        });
        // Sleep until the earliest deadline or a schedule change. A sleeping
        // task must not keep the server or its database lock alive.
        let weak = Arc::downgrade(&app);
        tokio::spawn(async move {
            loop {
                let deadline = *expiry.borrow_and_update();
                let Some(t) = deadline else {
                    if expiry.changed().await.is_err() {
                        break;
                    }
                    continue;
                };
                let delay = Duration::from_millis(t.saturating_sub(store::now_ms()));
                match tokio::time::timeout(delay, expiry.changed()).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(_)) => break,
                    Err(_) => {
                        let Some(server) = weak.upgrade() else { break };
                        if server.database(Store::expire).await.is_err() {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        });
        Ok(app)
    }

    async fn database<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Http<T> {
        let mut store = self.store.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || f(&mut store))
            .await
            .map_err(|_| Status::INTERNAL_SERVER_ERROR)?
            .map_err(|e| {
                eprintln!("store: {e}");
                Status::INTERNAL_SERVER_ERROR
            })
    }

    // Refresh all distinct roots before admitting work, including mixed-user
    // policies whose own environment intentionally has no user.
    async fn ensure_current(self: &App, node: &Instance) -> Http<()> {
        for user in &node.subjects {
            self.ensure_user(user.clone()).await?;
        }
        Ok(())
    }

    async fn ensure_user(self: &App, user: Arc<policy::User>) -> Http<()> {
        if user.fresh() {
            return Ok(());
        }
        // Once the provider could have rotated a token, finish the operation
        // even if the request that triggered it is cancelled.
        let app = self.clone();
        tokio::spawn(async move {
            let _guard = user.refresh.lock().await;
            if user.fresh() {
                return Ok(());
            }
            let result = app.refresh_provider(&user).await;
            if matches!(result, Err(Status::UNAUTHORIZED)) {
                let user = user.clone();
                app.database(move |store| store.disable(&user)).await?;
            }
            result
        })
        .await
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?
    }

    async fn refresh_provider(&self, user: &Arc<policy::User>) -> Http<()> {
        let sub = user.sub.clone();
        let mut credentials = self
            .database(move |store| store.credentials(&sub))
            .await?
            .ok_or(Status::UNAUTHORIZED)?;
        let provider = self.provider.as_ref().ok_or(Status::UNAUTHORIZED)?;
        let ttl = self.config.claims_ttl_seconds;
        let mut info = None;
        if credentials
            .access
            .expires
            .map_or(credentials.claims.is_none(), |exp| exp > oauth::now())
        {
            match provider
                .userinfo(&self.client, &credentials.access, ttl)
                .await
            {
                Err(Status::UNAUTHORIZED) => (),
                result => info = Some(result?),
            }
        }
        let (sub, claims) = if let Some(info) = info {
            info
        } else {
            let tokens = provider.refresh(&self.client, &credentials.refresh).await?;
            if let Some(rotated) = tokens.refresh_token {
                credentials.refresh = rotated;
            }
            credentials.access = oauth::AccessToken::new(tokens.access_token, tokens.expires_in);
            credentials.claims = None;
            let pending = credentials.clone();
            let user = user.clone();
            self.database(move |store| store.save(&user, pending))
                .await?;
            provider
                .userinfo(&self.client, &credentials.access, ttl)
                .await?
        };
        if sub != user.sub {
            return Err(Status::UNAUTHORIZED);
        }
        credentials.claims = Some(claims);
        let user = user.clone();
        self.database(move |store| store.save(&user, credentials))
            .await
    }

    async fn authenticate(self: &App, token: &str) -> Http<Access> {
        let hash = digest(token);
        let access = if token.starts_with(PREFIX) {
            self.store.lock().await.lookup(hash)?
        } else if token.starts_with("access_") {
            let app = self.clone();
            self.database(move |store| store.session(hash, &app.config))
                .await?
                .ok_or(Status::UNAUTHORIZED)?
        } else {
            return Err(Status::UNAUTHORIZED);
        };
        self.ensure_current(&access.instance).await?;
        // A renewable deadline can belong to any ancestor of this grant.
        if token.starts_with(PREFIX) && self.store.lock().await.expiry_due() {
            self.database(Store::expire).await?;
        }
        if !access.lifetime.valid() {
            return Err(Status::UNAUTHORIZED);
        }
        Ok(access)
    }
}

fn secret(prefix: &str) -> String {
    format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
    )
}

#[derive(serde::Serialize)]
struct Pair {
    access_token: String,
    refresh_token: String,
    expires_in: u32,
    #[serde(skip)]
    access_exp: u64,
    #[serde(skip)]
    refresh_exp: u64,
}

impl Pair {
    fn new(config: &Config) -> Self {
        let now = oauth::now();
        Self {
            access_token: secret("access_"),
            refresh_token: secret("refresh_"),
            expires_in: config.access_ttl_seconds,
            access_exp: now + u64::from(config.access_ttl_seconds),
            refresh_exp: now + u64::from(config.refresh_ttl_seconds),
        }
    }
}

async fn refresh(State(app): State<App>, headers: HeaderMap) -> Http<Json<Pair>> {
    let hash = digest(bearer(&headers)?);
    let user = app
        .database(move |store| store.refresh_user(hash))
        .await?
        .ok_or(Status::UNAUTHORIZED)?;
    app.ensure_user(user).await?;
    let pair = Pair::new(&app.config);
    app.database(move |store| Ok(store.rotate(hash, &pair)?.then_some(Json(pair))))
        .await?
        .ok_or(Status::UNAUTHORIZED)
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> Http<Status> {
    let hash = digest(bearer(&headers)?);
    app.database(move |store| store.logout(hash)).await
}

fn registration_data_size(value: &weirwall_weir::Value) -> Http<usize> {
    if value == &weirwall_weir::Value::Null {
        return Ok(0);
    }
    Ok(serde_cbor::to_vec(value)
        .map_err(|_| Status::BAD_REQUEST)?
        .len())
}

async fn delegate(State(app): State<App>, body: Bytes) -> Http<impl IntoResponse> {
    let mut registration: RegisterWeir =
        serde_cbor::from_slice(&body).map_err(|_| Status::BAD_REQUEST)?;
    let size = registration.spec.memory_size as usize;
    if !(1..=128).contains(&registration.spec.upstreams.len())
        || size > policy::MAX_MEMORY
        || registration.spec.wasm.len() > LIMIT
        || registration_data_size(&registration.spec.configuration)?
            + registration_data_size(&registration.spec.secrets)?
            > MAX_CONFIGURATION
    {
        return Err(Status::BAD_REQUEST);
    }
    let mut parents = BTreeMap::new();
    for (name, token) in std::mem::take(&mut registration.spec.upstreams) {
        if name.is_empty() {
            return Err(Status::BAD_REQUEST);
        }
        parents.insert(name, app.authenticate(&token).await?);
    }

    let permit = app
        .builds
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    // Wait for a simultaneous registration of these bytes to commit before lookup.
    // The digest only coordinates builds. Store compares the complete assemblies.
    let key: [u8; 32] = Sha256::digest(&registration.spec.wasm).into();
    let build = {
        let mut building = app.building.lock().await;
        building.retain(|_, lock| Arc::strong_count(lock) > 1);
        building.entry(key).or_default().clone()
    };
    let _guard = build.lock_owned().await;
    let cached = app
        .store
        .lock()
        .await
        .runtime(&registration.spec.wasm)
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
    let (runtime, registration, _permit) = match cached {
        Some(runtime) => (runtime, registration, permit),
        None => {
            let (result, registration, permit) = tokio::task::spawn_blocking(move || {
                (
                    policy::compile(&registration.spec.wasm),
                    registration,
                    permit,
                )
            })
            .await
            .map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
            let module = result.map_err(|_| Status::BAD_REQUEST)?;
            let runtime = policy::Runtime::new(module, size)
                .await
                .map_err(|_| Status::FORBIDDEN)?;
            (runtime, registration, permit)
        }
    };
    let token = secret(PREFIX);
    let hash = digest(&token);
    let log_token = secret("log_");
    let log_hash = digest(&log_token);
    let status = app
        .database(move |store| store.insert(hash, log_hash, registration, runtime, parents))
        .await?;
    if status != Status::OK {
        return Err(status);
    }
    Ok(Json(
        serde_json::json!({"token":token, "log_token":log_token}),
    ))
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    after: u64,
}

async fn logs(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> Http<Response> {
    let token = bearer(&headers)?;
    let hash = digest(token);
    let read = if token.starts_with("log_") {
        Store::logs
    } else if token.starts_with("access_") {
        Store::subject_logs
    } else {
        return Err(Status::UNAUTHORIZED);
    };
    let after = i64::try_from(query.after).map_err(|_| Status::BAD_REQUEST)?;
    let Some((sequence, bytes)) = app
        .database(move |store| read(store, hash, after))
        .await??
    else {
        return Ok(Status::NO_CONTENT.into_response());
    };
    Ok((
        [
            ("content-type", "application/cbor-seq".to_owned()),
            ("content-encoding", "zstd".to_owned()),
            ("weirwall-log-sequence", sequence.to_string()),
        ],
        bytes,
    )
        .into_response())
}

fn weir_hash(headers: &HeaderMap) -> Http<[u8; 32]> {
    let token = bearer(headers)?;
    if !token.starts_with(PREFIX) {
        return Err(Status::UNAUTHORIZED);
    }
    Ok(digest(token))
}

async fn keepalive(State(app): State<App>, headers: HeaderMap) -> Http<Status> {
    let hash = weir_hash(&headers)?;
    app.database(move |store| store.keepalive(hash)).await
}

async fn revoke(State(app): State<App>, headers: HeaderMap) -> Http<Status> {
    let hash = weir_hash(&headers)?;
    app.database(move |store| store.revoke(hash)).await
}

async fn call_body(mut body: axum::body::Body) -> Http<Vec<u8>> {
    use http_body_util::BodyExt;
    let mut bytes = Vec::new();
    let mut deadline = tokio::time::Instant::now() + transport::IDLE;
    while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
        .await
        .map_err(|_| Status::REQUEST_TIMEOUT)?
    {
        if let Ok(data) = frame.map_err(|_| Status::PAYLOAD_TOO_LARGE)?.into_data()
            && !data.is_empty()
        {
            if data.len() > LIMIT - bytes.len() {
                return Err(Status::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&data);
            deadline = tokio::time::Instant::now() + transport::IDLE;
        }
    }
    Ok(bytes)
}

async fn call(State(app): State<App>, headers: HeaderMap, request: Request) -> Http<Response> {
    use weirwall_weir::UpstreamResponse;
    let token = bearer(&headers)?;
    let access = app.authenticate(token).await?;
    let weir_id = digest(token);
    let _slot = access
        .instance
        .branch
        .admit()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    let response = tokio::select! {
        biased;
        _ = access.lifetime.ended() => return Err(Status::UNAUTHORIZED),
        result = async {
            let body = call_body(request.into_body()).await?;
            transport::single(app.clone(), access.instance, weir_id, body).await.map_err(|_| Status::FORBIDDEN)
        } => result?,
    };
    match response {
        UpstreamResponse::Data(bytes) => {
            Ok(([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response())
        }
        UpstreamResponse::Denied { code, message } => {
            let status = Status::from_u16(code).map_err(|_| Status::FORBIDDEN)?;
            Ok((status, message).into_response())
        }
        UpstreamResponse::End | UpstreamResponse::Error => Err(Status::FORBIDDEN),
    }
}

const PROTOCOL: &str = "weirwall/1";

async fn stream(State(app): State<App>, mut req: Request) -> Http<Response> {
    let token = bearer(req.headers())?;
    let access = app.authenticate(token).await?;
    let weir_id = digest(token);
    if req
        .headers()
        .get(header::UPGRADE)
        .is_none_or(|v| v != PROTOCOL)
    {
        return Err(Status::UPGRADE_REQUIRED);
    }
    let slot = access
        .instance
        .branch
        .admit()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let _slot = slot;
        if let Ok(io) = upgrade.await {
            tokio::select! {
                biased;
                _ = access.lifetime.ended() => (),
                _ = transport::tunnel(TokioIo::new(io), app.clone(), access.instance, weir_id) => (),
            }
        }
    });
    Ok((
        Status::SWITCHING_PROTOCOLS,
        [(header::CONNECTION, "upgrade"), (header::UPGRADE, PROTOCOL)],
    )
        .into_response())
}

fn router(app: App) -> Router {
    let mut routes = Router::new()
        .route("/session", get(login::identity))
        .route("/session/token", post(login::token));
    if app.provider.is_some() {
        routes = routes
            .route("/session", post(login::begin).delete(logout))
            .route(
                "/login",
                get(login::authorize).head(|| async { Status::METHOD_NOT_ALLOWED }),
            )
            .route("/callback", get(login::callback))
            .route("/session/refresh", post(refresh));
    }
    routes
        .route("/session/keepalive", post(login::keepalive))
        .route(
            "/weir",
            post(delegate)
                .delete(revoke)
                .layer(DefaultBodyLimit::max(LIMIT + MAX_CONFIGURATION + 16384)),
        )
        .route("/weir/logs", get(logs))
        .route("/weir/keepalive", post(keepalive))
        .route("/call", post(call))
        .route("/stream", get(stream))
        .layer(DefaultBodyLimit::max(LIMIT))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                response
                    .headers_mut()
                    .entry(header::REFERRER_POLICY)
                    .or_insert("no-referrer".parse().unwrap());
                response
            },
        ))
        .with_state(app)
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?)
}

fn activated_listeners() -> Result<Vec<std::net::TcpListener>> {
    // Read and clear activation variables before Tokio starts worker threads.
    if env::var("LISTEN_PID").ok().and_then(|pid| pid.parse().ok()) != Some(std::process::id()) {
        return Ok(Vec::new());
    }
    let mut fds = listenfd::ListenFd::from_env();
    (0..fds.len())
        .map(|index| {
            fds.take_tcp_listener(index)
                .with_context(|| format!("invalid systemd TCP socket {index}"))?
                .context("missing systemd socket")
        })
        .collect()
}

async fn listeners(
    address: Option<SocketAddr>,
    activated: Vec<std::net::TcpListener>,
) -> Result<Vec<TcpListener>> {
    if let Some(address) = address {
        ensure!(
            activated.is_empty(),
            "omit listen when using systemd socket activation"
        );
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("binding {address}"))?;
        return Ok(vec![listener]);
    }
    ensure!(
        !activated.is_empty(),
        "set listen or use systemd socket activation"
    );
    activated
        .into_iter()
        .enumerate()
        .map(|(index, listener)| {
            ensure!(
                socket2::SockRef::from(&listener).is_listener()?,
                "systemd socket {index} is not listening"
            );
            listener.set_nonblocking(true)?;
            Ok(TcpListener::from_std(listener)?)
        })
        .collect()
}

async fn serve_listeners(listeners: Vec<TcpListener>, routes: Router) -> Result<()> {
    let mut servers = tokio::task::JoinSet::new();
    for listener in listeners {
        let routes = routes.clone();
        servers.spawn(async move { axum::serve(listener, routes).await });
    }
    while let Some(result) = servers.join_next().await {
        result??;
    }
    Ok(())
}

#[tokio::main]
async fn serve(path: &str, activated: Vec<std::net::TcpListener>) -> Result<()> {
    let config: Config = serde_json::from_slice(&fs::read(path)?)?;
    let listeners = listeners(config.listen, activated).await?;
    let app = Server::open(config).await?;
    pressure::watch(&app)?;
    serve_listeners(listeners, router(app)).await
}

#[tokio::main]
async fn bridge(url: &str, path: &str) -> Result<()> {
    oauth::validate_url(url)?;
    let token = env::var("WEIRWALL_TOKEN")?;
    let directory = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    ensure!(
        fs::metadata(directory)?.permissions().mode() & 0o077 == 0,
        "bridge socket requires a private directory (mode 0700)"
    );
    let socket = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    run_bridge(url.to_owned(), token, socket).await
}

async fn run_bridge(url: String, token: String, socket: UnixListener) -> Result<()> {
    let client = client()?;
    loop {
        let (local, _) = socket.accept().await?;
        let req = client
            .get(format!("{url}/stream"))
            .version(reqwest::Version::HTTP_11)
            .bearer_auth(&token)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, PROTOCOL);
        tokio::spawn(async move {
            let result = async {
                let response = req.send().await?;
                ensure!(
                    response.status() == Status::SWITCHING_PROTOCOLS
                        && response
                            .headers()
                            .get(header::UPGRADE)
                            .is_some_and(|v| v == PROTOCOL),
                    "upgrade failed ({})",
                    response.status()
                );
                transport::relay(local, response.upgrade().await?).await
            }
            .await;
            if let Err(e) = result {
                eprintln!("bridge: {e}");
            }
        });
    }
}

fn main() -> Result<()> {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--compile-weir")) {
        compiler::worker();
    }
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "serve" => serve(path, activated_listeners()?),
        [cmd, url, path] if cmd == "bridge" => bridge(url, path),
        _ => anyhow::bail!("usage: weirwall serve CONFIG | weirwall bridge URL SOCKET"),
    }
}
