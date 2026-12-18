mod oauth;
mod policy;
#[cfg(test)]
mod tests;
mod transport;

use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode as Status, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper_util::rt::TokioIo;
use policy::{Env, Instance, LIMIT, Module};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use siev_authlet::RegisterAuthlet;
use std::{
    collections::HashMap,
    env, fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::Semaphore,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    pasiv: PathBuf,
    authlet: PathBuf,
    session_size: usize,
    oauth: oauth::Config,
    ttl_seconds: u32,
    max_instances: usize,
}

#[derive(Clone)]
struct Grant {
    instance: Arc<Instance>,
    expires: Instant,
}

struct Server {
    config: Config,
    root: Module,
    sessions: Mutex<HashMap<[u8; 32], Grant>>,
    pending: Mutex<HashMap<String, oauth::Login>>,
    client: reqwest::Client,
    builds: Arc<Semaphore>,
}
type App = Arc<Server>;
type Http<T> = Result<T, Status>;

fn secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token).into()
}

impl Server {
    fn authenticate(&self, headers: &HeaderMap) -> Http<Grant> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(Status::UNAUTHORIZED)?;
        self.sessions
            .lock()
            .unwrap()
            .get(&digest(token))
            .filter(|s| s.expires > Instant::now())
            .cloned()
            .ok_or(Status::UNAUTHORIZED)
    }

    async fn issue(
        &self,
        module: Module,
        parents: Vec<Grant>,
        env: Env,
        size: usize,
    ) -> Http<Json<serde_json::Value>> {
        let expires = parents.iter().map(|p| p.expires).min().unwrap_or_else(|| {
            Instant::now() + Duration::from_secs(self.config.ttl_seconds.into())
        });
        {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.retain(|_, s| s.expires > Instant::now());
            if sessions.len() >= self.config.max_instances {
                return Err(Status::SERVICE_UNAVAILABLE);
            }
        }
        let instance = Instance::new(
            module,
            parents.into_iter().map(|p| p.instance).collect(),
            env,
            size,
        )
        .await
        .map_err(|e| {
            eprintln!("authlet initialization failed: {e}");
            Status::FORBIDDEN
        })?;
        let token = secret();
        let mut sessions = self.sessions.lock().unwrap();
        if expires <= Instant::now() {
            return Err(Status::UNAUTHORIZED);
        }
        if sessions.len() >= self.config.max_instances {
            return Err(Status::SERVICE_UNAVAILABLE);
        }
        sessions.insert(digest(&token), Grant { instance, expires });
        Ok(Json(
            serde_json::json!({"token":token,"expires_in":expires.saturating_duration_since(Instant::now()).as_secs()}),
        ))
    }
}

async fn delegate(State(app): State<App>, body: Bytes) -> Http<impl IntoResponse> {
    let RegisterAuthlet {
        wasm,
        upstreams,
        session_size,
    } = serde_cbor::from_slice(&body).map_err(|_| Status::BAD_REQUEST)?;
    if upstreams.is_empty() || upstreams.len() > 128 || session_size as usize > policy::MAX_SESSION
    {
        return Err(Status::BAD_REQUEST);
    }
    let parents = {
        let sessions = app.sessions.lock().unwrap();
        upstreams
            .iter()
            .map(|token| {
                sessions
                    .get(&digest(token))
                    .filter(|s| s.expires > Instant::now())
                    .cloned()
                    .ok_or(Status::UNAUTHORIZED)
            })
            .collect::<Http<Vec<_>>>()?
    };
    let env = Env::delegated(parents.iter().map(|p| &p.instance.env));
    let permit = app
        .builds
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    // Keep the compiler slot occupied if the HTTP request is cancelled.
    let (result, _permit) = tokio::task::spawn_blocking(move || (policy::compile(&wasm), permit))
        .await
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
    let module = result.map_err(|_| Status::BAD_REQUEST)?;
    app.issue(module, parents, env, session_size as usize).await
}

async fn call(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Http<impl IntoResponse> {
    let session = app.authenticate(&headers)?;
    let bytes = tokio::time::timeout_at(
        session
            .expires
            .min(Instant::now() + Duration::from_secs(30))
            .into(),
        transport::single(&app.config.pasiv, session.instance, body.to_vec()),
    )
    .await
    .map_err(|_| Status::GATEWAY_TIMEOUT)?
    .map_err(|_| Status::FORBIDDEN)?;
    Ok(([(header::CONTENT_TYPE, "application/cbor")], bytes))
}

const PROTOCOL: &str = "pasiv/1";

async fn stream(State(app): State<App>, mut req: Request) -> Http<Response> {
    let session = app.authenticate(req.headers())?;
    if req
        .headers()
        .get(header::UPGRADE)
        .is_none_or(|v| v != PROTOCOL)
    {
        return Err(Status::UPGRADE_REQUIRED);
    }
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(io) = upgrade.await {
            let _ = tokio::time::timeout_at(
                session.expires.into(),
                transport::tunnel(TokioIo::new(io), &app.config.pasiv, session.instance),
            )
            .await;
        }
    });
    Ok((
        Status::SWITCHING_PROTOCOLS,
        [(header::CONNECTION, "upgrade"), (header::UPGRADE, PROTOCOL)],
    )
        .into_response())
}

fn router(app: App) -> Router {
    Router::new()
        .route("/login", get(oauth::login))
        .route("/callback", get(oauth::callback))
        .route(
            "/authlets",
            post(delegate).layer(DefaultBodyLimit::max(LIMIT + 16384)),
        )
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
                    .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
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

async fn serve(path: &str) -> Result<()> {
    let config: Config = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        config.ttl_seconds > 0
            && config.max_instances > 0
            && config.session_size <= policy::MAX_SESSION
    );
    config.oauth.validate()?;
    let root = policy::compile(&fs::read(&config.authlet)?)?;
    let listener = TcpListener::bind(config.listen).await?;
    let app = Arc::new(Server {
        config,
        root,
        sessions: Mutex::default(),
        pending: Mutex::default(),
        client: client()?,
        builds: Arc::new(Semaphore::new(2)),
    });
    axum::serve(listener, router(app)).await?;
    Ok(())
}

async fn bridge(url: &str, path: &str) -> Result<()> {
    oauth::validate_url(url)?;
    let token = env::var("SIEV_TOKEN")?;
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

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "serve" => serve(path).await,
        [cmd, url, path] if cmd == "bridge" => bridge(url, path).await,
        _ => anyhow::bail!("usage: siev serve CONFIG | siev bridge URL SOCKET"),
    }
}
