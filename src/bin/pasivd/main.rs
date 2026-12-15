mod import;
mod locks;
mod net;
mod ops;
mod pressure;
mod runtime;
mod store;
use anyhow::{Context, Result, bail, ensure};
use pasiv::{catalog::*, *};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use store::*;
use tiny_http::{Request, Response};
struct Session {
    scope: String,
    stream: UnixStream,
    last: Instant,
    launched: Option<(String, String)>,
}
struct Api {
    store: Store,
    local_token_hash: Option<String>,
    sessions: Mutex<HashMap<String, Session>>,
}
fn header<'a>(r: &'a Request, k: &'static str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(k))
        .map(|h| h.value.as_str())
}
fn local_login(dir: &Path, listen: std::net::SocketAddr) -> Result<String> {
    let login = Login {
        url: format!("http://{listen}"),
        token: random(),
        scope: None,
    };
    save(dir, "session", &login)?;
    Ok(hash(login.token.as_bytes()))
}

fn authenticate(c: &Config, local_hash: Option<&str>, token: &str) -> Result<String> {
    if let Some(expected) = local_hash {
        ensure!(hash(token.as_bytes()) == expected, "invalid local login");
        return Ok("pasiv-local".into());
    }
    let client = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .redirects(0)
        .build();
    let mut r = client.post(&c.oauth_url);
    if let Ok(auth) = std::env::var("PASIV_INTROSPECTION_AUTH") {
        r = r.set("Authorization", &auth);
    }
    let v: Value = r.send_form(&[("token", token)])?.into_json()?;
    validate_token(&v, &c.audience)
}
fn validate_token(v: &Value, audience: &str) -> Result<String> {
    if let Some(exp) = v.get("exp") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        ensure!(exp.as_u64().is_some_and(|t| t > now), "expired token");
    }
    ensure!(
        v["active"] == true
            && (v["aud"] == audience
                || v["aud"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == audience))),
        "inactive or wrong audience"
    );
    Ok(v["sub"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("missing subject")?
        .into())
}
impl Api {
    fn access(&self, r: &Request) -> Result<Access> {
        let token = header(r, "Authorization")
            .and_then(|s| s.strip_prefix("Bearer "))
            .context("missing bearer token")?;
        let (user, key) = if token.starts_with("psv_") {
            (None, Some(token))
        } else {
            (
                Some(authenticate(
                    &self.store.config,
                    self.local_token_hash.as_deref(),
                    token,
                )?),
                None,
            )
        };
        self.store
            .state
            .lock()
            .unwrap()
            .auth(user.as_deref(), key, header(r, "X-Pasiv-Scope"))
    }
    fn rpc(&self, r: &mut Request, a: &Access) -> Result<Value> {
        let st = &self.store;
        if r.url() == "/v1/archive" {
            let name = header(r, "X-Pasiv-Name").map(str::to_owned);
            return import::import(st, a, "-", name.as_deref(), false, Some(r.as_reader()));
        }
        ensure!(r.url() == "/v1", "unknown path");
        let mut body = Vec::new();
        r.as_reader().take(262145).read_to_end(&mut body)?;
        ensure!(body.len() <= 262144, "request too large");
        let action: Action = serde_json::from_slice(&body).context("invalid request")?;
        match action {
            Action::Import {
                source,
                name,
                public,
            } => import::import(
                st,
                a,
                &source,
                name.as_deref(),
                public.unwrap_or(true),
                None,
            ),
            Action::Open {
                name,
                command,
                launch_id,
            } => {
                let key = a.path(&name)?;
                let s = st.locks.with(&[], Some(&key), || -> Result<_> {
                    let o = st
                        .state
                        .lock()
                        .unwrap()
                        .objects
                        .get(&key)
                        .cloned()
                        .context("unknown instance")?;
                    ensure!(
                        launch_id.as_ref().is_none_or(|id| id == &o.id),
                        "instance replaced"
                    );
                    let mut s = runtime::channel(st, &o)?;
                    send(&mut s, &Guest::Shell(command))?;
                    ensure!(
                        receive::<bool>(&mut s).context("guest shell unavailable")?,
                        "exec failed"
                    );
                    Ok(s)
                })?;
                let id = random();
                let mut sessions = self.sessions.lock().unwrap();
                ensure!(sessions.len() < 256, "session limit");
                sessions.insert(
                    id.clone(),
                    Session {
                        stream: s,
                        scope: a.scope.clone(),
                        last: Instant::now(),
                        launched: launch_id.map(|id| (name, id)),
                    },
                );
                Ok(json!({"session":id}))
            }
            Action::Exchange {
                session,
                input,
                rows,
                cols,
            } => {
                let mut entry = {
                    let mut sessions = self.sessions.lock().unwrap();
                    ensure!(
                        sessions.get(&session).is_some_and(|s| s.scope == a.scope),
                        "unknown session"
                    );
                    sessions.remove(&session).unwrap()
                };
                send(&mut entry.stream, &Frame { input, rows, cols })?;
                let out: Output = receive(&mut entry.stream)?;
                if out.exit.is_none() {
                    entry.last = Instant::now();
                    self.sessions.lock().unwrap().insert(session, entry);
                }
                Ok(serde_json::to_value(out)?)
            }
            Action::Close { session } => {
                let mut sessions = self.sessions.lock().unwrap();
                if sessions.get(&session).is_some_and(|s| s.scope == a.scope) {
                    sessions.remove(&session);
                }
                Ok(Value::Null)
            }
            other => ops::execute(st, a, other),
        }
    }
    fn handle(&self, mut req: Request) {
        let Ok(a) = self.access(&req) else {
            let _ =
                req.respond(Response::from_string("authentication required").with_status_code(401));
            return;
        };
        if req.method() == &tiny_http::Method::Get && req.url() == "/v1/archive" {
            let db = self.store.state.lock().unwrap();
            let file = header(&req, "X-Pasiv-Name")
                .and_then(|n| db.resolve(&a, Some(n)).ok())
                .and_then(|d| {
                    let dir = self.store.image(&d);
                    require_trusted(&dir).ok()?;
                    File::open(dir.join("image.tar")).ok()
                });
            drop(db);
            if let Some(f) = file {
                let _ = req.respond(Response::from_file(f));
            } else {
                let _ = req.respond(Response::empty(404));
            }
            return;
        }
        if req.method() != &tiny_http::Method::Post {
            let _ = req.respond(Response::empty(405));
            return;
        }
        let response = match self.rpc(&mut req, &a) {
            Ok(v) => Response::from_string(v.to_string()).with_header(
                tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
            ),
            Err(e) => {
                eprintln!("request failed: {e:#}");
                let status = if e.is::<pressure::Busy>() { 503 } else { 400 };
                Response::from_string(e.to_string()).with_status_code(status)
            }
        };
        let _ = req.respond(response);
    }
}
fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let config: Config = toml::from_str(&fs::read_to_string(
        std::env::args()
            .nth(1)
            .context("usage: pasivd CONFIG.toml")?,
    )?)?;
    ensure!(
        config.listen.ip().is_loopback(),
        "bind loopback and use a TLS reverse proxy"
    );
    let local = config.oauth_url == "local";
    if local {
        ensure!(
            config.listen.ip() == std::net::Ipv4Addr::LOCALHOST && config.listen.port() != 0,
            "local login requires 127.0.0.1 and a fixed port"
        );
    } else {
        check_endpoint(&config.oauth_url)?;
        ensure!(!config.audience.is_empty(), "empty OAuth audience");
    }
    net::Address::new(&config, 0)?;
    let store = Store::open(config)?;
    ops::recover(&store)?;
    if let Some(archive) = std::env::var_os("PASIV_INITIAL_IMAGE")
        && store.state.lock().unwrap().images.is_empty()
    {
        import::import(
            &store,
            &Access::personal("pasiv-local"),
            "-",
            Some("default"),
            true,
            Some(&mut File::open(archive)?),
        )
        .context("importing initial image")?;
    }
    let server =
        Arc::new(tiny_http::Server::http(store.config.listen).map_err(|e| anyhow::anyhow!("{e}"))?);
    // Publish a fresh login only after the daemon owns the listening socket.
    let local_token_hash = local
        .then(|| {
            local_login(
                Path::new(LOCAL_SESSION).parent().unwrap(),
                store.config.listen,
            )
        })
        .transpose()?;
    let api = Arc::new(Api {
        store,
        local_token_hash,
        sessions: Mutex::default(),
    });
    let sampler = api.clone();
    std::thread::spawn(move || pressure::sample_guests(&sampler.store));
    let controller = api.clone();
    std::thread::spawn(move || pressure::run(&controller.store));
    for _ in 0..16 {
        let server = server.clone();
        let api = api.clone();
        std::thread::spawn(move || {
            for r in server.incoming_requests() {
                api.handle(r)
            }
        });
    }
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let mut expired = Vec::new();
        api.sessions.lock().unwrap().retain(|_, s| {
            if s.last.elapsed() < Duration::from_secs(30) {
                return true;
            }
            if let Some((name, id)) = &s.launched {
                expired.push((s.scope.clone(), name.clone(), id.clone()));
            }
            false
        });
        for (scope, name, id) in expired {
            let _ = ops::execute(
                &api.store,
                &Access { scope, user: None },
                Action::Stop {
                    name,
                    expected_id: Some(id),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_session_is_private_and_rotates() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let config: Config = toml::from_str(include_str!("../../../pasiv.example.toml"))?;
        let first = local_login(dir.path(), config.listen)?;
        let path = dir.path().join("session");
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        let login: Login = load(&path)?;
        assert_eq!(login.url, format!("http://{}", config.listen));
        assert_eq!(
            authenticate(&config, Some(&first), &login.token)?,
            "pasiv-local"
        );
        assert!(authenticate(&config, Some(&first), "").is_err());
        let next = local_login(dir.path(), config.listen)?;
        assert!(authenticate(&config, Some(&next), &login.token).is_err());
        Ok(())
    }
    #[test]
    fn introspection_requires_an_active_subject_and_audience() {
        let mut token = json!({"active":true,"sub":"alice","aud":["other","pasiv"]});
        assert_eq!(validate_token(&token, "pasiv").unwrap(), "alice");
        assert!(validate_token(&token, "absent").is_err());
        for (field, v) in [
            ("active", json!(false)),
            ("exp", json!(1)),
            ("sub", json!("")),
        ] {
            let old = std::mem::replace(&mut token[field], v);
            assert!(validate_token(&token, "pasiv").is_err());
            token[field] = old;
        }
    }
    #[test]
    fn invalid_config_is_rejected() {
        assert!(toml::from_str::<Config>("root=").is_err());
        let unexpected = format!(
            "{}\nunexpected=true",
            include_str!("../../../pasiv.example.toml")
        );
        assert!(toml::from_str::<Config>(&unexpected).is_err());
    }
}
