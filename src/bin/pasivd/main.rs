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
    io::{BufRead, Read, Seek, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::{PermissionsExt, chown},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use store::*;
use tiny_http::{Request, Response};
const FRONT_UID: u32 = 199999;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    scope: Option<String>,
    name: Option<String>,
    body_len: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    status: u16,
    content_type: Option<String>,
    body_len: u64,
}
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
fn verify_front_account() -> Result<()> {
    let uid = FRONT_UID.to_string();
    let accounts = fs::read_to_string("/etc/passwd")?
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.len() >= 4 && fields[2] == uid)
                .then(|| (fields[0].to_owned(), fields[3].to_owned()))
        })
        .collect::<Vec<_>>();
    let groups = fs::read_to_string("/etc/group")?
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.len() >= 3 && fields[2] == uid).then(|| fields[0].to_owned())
        })
        .collect::<Vec<_>>();
    let account = accounts == [("pasiv-frontend".into(), uid)];
    let group = groups == ["pasiv-frontend"];
    ensure!(
        account && group,
        "reserve UID/GID 199999 for the pasiv-frontend system account"
    );
    Ok(())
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
    fn access(&self, r: &WireRequest) -> Result<Access> {
        let token = r
            .authorization
            .as_deref()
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
            .auth(user.as_deref(), key, r.scope.as_deref())
    }
    fn rpc(&self, r: &WireRequest, body: &mut dyn Read, a: &Access) -> Result<Value> {
        let st = &self.store;
        if r.path == "/v1/archive" {
            return import::import(st, a, "-", r.name.as_deref(), false, Some(body));
        }
        ensure!(
            r.path == "/v1" && r.body_len <= 262144,
            "invalid request path or size"
        );
        let mut data = Vec::new();
        body.read_to_end(&mut data)?;
        let action: Action = serde_json::from_slice(&data).context("invalid request")?;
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
    fn handle_broker(&self, mut stream: UnixStream) -> Result<()> {
        let r: WireRequest = receive(&mut stream)?;
        let limit = if r.path == "/v1/archive" {
            u64::from(self.store.config.import_mib) << 20
        } else {
            262144
        };
        ensure!(r.body_len <= limit, "request too large");
        let mut body = tempfile::tempfile()?;
        let copied = std::io::copy(&mut (&mut stream).take(r.body_len), &mut body)?;
        ensure!(copied == r.body_len, "truncated request");
        body.rewind()?;
        let Ok(a) = self.access(&r) else {
            return broker_reply(&mut stream, 401, None, b"authentication required");
        };
        if r.method == "GET" && r.path == "/v1/archive" {
            let db = self.store.state.lock().unwrap();
            let file = r
                .name
                .as_deref()
                .and_then(|n| db.resolve(&a, Some(n)).ok())
                .and_then(|d| {
                    let dir = self.store.image(&d);
                    require_trusted(&dir).ok()?;
                    File::open(dir.join("image.tar")).ok()
                });
            drop(db);
            if let Some(f) = file {
                let len = f.metadata()?.len();
                send(
                    &mut stream,
                    &WireResponse {
                        status: 200,
                        content_type: Some("application/octet-stream".into()),
                        body_len: len,
                    },
                )?;
                std::io::copy(&mut f.take(len), &mut stream)?;
            } else {
                broker_reply(&mut stream, 404, None, b"")?;
            }
            return Ok(());
        }
        if r.method != "POST" {
            return broker_reply(&mut stream, 405, None, b"");
        }
        match self.rpc(&r, &mut body, &a) {
            Ok(v) => broker_reply(
                &mut stream,
                200,
                Some("application/json"),
                v.to_string().as_bytes(),
            ),
            Err(e) => {
                eprintln!("request failed: {e:#}");
                let status = if e.is::<pressure::Busy>() { 503 } else { 400 };
                broker_reply(&mut stream, status, None, e.to_string().as_bytes())
            }
        }
    }
}
fn broker_reply(
    stream: &mut UnixStream,
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<()> {
    send(
        &mut *stream,
        &WireResponse {
            status,
            content_type: content_type.map(str::to_owned),
            body_len: body.len() as u64,
        },
    )?;
    stream.write_all(body)?;
    Ok(())
}
fn frontend_handle(mut req: Request, socket: &Path, import_mib: u32) {
    let response = (|| -> Result<Response<Box<dyn Read>>> {
        let limit = if req.url() == "/v1/archive" {
            u64::from(import_mib) << 20
        } else {
            262144
        };
        let mut body = tempfile::tempfile()?;
        let n = std::io::copy(&mut req.as_reader().take(limit + 1), &mut body)?;
        ensure!(n <= limit, "request too large");
        body.rewind()?;
        let r = WireRequest {
            method: req.method().as_str().into(),
            path: req.url().into(),
            authorization: header(&req, "Authorization").map(str::to_owned),
            scope: header(&req, "X-Pasiv-Scope").map(str::to_owned),
            name: header(&req, "X-Pasiv-Name").map(str::to_owned),
            body_len: n,
        };
        let mut stream = UnixStream::connect(socket)?;
        send(&mut stream, &r)?;
        std::io::copy(&mut body, &mut stream)?;
        let answer: WireResponse = receive(&mut stream)?;
        let headers = answer
            .content_type
            .map(|value| tiny_http::Header::from_bytes("Content-Type", value).unwrap())
            .into_iter()
            .collect();
        Ok(Response::new(
            tiny_http::StatusCode(answer.status),
            headers,
            Box::new(stream.take(answer.body_len)),
            Some(usize::try_from(answer.body_len)?),
            None,
        ))
    })();
    let response = response.unwrap_or_else(|e| {
        eprintln!("frontend request failed: {e:#}");
        Response::new(
            tiny_http::StatusCode(502),
            vec![],
            Box::new(std::io::Cursor::new(b"request failed".to_vec())),
            Some(14),
            None,
        )
    });
    let _ = req.respond(response);
}
fn frontend(listen: std::net::SocketAddr, socket: &Path, import_mib: u32) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == FRONT_UID,
        "frontend must run without root"
    );
    ensure!(listen.ip().is_loopback(), "frontend must bind loopback");
    let server = Arc::new(tiny_http::Server::http(listen).map_err(|e| anyhow::anyhow!("{e}"))?);
    writeln!(std::io::stdout(), "READY")?;
    std::io::stdout().flush()?;
    for _ in 0..15 {
        let server = server.clone();
        let socket = socket.to_path_buf();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                frontend_handle(req, &socket, import_mib);
            }
        });
    }
    for req in server.incoming_requests() {
        frontend_handle(req, socket, import_mib);
    }
    Ok(())
}
fn peer_is_frontend(stream: &UnixStream) -> Result<()> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ok = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut _,
            &mut size,
        )
    };
    ensure!(
        ok == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == FRONT_UID,
        "unauthorized broker peer"
    );
    Ok(())
}
fn broker(api: Arc<Api>, listener: UnixListener) {
    for stream in listener.incoming() {
        let stream = stream.unwrap_or_else(|e| panic!("broker listener failed: {e}"));
        let api = api.clone();
        std::thread::spawn(move || {
            if let Err(e) = peer_is_frontend(&stream).and_then(|_| api.handle_broker(stream)) {
                eprintln!("broker request failed: {e:#}");
            }
        });
    }
}
fn spawn_frontend(
    listen: std::net::SocketAddr,
    socket: &Path,
    import_mib: u32,
) -> Result<std::process::Child> {
    let binary = std::env::current_exe()?;
    let mut command = if let Ok(unit) = std::env::var("PASIV_PARENT_UNIT") {
        let mut c = Command::new("systemd-run");
        c.args([
            "--collect",
            "--quiet",
            "--pipe",
            "--wait",
            "--service-type=exec",
            &format!("--unit=pasiv-frontend-{}", std::process::id()),
        ])
        .args([
            "-p",
            &format!("User={FRONT_UID}"),
            "-p",
            &format!("Group={FRONT_UID}"),
        ])
        .args([
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "CapabilityBoundingSet=",
            "-p",
            "ProtectSystem=strict",
            "-p",
            "ProtectHome=yes",
            "-p",
            "PrivateDevices=yes",
            "-p",
            "PrivateTmp=yes",
            "-p",
            "ProtectProc=invisible",
            "-p",
            "ProtectKernelTunables=yes",
            "-p",
            "ProtectControlGroups=yes",
            "-p",
            "RestrictNamespaces=yes",
            "-p",
            "LockPersonality=yes",
            "-p",
            "RestrictSUIDSGID=yes",
        ])
        .args(["-p", &format!("StopPropagatedFrom={unit}")]);
        c
    } else {
        let mut c = Command::new(&binary);
        c.uid(FRONT_UID).gid(FRONT_UID);
        unsafe {
            c.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() == 1 {
                    return Err(std::io::Error::other("parent exited during startup"));
                }
                Ok(())
            });
        }
        c
    };
    if std::env::var_os("PASIV_PARENT_UNIT").is_some() {
        command.arg(&binary);
    }
    let mut child = command
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/sbin:/usr/bin:/sbin:/bin".into()),
        )
        .args([
            "--frontend",
            &listen.to_string(),
            path(socket),
            &import_mib.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready)?;
    ensure!(ready.trim() == "READY", "frontend failed to bind");
    Ok(child)
}
fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "--frontend") {
        ensure!(args.len() == 4, "invalid frontend arguments");
        return frontend(args[1].parse()?, Path::new(&args[2]), args[3].parse()?);
    }
    let config: Config = toml::from_str(&fs::read_to_string(
        args.first().context("usage: pasivd CONFIG.toml")?,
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
    verify_front_account()?;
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
    let bridge = tempfile::tempdir_in("/run")?;
    fs::set_permissions(bridge.path(), fs::Permissions::from_mode(0o711))?;
    let socket = bridge.path().join("broker");
    let listener = UnixListener::bind(&socket)?;
    chown(&socket, Some(FRONT_UID), Some(FRONT_UID))?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    if std::env::var_os("PASIV_PARENT_UNIT").is_some() {
        // A previous daemon may have crashed before its transient unit stopped.
        let _ = cmd("systemctl", &["stop", "pasiv-frontend-*.service"]);
    }
    let mut front = spawn_frontend(store.config.listen, &socket, store.config.import_mib)?;
    // Publish a fresh login only after the unprivileged listener has bound.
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
    let handler = api.clone();
    std::thread::spawn(move || broker(handler, listener));
    loop {
        std::thread::sleep(Duration::from_secs(10));
        if let Some(status) = front.try_wait()? {
            bail!("frontend exited: {status}");
        }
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
    fn broker_rejects_other_local_users() -> Result<()> {
        let (client, _server) = UnixStream::pair()?;
        assert!(peer_is_frontend(&client).is_err());
        Ok(())
    }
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
