use super::*;
use reqwest::{Client as Http, StatusCode as Status, Url, header};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use tokio::runtime::Runtime;

const STREAM_PROTOCOL: &str = "weirwall/1";

#[derive(Deserialize, Serialize)]
struct Pair {
    access_token: String,
    refresh_token: String,
}

#[derive(Deserialize)]
struct Identity {
    sub: String,
    weirs: Option<Vec<String>>,
}

struct Store {
    dir: File,
    path: PathBuf,
}

impl Store {
    fn lock(origin: &str) -> Result<Self> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .context("set HOME or XDG_STATE_HOME")?;
        let root = base.join("pasiv");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .with_context(|| format!("Could not create the login directory {}", root.display()))?;
        let dir = File::open(&root)
            .with_context(|| format!("Could not open the login directory {}", root.display()))?;
        let meta = dir.metadata()?;
        ensure!(
            meta.is_dir()
                && meta.mode() & 0o077 == 0
                && meta.uid() == rustix::process::geteuid().as_raw(),
            "The login directory {} must belong to you and be accessible only to you",
            root.display()
        );
        dir.lock().context("Could not lock the login directory")?;
        let path = root.join(format!("{:x}.json", Sha256::digest(origin)));
        Ok(Self { dir, path })
    }
    fn save(&self, pair: &Pair) -> Result<()> {
        ensure!(
            !pair.access_token.is_empty() && !pair.refresh_token.is_empty(),
            "empty Weirwall credentials"
        );
        let mut tmp = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        serde_json::to_writer(&mut tmp, pair)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)?;
        self.dir.sync_all()?;
        Ok(())
    }
    fn remove(&self) -> Result<()> {
        fs::remove_file(&self.path).context("Could not remove the saved login")?;
        self.dir.sync_all()?;
        Ok(())
    }
}

pub struct Client {
    runtime: Runtime,
    http: Http,
    url: Url,
    token: Mutex<String>,
}
impl Client {
    pub fn origin(&self) -> &str {
        self.url.as_str().trim_end_matches('/')
    }

    pub fn delegate(&self, wasm: &[u8], configuration: Value) -> Result<String> {
        #[derive(Serialize)]
        struct Registration<'a> {
            #[serde(with = "serde_bytes")]
            wasm: &'a [u8],
            upstreams: std::collections::BTreeMap<&'a str, &'a str>,
            memory_size: u64,
            configuration: Value,
        }
        let body = serde_cbor::to_vec(&Registration {
            wasm,
            upstreams: std::collections::BTreeMap::from([(
                "pasiv",
                self.token.lock().unwrap().as_str(),
            )]),
            memory_size: 4 << 20,
            configuration,
        })?;
        self.runtime.block_on(async {
            let response = self
                .http
                .post(self.url.join("weir")?)
                .header(header::CONTENT_TYPE, "application/cbor")
                .body(body)
                .send()
                .await?;
            ensure!(
                response.status().is_success(),
                "Could not delegate Nix access ({})",
                response.status()
            );
            #[derive(Deserialize)]
            struct Grant {
                token: String,
            }
            let token = response.json::<Grant>().await?.token;
            ensure!(
                !token.is_empty()
                    && !token.contains(char::is_whitespace)
                    && token != *self.token.lock().unwrap(),
                "Invalid Nix grant"
            );
            Ok(token)
        })
    }

    pub fn revoke(&self, token: &str) -> Result<()> {
        let request = self.http.delete(self.url.join("weir")?).bearer_auth(token);
        let response = self.runtime.block_on(async { request.send().await })?;
        ensure!(
            matches!(response.status(), Status::NO_CONTENT | Status::UNAUTHORIZED),
            "Could not revoke Nix access ({})",
            response.status()
        );
        Ok(())
    }
    pub fn new(origin: &str) -> Result<Self> {
        let url = Url::parse(origin).map_err(|_| {
            anyhow::anyhow!("Invalid WEIRWALL_URL. Use an address such as https://weirwall.example")
        })?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.path() == "/"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "Use an HTTP or HTTPS Weirwall address without credentials, a path, a query or a fragment"
        );
        let http = Http::builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(15))
            .build()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            http,
            url,
            token: Mutex::default(),
        })
    }
    pub fn authenticate(&self, op: &Op) -> Result<Option<String>> {
        if matches!(op, Op::Login) {
            let session = self.url.join("session")?;
            let external = std::env::var("WEIRWALL_TOKEN");
            ensure!(
                matches!(external, Err(std::env::VarError::NotPresent)),
                "unset WEIRWALL_TOKEN to log in"
            );
            self.runtime.block_on(self.login(session))?;
            return Ok(None);
        }
        self.session(matches!(op, Op::Logout))
    }

    pub fn resume(&self, namespace: &str) -> Result<()> {
        if std::env::var_os("WEIRWALL_TOKEN").is_none() {
            // Another CLI may have rotated the saved token while we were attached.
            let user = self
                .session(false)?
                .context("Sign in again with pasiv login")?;
            ensure!(
                namespace.starts_with(&format!("{user}::")),
                "Your Weirwall account changed. Sign in with the original account to reconnect"
            );
        }
        Ok(())
    }

    fn session(&self, logout: bool) -> Result<Option<String>> {
        let session = self.url.join("session")?;
        let external = std::env::var("WEIRWALL_TOKEN");
        self.runtime.block_on(async {
            let mut saved = None;
            let mut access;
            if let Ok(token) = external {
                ensure!(
                    !token.is_empty(),
                    "WEIRWALL_TOKEN is empty. Set it or unset it and run pasiv login"
                );
                access = token;
            } else {
                ensure!(
                    matches!(external, Err(std::env::VarError::NotPresent)),
                    "invalid WEIRWALL_TOKEN"
                );
                let store = Store::lock(self.url.as_str())?;
                let pair: Pair =
                    serde_json::from_reader(File::open(&store.path).map_err(|err| {
                        if err.kind() == io::ErrorKind::NotFound {
                            anyhow::anyhow!("You are not signed in. Run pasiv login")
                        } else {
                            anyhow::Error::from(err).context("Could not open your saved session")
                        }
                    })?)
                    .context("Could not read your saved session. Run pasiv login again")?;
                access = pair.access_token;
                saved = Some((store, pair.refresh_token));
            }
            if logout {
                let token = saved.as_ref().map_or(&access, |(_, refresh)| refresh);
                let status = self
                    .http
                    .delete(session)
                    .bearer_auth(token)
                    .send()
                    .await?
                    .status();
                ensure!(
                    matches!(status, Status::NO_CONTENT | Status::UNAUTHORIZED),
                    "logout failed ({status})"
                );
                if let Some((store, _)) = saved {
                    store.remove()?;
                }
                ensure!(
                    status == Status::NO_CONTENT,
                    "Your session has already expired"
                );
                return Ok(None);
            }
            let identity = |token: &str| self.http.get(session.clone()).bearer_auth(token).send();
            let mut res = identity(&access).await?;
            if res.status() == Status::UNAUTHORIZED
                && let Some((store, refresh)) = saved
            {
                // A crash or lost response must never replay a spent refresh token.
                store.remove()?;
                let rotated = self
                    .http
                    .post(self.url.join("session/refresh")?)
                    .bearer_auth(refresh)
                    .send()
                    .await
                    .context("refresh failed, run pasiv login")?;
                ensure!(
                    rotated.status() == Status::OK,
                    "refresh failed ({}), run pasiv login",
                    rotated.status()
                );
                let pair: Pair = rotated
                    .json()
                    .await
                    .context("invalid refresh response, run pasiv login")?;
                store
                    .save(&pair)
                    .context("Could not save your renewed session. Run pasiv login again")?;
                access = pair.access_token;
                res = identity(&access).await?;
            }
            check_availability(res.status())?;
            ensure!(
                res.status() == Status::OK,
                "session unavailable ({}), check WEIRWALL_TOKEN or run pasiv login",
                res.status()
            );
            let identity = Self::identity(res).await?;
            // Login sessions advertise current assignments. Scoped and legacy
            // sessions can use their access token directly.
            if let Some(weirs) = identity.weirs {
                ensure!(
                    weirs.iter().any(|name| name == "pasiv"),
                    "Your Weirwall account does not have access to the pasiv weir"
                );
                access = self.pasiv_token(&access).await?;
            }
            *self.token.lock().unwrap() = access;
            Ok(Some(identity.sub))
        })
    }

    async fn pasiv_token(&self, login: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct ScopedToken {
            token: String,
        }
        let res = self
            .http
            .post(self.url.join("session/token")?)
            .bearer_auth(login)
            .json(&json!({"weir": "pasiv"}))
            .send()
            .await?;
        check_availability(res.status())?;
        ensure!(
            res.status() == Status::OK,
            "Could not obtain a Pasiv access token ({})",
            res.status()
        );
        let token = res.json::<ScopedToken>().await?.token;
        ensure!(
            !token.is_empty() && !token.contains(char::is_whitespace),
            "Invalid Pasiv access token from Weirwall"
        );
        Ok(token)
    }

    async fn identity(res: reqwest::Response) -> Result<Identity> {
        let identity: Identity = res.json().await?;
        let sub = &identity.sub;
        ensure!(
            !sub.trim().is_empty() && !sub.contains("::") && !sub.ends_with(':'),
            "invalid Weirwall subject. Sign in with a valid user account"
        );
        Ok(identity)
    }

    async fn login(&self, session: Url) -> Result<()> {
        use tokio::signal::unix::{SignalKind, signal};
        #[derive(Deserialize)]
        struct Login {
            #[serde(flatten)]
            pair: Pair,
            login_url: String,
            expires_in: u32,
        }
        let mut interrupt = signal(SignalKind::interrupt())?;
        let started = tokio::time::Instant::now();
        let begin = async {
            let res = self.http.post(session.clone()).send().await?;
            ensure!(
                res.status() == Status::OK,
                "login failed ({})",
                res.status()
            );
            Ok::<Login, anyhow::Error>(res.json().await?)
        };
        let login = tokio::select! {
            result = begin => result?,
            _ = interrupt.recv() => bail!("login cancelled"),
        };
        let deadline = started + Duration::from_secs(login.expires_in.into());
        eprintln!("Open this link to sign in:");
        println!("{}", login.login_url);
        io::stdout().flush()?;
        eprintln!("Waiting for authentication...");
        let poll = async {
            loop {
                let res = self
                    .http
                    .get(session.clone())
                    .bearer_auth(&login.pair.access_token)
                    .send()
                    .await?;
                match res.status() {
                    Status::ACCEPTED => tokio::time::sleep(Duration::from_secs(2)).await,
                    Status::OK => return Ok(Self::identity(res).await?.sub),
                    Status::UNAUTHORIZED => {
                        bail!("login expired or invalid, run pasiv login again")
                    }
                    status => bail!("login failed ({status})"),
                }
            }
        };
        let result = tokio::select! {
            biased;
            _ = interrupt.recv() => Err(anyhow::anyhow!("login cancelled")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("login expired, run pasiv login again")),
            result = poll => result,
        };
        let result = result.and_then(|sub| {
            Store::lock(self.url.as_str())?
                .save(&login.pair)
                .context("Could not save your Weirwall login")?;
            Ok(sub)
        });
        if result.is_err() {
            let revoked = self
                .http
                .delete(session)
                .bearer_auth(&login.pair.refresh_token)
                .timeout(Duration::from_secs(3))
                .send()
                .await;
            if !matches!(revoked, Ok(r) if matches!(r.status(), Status::NO_CONTENT | Status::UNAUTHORIZED))
            {
                eprintln!("Could not confirm cancellation with Weirwall");
            }
        }
        eprintln!("Logged in as {}.", result?);
        Ok(())
    }

    async fn keepalive(http: &Http, url: &Url, token: &str) -> Result<Duration> {
        let response = http
            .post(url.join("session/keepalive")?)
            .bearer_auth(token)
            .send()
            .await?;
        check_availability(response.status())?;
        ensure!(
            response.status() == Status::OK,
            "Could not keep your Weirwall session alive ({}). Check WEIRWALL_TOKEN or run pasiv login",
            response.status()
        );
        #[derive(Deserialize)]
        struct Lifetime {
            expires_in: u32,
        }
        let lifetime = response.json::<Lifetime>().await?.expires_in;
        ensure!(
            lifetime > 0,
            "Your Weirwall session has expired. Check WEIRWALL_TOKEN or run pasiv login"
        );
        // Renew halfway through the server's remaining lifetime. Cap the
        // interval so a long build remains protected after network outages.
        Ok(Duration::from_millis(
            (u64::from(lifetime) * 500).clamp(500, 30_000),
        ))
    }

    pub fn stream(&self, keepalive: bool) -> Result<UnixStream> {
        self.runtime.block_on(async {
            let token = self.token.lock().unwrap().clone();
            let first_delay = if keepalive {
                Some(Self::keepalive(&self.http, &self.url, &token).await?)
            } else {
                None
            };
            let res = self
                .http
                .get(self.url.join("stream")?)
                .bearer_auth(&token)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, STREAM_PROTOCOL)
                .send()
                .await?;
            check_availability(res.status())?;
            match res.status() {
                Status::UNAUTHORIZED => bail!("Your Weirwall session expired. Check WEIRWALL_TOKEN or run pasiv login"),
                Status::FORBIDDEN => bail!("Weirwall denied access to Pasiv. Check your account permissions"),
                _ => {}
            }
            ensure!(
                res.status() == Status::SWITCHING_PROTOCOLS
                    && res
                        .headers()
                        .get(header::UPGRADE)
                        .is_some_and(|v| v == STREAM_PROTOCOL),
                "Weirwall upgrade failed ({}). Check that WEIRWALL_URL and your proxy support Pasiv connections",
                res.status()
            );
            let mut stream = res.upgrade().await?;
            // Keep the blocking, cloneable handles used by terminal and import.
            let (socket, relay) = UnixStream::pair()?;
            relay.set_nonblocking(true)?;
            let mut relay = tokio::net::UnixStream::from_std(relay)?;
            let http = self.http.clone();
            let url = self.url.clone();
            tokio::spawn(async move {
                let renewal = first_delay.map(|mut delay| tokio::spawn(async move {
                    let mut warned = false;
                    loop {
                        tokio::time::sleep(delay).await;
                        match Self::keepalive(&http, &url, &token).await {
                            Ok(next) => {
                                warned = false;
                                delay = next;
                            }
                            Err(error) => {
                                if !warned {
                                    eprintln!("pasiv: Could not keep the active Weirwall stream alive: {}", crate::error::message(&error));
                                    warned = true;
                                }
                                delay = Duration::from_secs(5);
                            }
                        }
                    }
                }));
                let _ = tokio::io::copy_bidirectional(&mut relay, &mut stream).await;
                if let Some(renewal) = renewal {
                    renewal.abort();
                }
            });
            Ok(socket)
        })
    }
}

fn check_availability(status: Status) -> Result<()> {
    if status.is_server_error()
        || matches!(status, Status::TOO_MANY_REQUESTS | Status::REQUEST_TIMEOUT)
    {
        return Err(
            error::Disconnected("Weirwall is temporarily unavailable. Try again shortly").into(),
        );
    }
    Ok(())
}
