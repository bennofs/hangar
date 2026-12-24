//! SQLite stores original WASM, named policy edges and hashed Weirwall
//! credentials. Provider credentials are encrypted per subject, weir secrets per grant.
use super::{Config, Env, Http, Instance, Status, digest, oauth, policy};
use crate::policy::{StateSnapshot, WeirState};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use weirwall_weir::{UpdateResult, Value};

type Hash = [u8; 32];

pub enum Credential {
    Static(Hash),
    Access(Hash),
}

impl Credential {
    pub fn parse(token: &str) -> Http<Self> {
        if token.starts_with("static_") {
            Ok(Self::Static(digest(token)))
        } else if token.starts_with("access_") {
            Ok(Self::Access(digest(token)))
        } else {
            Err(Status::UNAUTHORIZED)
        }
    }
}

// The leading byte cannot occur in a UTF-8 subject used for provider credentials.
fn weir_aad(id: i64) -> [u8; 9] {
    let mut aad = [0xff; 9];
    aad[1..].copy_from_slice(&id.to_be_bytes());
    aad
}

fn state_aad(id: i64) -> [u8; 9] {
    let mut aad = weir_aad(id);
    aad[0] = 0xfe;
    aad
}

#[derive(Clone)]
enum Parent {
    Subject(String, String),
    Grant(i64),
    Static(Hash, String),
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Pruned {
    revoked: Vec<Hash>,
    removed: Vec<i64>,
    next: Option<u64>,
}

struct Entry {
    expires_ms: Option<u64>,
    parent: Parent,
    instance: Arc<Instance>,
    cancel: watch::Sender<()>,
}

pub struct Store {
    roots: BTreeMap<String, Arc<Instance>>,
    static_names: HashMap<Hash, String>,
    root_log_readers: HashMap<Hash, i64>,
    static_lifetime: watch::Sender<()>,
    users: HashMap<String, Arc<policy::User>>,
    db: Connection,
    key: LessSafeKey,
    identity_scope: Option<Hash>,
    active: HashMap<Hash, Entry>,
    next_expiry: watch::Sender<Option<u64>>,
    modules: HashMap<i64, Arc<policy::Runtime>>,
    sessions: HashMap<i64, watch::Sender<()>>,
    scope_deadlines: HashMap<Hash, watch::Sender<u64>>,
    scope_requests: u8,
    // A second server could otherwise retain a stale cache after revocation.
    _lock: File,
}

#[derive(Debug, PartialEq)]
pub struct Identity {
    pub sub: String,
    pub is_static: bool,
    pub weir: Option<String>,
}

pub struct Access {
    pub instance: Arc<Instance>,
    pub lifetime: Lifetime,
}

pub struct Lifetime {
    parent: Parent,
    expires_ms: Option<u64>,
    revoked: watch::Receiver<()>,
    renewed: Option<watch::Receiver<u64>>,
}

impl Lifetime {
    pub fn valid(&self) -> bool {
        self.revoked.has_changed().is_ok() && self.deadline().is_none_or(|t| t > now_ms())
    }

    fn deadline(&self) -> Option<u64> {
        self.renewed
            .as_ref()
            .map(|r| *r.borrow())
            .or(self.expires_ms)
    }

    pub async fn ended(mut self) {
        loop {
            let deadline = self.deadline();
            tokio::select! {
                biased;
                changed = async {
                    match &mut self.renewed {
                        Some(renewed) => renewed.changed().await,
                        None => std::future::pending().await,
                    }
                } => if changed.is_err() { return },
                _ = self.revoked.changed() => return,
                _ = async {
                    match deadline {
                        Some(exp) => tokio::time::sleep(Duration::from_millis(exp.saturating_sub(now_ms()))).await,
                        None => std::future::pending().await,
                    }
                } => if self.deadline().is_none_or(|t| t <= now_ms()) { return },
            }
        }
    }
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[tokio::test]
    async fn active_lifetime_observes_renewed_deadline() {
        let (revocation, revoked) = watch::channel(());
        let (renewal, renewed) = watch::channel(now_ms() + 100);
        let lifetime = Lifetime {
            parent: Parent::Static(digest("test"), "pasiv".into()),
            expires_ms: Some(now_ms() + 100),
            revoked,
            renewed: Some(renewed),
        };
        let stream = tokio::spawn(lifetime.ended());
        tokio::time::sleep(Duration::from_millis(50)).await;
        renewal.send_replace(now_ms() + 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!stream.is_finished());
        drop(revocation);
        tokio::time::timeout(Duration::from_secs(1), stream)
            .await
            .unwrap()
            .unwrap();
    }
}

impl Store {
    pub fn open(config: &Config) -> Result<Self> {
        ensure!(
            fs::metadata(&config.key_file)?.permissions().mode() & 0o077 == 0,
            "key file must be private (mode 0600)"
        );
        let key = UnboundKey::new(&AES_256_GCM, &fs::read(&config.key_file)?)
            .map_err(|_| anyhow::anyhow!("expected a 32-byte database key"))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&config.database)?;
        ensure!(
            lock.metadata()?.permissions().mode() & 0o077 == 0,
            "database must be private (mode 0600)"
        );
        lock.try_lock()?;
        let mut db = Connection::open(&config.database)?;
        db.pragma_update(None, "foreign_keys", true)?;
        let tx = db.transaction()?;
        let migrate = tx.table_exists(None, "upstreams")?
            && !tx.column_exists(None, "upstreams", "static_hash")?;
        if migrate {
            tx.execute_batch("ALTER TABLE upstreams RENAME TO old_upstreams")?;
        }
        let index_logs =
            tx.table_exists(None, "weir_logs")? && !tx.table_exists(None, "subject_logs")?;
        let upgrade = tx.table_exists(None, "weirs")? && !tx.table_exists(None, "forks")?;
        tx.execute_batch(include_str!("schema.sql"))?;
        if upgrade {
            tx.execute_batch("ALTER TABLE weirs ALTER COLUMN module DROP NOT NULL")?;
        }
        if tx.column_exists(None, "modules", "session_size")? {
            tx.execute_batch("ALTER TABLE modules RENAME COLUMN session_size TO memory_size")?;
        }
        if !tx.column_exists(None, "modules", "sha256")? {
            tx.execute_batch("ALTER TABLE modules ADD COLUMN sha256 BLOB")?;
            let rows = tx
                .prepare("SELECT id,wasm FROM modules")?
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (id, wasm) in rows {
                let hash: Hash = Sha256::digest(&wasm).into();
                tx.execute("UPDATE modules SET sha256=? WHERE id=?", params![hash, id])?;
            }
        }
        tx.execute_batch("CREATE INDEX IF NOT EXISTS modules_sha256 ON modules(sha256)")?;
        if index_logs {
            // Old batches also contain a single host-authenticated subject.
            // Read only the envelope, never a guest field inside record.
            #[derive(serde::Deserialize)]
            struct Envelope {
                sub: Option<String>,
            }
            let mut query = tx.prepare(
                "SELECT state_id,sequence,compressed FROM weir_logs ORDER BY state_id,sequence",
            )?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                let bytes = zstd::bulk::decompress(
                    row.get_ref(2)?.as_blob()?,
                    2 * weirwall_weir::MAX_ACTIONS,
                )?;
                let mut de = serde_cbor::Deserializer::from_slice(&bytes);
                let envelope: Envelope = serde::Deserialize::deserialize(&mut de)?;
                if let Some(sub) = envelope.sub {
                    Self::index_log(&tx, &sub, row.get(0)?, row.get(1)?)?;
                }
            }
        }
        if tx.column_exists(None, "upstreams", "oidc_weir")? {
            tx.execute_batch("ALTER TABLE upstreams RENAME COLUMN oidc_weir TO root_weir;")?;
        } else if !tx.column_exists(None, "upstreams", "root_weir")? {
            tx.execute_batch(
                "ALTER TABLE upstreams ADD COLUMN root_weir TEXT;
                              UPDATE upstreams SET root_weir='pasiv' WHERE subject IS NOT NULL;",
            )?;
        }
        if migrate {
            tx.execute_batch(
                "INSERT INTO upstreams(child,name,parent,subject,root_weir)
                SELECT child,name,parent,subject,'pasiv' FROM old_upstreams;
                DROP TABLE old_upstreams;",
            )?;
        }
        tx.commit()?;
        db.execute("DELETE FROM sessions WHERE sub IS NULL", [])?;
        // A subject is only meaningful within its issuer and client registration.
        let identity_scope = config
            .oidc
            .as_ref()
            .map(|oidc| serde_json::to_string(&(&oidc.issuer, &oidc.client_id)))
            .transpose()?
            .as_deref()
            .map(digest);
        let mut static_names = HashMap::new();
        for (name, token) in &config.static_tokens {
            ensure!(!name.trim().is_empty(), "empty static token name");
            let hash: Hash = base64::engine::general_purpose::STANDARD
                .decode(&token.token_sha256)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("expected a 32-byte token digest"))?;
            ensure!(
                static_names.insert(hash, name.clone()).is_none(),
                "duplicate static token"
            );
        }
        let mut store = Self {
            static_names,
            root_log_readers: HashMap::new(),
            static_lifetime: watch::channel(()).0,
            db,
            identity_scope,
            roots: BTreeMap::new(),
            users: HashMap::new(),
            key: LessSafeKey::new(key),
            active: HashMap::new(),
            next_expiry: watch::channel(None).0,
            modules: HashMap::new(),
            sessions: HashMap::new(),
            scope_deadlines: HashMap::new(),
            scope_requests: 0,
            _lock: lock,
        };
        let Some(identity_scope) = identity_scope else {
            return Ok(store);
        };
        let subjects = store
            .db
            .prepare("SELECT sub,identity_scope FROM subjects")?
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Hash>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (sub, scope) in subjects {
            ensure!(
                scope == identity_scope,
                "subject belongs to another OIDC issuer or client"
            );
            let claims = store.credentials(&sub)?.and_then(|c| c.claims);
            store.user(sub).update(claims);
        }
        Ok(store)
    }

    pub fn user(&mut self, sub: String) -> Arc<policy::User> {
        self.users
            .entry(sub.clone())
            .or_insert_with(|| Arc::new(policy::User::new(sub)))
            .clone()
    }

    fn seal(key: &LessSafeKey, aad: &[u8], value: &impl serde::Serialize) -> Result<Vec<u8>> {
        let nonce = rand::random::<[u8; 12]>();
        let mut data = serde_cbor::to_vec(value)?;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut data,
        )
        .map_err(|_| anyhow::anyhow!("could not encrypt record"))?;
        data.extend(nonce);
        Ok(data)
    }

    fn load_state(&self, id: i64, sealed: Option<Vec<u8>>) -> Result<Arc<WeirState>> {
        let snapshot = match sealed {
            Some(blob) => self.unseal(&state_aad(id), blob)?,
            None => StateSnapshot::default(),
        };
        Ok(Arc::new(WeirState {
            id,
            current: Arc::new(snapshot).into(),
        }))
    }

    pub fn root_state(&self, name: &str) -> Result<Arc<WeirState>> {
        self.db.execute(
            "INSERT INTO weir_state(root) VALUES (?) ON CONFLICT(root) DO NOTHING",
            [name],
        )?;
        let (id, sealed) = self.db.query_row(
            "SELECT id,sealed FROM weir_state WHERE root=?",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        self.load_state(id, sealed)
    }

    // The exclusive database lock and Store mutex serialize all writers.
    // Publish only after SQLite commits, even if the caller was cancelled.
    pub fn update_state(&mut self, env: &Env, expected: u64, value: Value) -> Result<UpdateResult> {
        let shared = &env.shared;
        let revision = shared.current.read().unwrap().revision;
        if revision != expected {
            return Ok(UpdateResult::Conflict);
        }
        let next = StateSnapshot {
            value,
            revision: revision
                .checked_add(1)
                .context("state revision exhausted")?,
        };
        env.encode(&next)?;
        let sealed = Self::seal(&self.key, &state_aad(shared.id), &next)?;
        ensure!(
            self.db.execute(
                "UPDATE weir_state SET sealed=? WHERE id=?",
                params![sealed, shared.id]
            )? == 1,
            "weir removed"
        );
        *shared.current.write().unwrap() = Arc::new(next);
        Ok(UpdateResult::Success)
    }

    pub fn credentials(&self, sub: &str) -> Result<Option<oauth::Credentials>> {
        let blob: Option<Vec<u8>> = self.db.query_row(
            "SELECT credentials FROM subjects WHERE sub=?",
            [sub],
            |row| row.get(0),
        )?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        Ok(Some(self.unseal(sub.as_bytes(), blob)?))
    }

    fn unseal<T: serde::de::DeserializeOwned>(&self, aad: &[u8], mut blob: Vec<u8>) -> Result<T> {
        let n = blob
            .len()
            .checked_sub(12)
            .context("invalid encrypted record")?;
        let (data, nonce) = blob.split_at_mut(n);
        let plaintext = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce.try_into()?),
                Aad::from(aad),
                data,
            )
            .map_err(|_| anyhow::anyhow!("record authentication failed"))?;
        Ok(serde_cbor::from_slice(plaintext)?)
    }

    pub fn save(&mut self, user: &policy::User, credentials: oauth::Credentials) -> Result<()> {
        let sealed = Self::seal(&self.key, user.sub.as_bytes(), &credentials)?;
        ensure!(
            self.db.execute(
                "UPDATE subjects SET credentials=? WHERE sub=?",
                params![sealed, user.sub]
            )? == 1
        );
        user.update(credentials.claims);
        Ok(())
    }

    pub fn disable(&mut self, user: &policy::User) -> Result<()> {
        user.update(None);
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE subjects SET credentials=NULL WHERE sub=?",
            [&user.sub],
        )?;
        let ids = tx
            .prepare("DELETE FROM sessions WHERE sub=? RETURNING id")?
            .query_map([&user.sub], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let pruned = Self::prune(tx, None, None)?;
        self.apply(pruned);
        for id in ids {
            self.sessions.remove(&id);
        }
        Ok(())
    }

    pub fn begin(&mut self, pair: &super::Pair, link: Hash) -> Result<()> {
        let tx = self.db.transaction()?;
        let expired = tx
            .prepare("DELETE FROM sessions WHERE refresh_exp<=?1 OR (sub IS NULL AND access_exp<=?1) RETURNING id")?
            .query_map([oauth::now()], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tx.execute(
            "INSERT INTO sessions(login_hash,access_hash,access_exp,refresh_hash,refresh_exp)
             VALUES (?,?,?,?,?)",
            params![
                link,
                digest(&pair.access_token),
                pair.access_exp,
                digest(&pair.refresh_token),
                pair.refresh_exp
            ],
        )?;
        let pruned = Self::prune(tx, None, None)?;
        self.apply(pruned);
        for id in expired {
            self.sessions.remove(&id);
        }
        Ok(())
    }

    // Consume each browser step once. The second step also requires the browser cookie.
    pub fn advance(&mut self, current: Hash, next: Option<Hash>) -> Result<Option<Hash>> {
        Ok(self
            .db
            .query_row(
                "UPDATE sessions SET login_hash=?
             WHERE login_hash=? AND sub IS NULL AND access_exp>? RETURNING access_hash",
                params![next, current, oauth::now()],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn mint(
        &self,
        credential: Credential,
        weir: &str,
        hash: Hash,
        config: &Config,
    ) -> Result<Http<u64>> {
        let now = oauth::now();
        let access = match credential {
            Credential::Access(hash) => hash,
            Credential::Static(access) => {
                let Some(name) = self.static_names.get(&access) else {
                    return Ok(Err(Status::UNAUTHORIZED));
                };
                if !config.static_tokens[name].weirs.contains_key(weir) {
                    return Ok(Err(Status::FORBIDDEN));
                }
                let ttl = u64::from(config.access_ttl_seconds);
                self.db
                    .execute("DELETE FROM static_scopes WHERE expires<=?", [now])?;
                self.db.execute(
                    "INSERT INTO static_scopes(hash,static_hash,weir,expires) VALUES (?,?,?,?)",
                    params![hash, access, weir, now + ttl],
                )?;
                return Ok(Ok(ttl));
            }
        };
        if self.identity_scope.is_none() {
            return Ok(Err(Status::UNAUTHORIZED));
        }
        // Only the login credential appears in sessions. Scoped tokens cannot mint.
        let row = self
            .db
            .query_row(
                "SELECT id,access_exp FROM sessions
             WHERE access_hash=? AND sub IS NOT NULL AND access_exp>?",
                params![access, now],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u64>(1)?)),
            )
            .optional()?;
        let Some((id, exp)) = row else {
            return Ok(Err(Status::UNAUTHORIZED));
        };
        if !config.oidc_allows(weir) {
            return Ok(Err(Status::FORBIDDEN));
        }
        self.db.execute(
            "INSERT INTO scoped_tokens(hash,session,weir) VALUES (?,?,?)",
            params![hash, id, weir],
        )?;
        Ok(Ok(exp - now))
    }

    pub fn session_keepalive(&mut self, hash: Hash, config: &Config) -> Result<Http<u64>> {
        let now = oauth::now();
        let ttl = u64::from(config.access_ttl_seconds);
        if let Some((id, refresh_exp)) = self
            .db
            .query_row(
                "SELECT sessions.id,refresh_exp FROM sessions JOIN scoped_tokens ON session=id
             WHERE hash=? AND sub IS NOT NULL AND access_exp>? AND refresh_exp>?",
                params![hash, now, now],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u64>(1)?)),
            )
            .optional()?
        {
            let expiry = (now + ttl).min(refresh_exp);
            self.db.execute(
                "UPDATE sessions SET access_exp=? WHERE id=?",
                params![expiry, id],
            )?;
            let scopes = self
                .db
                .prepare("SELECT hash FROM scoped_tokens WHERE session=?")?
                .query_map([id], |r| r.get::<_, Hash>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for scope in scopes {
                if let Some(deadline) = self.scope_deadlines.get(&scope) {
                    deadline.send_replace(expiry * 1000);
                }
            }
            self.scope_deadlines
                .retain(|_, deadline| deadline.receiver_count() > 0);
            return Ok(Ok(expiry - now));
        }
        let Some((static_hash, _, _)) = self.static_scope(hash)? else {
            return Ok(Err(Status::UNAUTHORIZED));
        };
        if !self.static_names.contains_key(&static_hash) {
            return Ok(Err(Status::UNAUTHORIZED));
        }
        let expiry = now + ttl;
        self.db.execute(
            "UPDATE static_scopes SET expires=? WHERE hash=?",
            params![expiry, hash],
        )?;
        if let Some(deadline) = self.scope_deadlines.get(&hash) {
            deadline.send_replace(expiry * 1000);
        }
        self.scope_deadlines
            .retain(|_, deadline| deadline.receiver_count() > 0);
        Ok(Ok(expiry - now))
    }

    fn static_scope(&self, hash: Hash) -> Result<Option<(Hash, String, u64)>> {
        Ok(self
            .db
            .query_row(
                "SELECT static_hash,weir,expires FROM static_scopes WHERE hash=? AND expires>?",
                params![hash, oauth::now()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    pub fn identity(&self, credential: Credential) -> Result<Option<Option<Identity>>> {
        let access = match credential {
            Credential::Access(hash) => hash,
            Credential::Static(hash) => {
                return Ok(self.static_names.get(&hash).map(|name| {
                    Some(Identity {
                        sub: name.clone(),
                        is_static: true,
                        weir: None,
                    })
                }));
            }
        };
        if let Some((hash, weir, _)) = self.static_scope(access)? {
            return Ok(Some(Some(Identity {
                sub: self.static_names[&hash].clone(),
                is_static: true,
                weir: Some(weir),
            })));
        }
        if self.identity_scope.is_none() {
            return Ok(None);
        }
        Ok(self
            .db
            .query_row(
                "SELECT sub,weir FROM session_access WHERE access_hash=? AND access_exp>?",
                params![access, oauth::now()],
                |r| {
                    let sub: Option<String> = r.get(0)?;
                    let weir = r.get(1)?;
                    Ok(sub.map(|sub| Identity {
                        sub,
                        is_static: false,
                        weir,
                    }))
                },
            )
            .optional()?)
    }

    pub fn login(
        &mut self,
        user: &policy::User,
        credentials: oauth::Credentials,
        access: Hash,
    ) -> Result<bool> {
        let sealed = Self::seal(&self.key, user.sub.as_bytes(), &credentials)?;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO subjects(sub,credentials,identity_scope) VALUES (?,?,?)
             ON CONFLICT(sub) DO UPDATE SET credentials=excluded.credentials",
            params![user.sub, sealed, self.identity_scope],
        )?;
        // Logout or expiry during the upstream exchange must also roll back the grant.
        if tx.execute(
            "UPDATE sessions SET sub=? WHERE access_hash=? AND sub IS NULL
             AND login_hash IS NULL AND access_exp>?",
            params![user.sub, access, oauth::now()],
        )? == 0
        {
            return Ok(false);
        }
        tx.commit()?;
        user.update(credentials.claims);
        Ok(true)
    }

    pub fn session(&mut self, hash: Hash, config: &Config) -> Result<Option<Access>> {
        self.scope_requests = self.scope_requests.wrapping_add(1);
        if self.scope_requests == 0 {
            self.scope_deadlines
                .retain(|_, deadline| deadline.receiver_count() > 0);
        }
        if let Some((key, weir, exp)) = self.static_scope(hash)? {
            let token = &config.static_tokens[&self.static_names[&key]];
            let target = &token.weirs[&weir];
            return Ok(Some(Access {
                instance: self.roots[target].clone(),
                lifetime: Lifetime {
                    parent: Parent::Static(key, target.clone()),
                    expires_ms: Some(exp * 1000),
                    revoked: self.static_lifetime.subscribe(),
                    renewed: Some(
                        self.scope_deadlines
                            .entry(hash)
                            .or_insert_with(|| watch::channel(exp * 1000).0)
                            .subscribe(),
                    ),
                },
            }));
        }
        if self.identity_scope.is_none() {
            return Ok(None);
        }
        let row = self
            .db
            .query_row(
                "SELECT id,sub,access_exp,weir FROM scoped_tokens JOIN sessions ON session=id
                 WHERE sub IS NOT NULL AND hash=? AND access_exp>?",
                params![hash, oauth::now()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, sub, exp, weir)) = row else {
            return Ok(None);
        };
        let Some(root) = self.roots.get(&weir) else {
            return Ok(None);
        };
        let revoked = self
            .sessions
            .entry(id)
            .or_insert_with(|| watch::channel(()).0)
            .subscribe();
        Ok(Some(Access {
            instance: root.bind_root(self.users[&sub].clone()),
            lifetime: Lifetime {
                parent: Parent::Subject(sub, weir),
                expires_ms: Some(exp * 1000),
                revoked,
                renewed: Some(
                    self.scope_deadlines
                        .entry(hash)
                        .or_insert_with(|| watch::channel(exp * 1000).0)
                        .subscribe(),
                ),
            },
        }))
    }

    fn remove_session(&mut self, id: i64) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM sessions WHERE id=?", [id])?;
        let pruned = Self::prune(tx, None, None)?;
        self.apply(pruned);
        self.sessions.remove(&id);
        Ok(())
    }

    pub fn logout(&mut self, hash: Hash) -> Result<Status> {
        let id = self
            .db
            .query_row(
                "SELECT id FROM sessions WHERE (refresh_hash=?1 AND refresh_exp>?2)
             OR (access_hash=?1 AND access_exp>?2)",
                params![hash, oauth::now()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(Status::UNAUTHORIZED);
        };
        self.remove_session(id)?;
        Ok(Status::NO_CONTENT)
    }

    // Reuse of a spent refresh token invalidates that client session.
    fn refresh_session(&mut self, hash: Hash) -> Result<Option<(i64, String)>> {
        if let Some(id) = self
            .db
            .query_row("SELECT session FROM spent WHERE hash=?", [hash], |r| {
                r.get(0)
            })
            .optional()?
        {
            self.remove_session(id)?;
            return Ok(None);
        }
        Ok(self
            .db
            .query_row(
                "SELECT id,sub FROM sessions WHERE sub IS NOT NULL AND refresh_hash=? AND refresh_exp>?",
                params![hash, oauth::now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn refresh_user(&mut self, hash: Hash) -> Result<Option<Arc<policy::User>>> {
        Ok(self
            .refresh_session(hash)?
            .map(|(_, sub)| self.users[&sub].clone()))
    }

    pub fn rotate(&mut self, hash: Hash, pair: &super::Pair) -> Result<bool> {
        // Recheck after any asynchronous provider refresh.
        let Some((id, _)) = self.refresh_session(hash)? else {
            return Ok(false);
        };
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO spent(hash,session) VALUES (?,?)",
            params![hash, id],
        )?;
        tx.execute("DELETE FROM scoped_tokens WHERE session=?", [id])?;
        tx.execute(
            "UPDATE sessions SET access_hash=?,access_exp=?,refresh_hash=?,refresh_exp=? WHERE id=?",
            params![digest(&pair.access_token), pair.access_exp, digest(&pair.refresh_token),
                    pair.refresh_exp, id])?;
        let pruned = Self::prune(tx, None, None)?;
        self.apply(pruned);
        self.sessions.remove(&id);
        Ok(true)
    }

    pub async fn restore(
        &mut self,
        roots: BTreeMap<String, Arc<Instance>>,
        config: &Config,
    ) -> Result<()> {
        for (name, spec) in &config.weirs {
            if let Some(encoded) = &spec.log_token_sha256 {
                let hash: Hash = base64::engine::general_purpose::STANDARD
                    .decode(encoded)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected a 32-byte log token digest"))?;
                ensure!(
                    self.root_log_readers
                        .insert(hash, roots[name].env.shared.id)
                        .is_none(),
                    "duplicate root log token"
                );
            }
        }
        self.roots = roots;
        self.expire()?;
        let static_weirs = |names: &HashMap<Hash, String>, hash: &Hash| {
            names
                .get(hash)
                .map(|name| &config.static_tokens[name].weirs)
        };
        // Revoke removed assignments permanently, even if later restored.
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM static_scopes WHERE expires<=?", [oauth::now()])?;
        let scopes = tx
            .prepare(
                "SELECT hash,static_hash,weir FROM static_scopes
             UNION ALL SELECT hash,NULL,weir FROM scoped_tokens",
            )?
            .query_map([], |row| {
                let key: Option<Hash> = row.get(1)?;
                let name = row.get_ref(2)?.as_str()?;
                let allowed = match &key {
                    Some(hash) => static_weirs(&self.static_names, hash)
                        .is_some_and(|weirs| weirs.contains_key(name)),
                    None => config.oidc_allows(name),
                };
                Ok((row.get::<_, Hash>(0)?, key.is_some(), allowed))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (hash, is_static, allowed) in scopes {
            if !allowed {
                let sql = if is_static {
                    "DELETE FROM static_scopes WHERE hash=?"
                } else {
                    "DELETE FROM scoped_tokens WHERE hash=?"
                };
                tx.execute(sql, [hash])?;
            }
        }
        let pruned = Self::prune(tx, None, None)?;
        self.apply(pruned);
        let scopes = self
            .db
            .prepare("SELECT DISTINCT scope FROM forks WHERE scope IS NOT NULL")?
            .query_map([], |r| r.get::<_, Hash>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut callers = HashMap::new();
        for hash in scopes {
            if let Some(access) = self.session(hash, config)? {
                callers.insert(hash, access.instance);
            }
        }
        let mut query = self.db.prepare("SELECT id,memory_size FROM modules")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let size = row.get::<_, u32>(1)? as usize;
            let db_path = config.database.clone();
            let runtime = policy::Runtime::lazy(size, move || {
                let db = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                db.busy_timeout(Duration::from_secs(5))?;
                Ok(db.query_row("SELECT wasm FROM modules WHERE id=?", [id], |r| r.get(0))?)
            })?;
            self.modules.insert(id, runtime);
        }
        let mut instances = HashMap::<i64, Option<Arc<Instance>>>::new();
        // IDs are topological: a grant can reference only earlier grants.
        let mut query = self.db.prepare(
            "SELECT w.id,token_hash,module,configuration,s.sealed,t.id,t.sealed,w.expires_ms,
                      f.parent,f.scope,f.path,f.source FROM weirs w
                      LEFT JOIN forks f ON f.child=w.id
                      LEFT JOIN weir_secrets s ON s.weir=w.id
                      JOIN weir_state t ON t.weir=w.id ORDER BY w.id",
        )?;
        let mut upstreams = self.db.prepare(
            "SELECT name,parent,subject,static_hash,root_weir FROM upstreams WHERE child=?",
        )?;
        let mut rows = query.query([])?;
        'grants: while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            let instance = if let Some(source) = row.get::<_, Option<i64>>(11)? {
                let caller = if let Some(parent) = row.get::<_, Option<i64>>(8)? {
                    instances.get(&parent).and_then(Option::as_ref)
                } else {
                    callers.get(&row.get::<_, Hash>(9)?)
                };
                let path: Vec<String> = serde_cbor::from_slice(row.get_ref(10)?.as_blob()?)?;
                let node = caller
                    .and_then(|c| Self::resolve(c, &path))
                    .filter(|node| node.env.shared.id == source);
                let Some(node) = node else {
                    instances.insert(id, None);
                    continue;
                };
                node.fork(
                    caller.context("missing fork caller")?,
                    self.load_state(row.get(5)?, row.get(6)?)?,
                )
            } else {
                let mut parents = BTreeMap::new();
                let mut edges = upstreams.query([id])?;
                while let Some(edge) = edges.next()? {
                    let parent = if let Some(parent) = edge.get::<_, Option<i64>>(1)? {
                        instances.get(&parent).context("missing upstream")?.clone()
                    } else if let Some(hash) = edge.get::<_, Option<Hash>>(3)? {
                        // Delegations pin the deployment, even if its alias is reassigned.
                        edge.get::<_, Option<String>>(4)?
                            .filter(|target| {
                                static_weirs(&self.static_names, &hash)
                                    .is_some_and(|weirs| weirs.values().any(|name| name == target))
                            })
                            .map(|target| self.roots[&target].clone())
                    } else {
                        let sub: String = edge.get(2)?;
                        let name: String = edge.get(4)?;
                        if config.oidc_allows(&name) {
                            let subject = self.users.get(&sub).context("unknown subject")?;
                            Some(self.roots[&name].bind_root(subject.clone()))
                        } else {
                            None
                        }
                    };
                    // A missing deployment root disables the whole grant and its
                    // descendants. Keep every edge for the next restart.
                    let Some(parent) = parent else {
                        instances.insert(id, None);
                        continue 'grants;
                    };
                    parents.insert(edge.get(0)?, parent);
                }
                ensure!(
                    (1..=128).contains(&parents.len()),
                    "invalid stored upstream count"
                );
                let mut env = Env::delegated(parents.values().map(|p| &p.env));
                env.shared = self.load_state(row.get(5)?, row.get(6)?)?;
                env.configuration = serde_cbor::from_slice(row.get_ref(3)?.as_blob()?)?;
                if let Some(blob) = row.get(4)? {
                    env.secrets = Some(self.unseal(&weir_aad(id), blob)?);
                }
                let runtime = self
                    .modules
                    .get(&row.get::<_, i64>(2)?)
                    .context("missing module")?;
                Instance::bind(runtime.clone(), parents, env)
            };
            instances.insert(id, Some(instance.clone()));
            self.active.insert(
                row.get(1)?,
                Entry {
                    expires_ms: row.get(7)?,
                    parent: Parent::Grant(id),
                    instance,
                    cancel: watch::channel(()).0,
                },
            );
        }
        Ok(())
    }

    fn resolve<'a>(caller: &'a Instance, path: &[String]) -> Option<&'a Instance> {
        path.iter().try_fold(caller, |node, alias| {
            node.upstreams.get(alias).map(Arc::as_ref)
        })
    }

    pub fn fork(
        &mut self,
        caller: Hash,
        path: &[String],
        source: &Instance,
        value: Value,
        config: &Config,
    ) -> Result<Result<String, weirwall_weir::Denial>> {
        use weirwall_weir::Denial;
        if self.expiry_due() {
            self.expire()?;
        }
        let access = match self.lookup(caller) {
            Ok(access) => access,
            Err(_) => match self.session(caller, config)? {
                Some(access) => access,
                None => return Ok(Err(Denial::new(401, "caller expired"))),
            },
        };
        // Recheck the caller and source under the same lock as revocation.
        if !access.lifetime.valid()
            || Self::resolve(&access.instance, path)
                .is_none_or(|node| node.env.shared.id != source.env.shared.id)
        {
            return Ok(Err(Denial::new(401, "caller expired")));
        }
        let snapshot = StateSnapshot { revision: 0, value };
        if source.env.encode(&snapshot).is_err() {
            return Ok(Err(Denial::new(400, "fork environment too large")));
        }
        let (parent, scope) = match access.lifetime.parent {
            Parent::Grant(id) => (Some(id), None),
            _ => (None, Some(caller)),
        };
        let expires_ms = access.lifetime.expires_ms;
        let token = super::secret(super::PREFIX);
        let hash = digest(&token);
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO weirs(token_hash,configuration,expires_ms) VALUES (?,?,?)",
            params![hash, serde_cbor::to_vec(&Value::Null)?, expires_ms],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO forks(child,parent,scope,path,source) VALUES (?,?,?,?,?)",
            params![
                id,
                parent,
                scope,
                serde_cbor::to_vec(&path)?,
                source.env.shared.id
            ],
        )?;
        tx.execute("INSERT INTO weir_state(weir) VALUES (?)", [id])?;
        let state_id = tx.last_insert_rowid();
        let sealed = Self::seal(&self.key, &state_aad(state_id), &snapshot)?;
        tx.execute(
            "UPDATE weir_state SET sealed=? WHERE id=?",
            params![sealed, state_id],
        )?;
        let next = Self::next_deadline(&tx)?;
        tx.commit()?;
        self.schedule(next);
        let shared = Arc::new(WeirState {
            id: state_id,
            current: Arc::new(snapshot).into(),
        });
        self.active.insert(
            hash,
            Entry {
                expires_ms,
                parent: Parent::Grant(id),
                instance: source.fork(&access.instance, shared),
                cancel: watch::channel(()).0,
            },
        );
        Ok(Ok(token))
    }

    fn find_module(db: &Connection, sha256: &Hash, wasm: &[u8]) -> Result<Option<i64>> {
        Ok(db
            .query_row(
                "SELECT id FROM modules WHERE sha256=? AND wasm=?",
                params![sha256, wasm],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn lookup(&self, hash: Hash) -> Http<Access> {
        let entry = self.active.get(&hash).ok_or(Status::UNAUTHORIZED)?;
        Ok(Access {
            instance: entry.instance.clone(),
            lifetime: Lifetime {
                parent: entry.parent.clone(),
                expires_ms: entry.expires_ms,
                revoked: entry.cancel.subscribe(),
                renewed: None,
            },
        })
    }

    pub fn runtimes(&self) -> Vec<Arc<policy::Runtime>> {
        self.roots
            .values()
            .map(|node| node.runtime.clone())
            .chain(self.modules.values().cloned())
            .collect()
    }

    pub fn runtime(&self, wasm: &[u8]) -> Result<Option<Arc<policy::Runtime>>> {
        let sha256: Hash = Sha256::digest(wasm).into();
        Ok(Self::find_module(&self.db, &sha256, wasm)?
            .and_then(|id| self.modules.get(&id).cloned()))
    }

    pub fn insert(
        &mut self,
        hash: Hash,
        log_hash: Hash,
        registration: weirwall_weir::RegisterWeir,
        runtime: Arc<policy::Runtime>,
        parents: BTreeMap<String, Access>,
    ) -> Result<Status> {
        if self.expiry_due() {
            self.expire()?;
        }
        // Recheck inside the same critical section as revocation, after compilation.
        if !parents.values().all(|p| p.lifetime.valid()) {
            return Ok(Status::UNAUTHORIZED);
        }
        // Scoped login tokens authorize issuance only. Delegated parents bound
        // the grant's lifetime even when it has no explicit TTL.
        let now = now_ms();
        let keepalive_ms = registration
            .keepalive_seconds
            .map(|interval| u64::from(interval.get()) * 1000);
        let expires_ms = parents
            .values()
            .filter(|p| matches!(p.lifetime.parent, Parent::Grant(_)))
            .filter_map(|p| p.lifetime.expires_ms)
            .chain(
                registration
                    .ttl_seconds
                    .map(|ttl| now + u64::from(ttl.get()) * 1000),
            )
            .min();
        let tx = self.db.transaction()?;
        let weirwall_weir::WeirSpec {
            wasm,
            configuration,
            secrets,
            memory_size,
            ..
        } = registration.spec;
        let wasm = wasm.into_vec();
        let sha256: Hash = Sha256::digest(&wasm).into();
        let size = memory_size.max(runtime.size() as u32);
        let module = if let Some(id) = Self::find_module(&tx, &sha256, &wasm)? {
            tx.execute(
                "UPDATE modules SET memory_size=max(memory_size,?) WHERE id=?",
                params![size, id],
            )?;
            id
        } else {
            tx.execute(
                "INSERT INTO modules(sha256,wasm,memory_size) VALUES (?,?,?)",
                params![sha256, wasm, size],
            )?;
            tx.last_insert_rowid()
        };
        tx.execute(
            "INSERT INTO weirs(token_hash,module,configuration,expires_ms,keepalive_ms,keepalive_until_ms)
             VALUES (?,?,?,?,?,?)",
            params![
                hash,
                module,
                serde_cbor::to_vec(&configuration)?,
                expires_ms,
                keepalive_ms,
                keepalive_ms.map(|interval| now + interval)
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute("INSERT INTO weir_state(weir) VALUES (?)", [id])?;
        let state_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO log_readers(token_hash,state_id) VALUES (?,?)",
            params![log_hash, state_id],
        )?;
        let secrets = (secrets != weirwall_weir::Value::Null).then_some(secrets);
        if let Some(value) = &secrets {
            let sealed = Self::seal(&self.key, &weir_aad(id), value)?;
            tx.execute(
                "INSERT INTO weir_secrets(weir,sealed) VALUES (?,?)",
                params![id, sealed],
            )?;
        }
        for (name, parent) in &parents {
            let (upstream, subject, static_hash, weir) = match &parent.lifetime.parent {
                Parent::Subject(sub, weir) => (None, Some(sub), None, Some(weir)),
                Parent::Grant(id) => (Some(id), None, None, None),
                Parent::Static(hash, weir) => (None, None, Some(hash), Some(weir)),
            };
            tx.execute(
                "INSERT INTO upstreams(child,name,parent,subject,static_hash,root_weir) VALUES (?,?,?,?,?,?)",
                params![id, name, upstream, subject, static_hash, weir],
            )?;
        }
        let next = Self::next_deadline(&tx)?;
        tx.commit()?;
        self.schedule(next);
        let state = self.load_state(state_id, None)?;
        let shared = self.modules.entry(module).or_insert(runtime);
        shared.grow(size as usize);
        let mut env = Env::delegated(parents.values().map(|p| &p.instance.env));
        env.shared = state;
        env.configuration = Some(configuration);
        env.secrets = secrets;
        let instance = Instance::bind(
            shared.clone(),
            parents
                .into_iter()
                .map(|(name, p)| (name, p.instance))
                .collect(),
            env,
        );
        self.active.insert(
            hash,
            Entry {
                expires_ms,
                parent: Parent::Grant(id),
                instance,
                cancel: watch::channel(()).0,
            },
        );
        Ok(Status::OK)
    }

    fn next_deadline(db: &Connection) -> Result<Option<u64>> {
        Ok(db.query_row("SELECT min(deadline_ms) FROM weirs", [], |row| row.get(0))?)
    }

    fn schedule(&self, next: Option<u64>) {
        if *self.next_expiry.borrow() != next {
            self.next_expiry.send_replace(next);
        }
    }

    pub fn expiry_due(&self) -> bool {
        self.next_expiry.borrow().is_some_and(|t| t <= now_ms())
    }

    pub fn keepalive(&mut self, hash: Hash) -> Result<Status> {
        // Expire ancestors too, even if the timer is still waiting for the store.
        let now = now_ms();
        if self.next_expiry.borrow().is_some_and(|t| t <= now) {
            self.delete_grants(None, Some(now))?;
        }
        if !self.active.contains_key(&hash) {
            return Ok(Status::UNAUTHORIZED);
        }
        let tx = self.db.transaction()?;
        if tx.execute(
            "UPDATE weirs SET keepalive_until_ms=?1+keepalive_ms
             WHERE token_hash=?2 AND keepalive_ms IS NOT NULL",
            params![now, hash],
        )? == 0
        {
            return Ok(Status::BAD_REQUEST);
        }
        let next = Self::next_deadline(&tx)?;
        tx.commit()?;
        self.schedule(next);
        Ok(Status::NO_CONTENT)
    }

    pub fn expiry_schedule(&self) -> watch::Receiver<Option<u64>> {
        self.next_expiry.subscribe()
    }

    pub fn expire(&mut self) -> Result<()> {
        self.delete_grants(None, Some(now_ms()))?;
        Ok(())
    }

    fn index_log(db: &Connection, sub: &str, state_id: i64, sequence: i64) -> Result<()> {
        let written = db.execute(
            "INSERT INTO subject_logs(sub,position,state_id,sequence)
             VALUES (?1, (SELECT coalesce(max(position),0)+1 FROM subject_logs WHERE sub=?1), ?2, ?3)",
            params![sub, state_id, sequence],
        )?;
        ensure!(written == 1, "log index insert skipped");
        Ok(())
    }

    pub fn append_logs(
        &mut self,
        state_id: i64,
        user: Option<&policy::User>,
        compressed: Vec<u8>,
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        let sequence = tx.query_row(
            "INSERT INTO weir_logs(state_id,sequence,compressed)
             VALUES (?1, (SELECT coalesce(max(sequence),0)+1 FROM weir_logs WHERE state_id=?1), ?2)
             RETURNING sequence",
            params![state_id, compressed],
            |row| row.get(0),
        )?;
        if let Some(user) = user {
            Self::index_log(&tx, &user.sub, state_id, sequence)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn subject_logs(&self, hash: Hash, after: i64) -> Result<Http<Option<(i64, Vec<u8>)>>> {
        let Some(Some(Identity {
            sub,
            is_static: false,
            weir: None,
        })) = self.identity(Credential::Access(hash))?
        else {
            return Ok(Err(Status::UNAUTHORIZED));
        };
        Ok(Ok(self.db.query_row(
            "SELECT position,compressed FROM subject_logs JOIN weir_logs USING(state_id,sequence)
             WHERE sub=? AND position>? ORDER BY position LIMIT 1",
            params![sub, after], |row| Ok((row.get(0)?, row.get(1)?))
        ).optional()?))
    }

    pub fn logs(&self, hash: Hash, after: i64) -> Result<Http<Option<(i64, Vec<u8>)>>> {
        let state_id = match self.root_log_readers.get(&hash) {
            Some(id) => *id,
            None => {
                let Some(id) = self
                    .db
                    .query_row(
                        "SELECT state_id FROM log_readers WHERE token_hash=?",
                        [hash],
                        |row| row.get(0),
                    )
                    .optional()?
                else {
                    return Ok(Err(Status::UNAUTHORIZED));
                };
                id
            }
        };
        Ok(Ok(self.db.query_row(
            "SELECT sequence,compressed FROM weir_logs WHERE state_id=? AND sequence>? ORDER BY sequence LIMIT 1",
            params![state_id, after], |row| Ok((row.get(0)?, row.get(1)?))
        ).optional()?))
    }

    pub fn revoke(&mut self, hash: Hash) -> Result<Status> {
        Ok(if self.delete_grants(Some(hash), None)? {
            Status::NO_CONTENT
        } else {
            Status::UNAUTHORIZED
        })
    }

    fn delete_grants(&mut self, hash: Option<Hash>, cutoff: Option<u64>) -> Result<bool> {
        let tx = self.db.transaction()?;
        let pruned = Self::prune(tx, hash, cutoff)?;
        let deleted = !pruned.revoked.is_empty();
        self.apply(pruned);
        Ok(deleted)
    }

    // Commit session invalidation and deletion of all dependent grants together.
    fn prune(
        tx: rusqlite::Transaction<'_>,
        hash: Option<Hash>,
        cutoff: Option<u64>,
    ) -> Result<Pruned> {
        // UNION visits a descendant only once even if multiple paths reach it.
        let revoked = tx
            .prepare(
                "WITH RECURSIVE revoked(id) AS (
                    SELECT id FROM weirs WHERE token_hash=?1 OR deadline_ms<=?2
                    UNION SELECT child FROM forks WHERE ?1 IS NULL AND scope IS NOT NULL
                        AND NOT EXISTS (SELECT 1 FROM scoped_tokens WHERE hash=scope)
                        AND NOT EXISTS (SELECT 1 FROM static_scopes WHERE hash=scope)
                    UNION SELECT child FROM upstreams JOIN revoked ON parent=revoked.id
                    UNION SELECT child FROM forks JOIN revoked ON parent=revoked.id
                ) DELETE FROM weirs WHERE id IN (SELECT id FROM revoked) RETURNING token_hash",
            )?
            .query_map(params![hash, cutoff], |row| row.get::<_, Hash>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let next = Self::next_deadline(&tx)?;
        if revoked.is_empty() {
            tx.commit()?;
            return Ok(Pruned {
                revoked,
                removed: Vec::new(),
                next,
            });
        }
        let removed = tx
            .prepare("DELETE FROM modules WHERE id NOT IN (SELECT module FROM weirs WHERE module IS NOT NULL) RETURNING id")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tx.commit()?;
        Ok(Pruned {
            revoked,
            removed,
            next,
        })
    }

    fn apply(
        &mut self,
        Pruned {
            revoked,
            removed,
            next,
        }: Pruned,
    ) {
        self.schedule(next);
        for id in removed {
            self.modules.remove(&id);
        }
        for hash in revoked {
            self.active.remove(&hash);
        }
    }
}
