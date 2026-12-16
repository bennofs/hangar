//! Durable scope policy. Only generated IDs are filesystem components.
use super::*;
pub const DENIED: &str = "not found or access denied";
// A post-commit fault must never roll back the in-memory view.
#[must_use]
pub struct Publication(Result<()>);

impl Publication {
    pub fn finish(self) -> Result<()> {
        self.0
            .map_err(|e| anyhow::anyhow!("catalog committed but acknowledgement failed: {e:#}"))
    }

    pub fn remove(self, path: PathBuf) -> Result<()> {
        fs::remove_dir_all(path)?;
        self.finish()
    }
}

type Map<T> = BTreeMap<String, T>;
#[derive(Default, PartialEq, Clone)]
pub struct Scope {
    pub members: Vec<String>,
    pub shared: bool,
    pub relai: bool,
    pub relai_config: String,
}
impl Scope {
    pub fn policy(&self) -> Option<&str> {
        self.relai.then_some(self.relai_config.as_str())
    }
}
#[derive(Default, Clone)]
pub struct Catalog {
    pub scopes: Map<Scope>,
    pub keys: Map<String>,
    pub instances: Map<Vm>,
}
pub struct Access {
    pub scope: String,
    pub user: Option<String>,
}
pub fn is_id(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn name(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 63
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            && !is_id(s),
        "invalid name"
    );
    Ok(())
}
impl Access {
    pub fn human(&self) -> Result<&str> {
        self.user.as_deref().context("human membership required")
    }
    pub fn member(&self, scope: &Scope) -> bool {
        self.user
            .as_ref()
            .is_some_and(|user| scope.members.contains(user))
    }
    pub fn can_read(&self, c: &Catalog, scope: &str) -> bool {
        scope == self.scope
            || scope == "global"
            || c.scopes.get(scope).is_some_and(|s| self.member(s))
    }
    pub fn source<'a>(&self, c: &'a Catalog, reference: Option<&str>) -> Result<&'a Vm> {
        let Some(reference) = reference else {
            return c
                .find(&self.scope, "default", Some(InstanceKind::Image))?
                .or(c.find("global", "default", Some(InstanceKind::Image))?)
                .context("no default image");
        };
        let (scope, name) = match reference.split_once('/') {
            Some(("vm" | "image", _)) | None => (self.scope.as_str(), reference),
            Some((scope, rest)) => (scope, rest),
        };
        ensure!(self.can_read(c, scope), DENIED);
        c.find(scope, name, None)?.context(DENIED)
    }
    pub fn resolve<'a>(&self, c: &'a Catalog, reference: &str) -> Result<&'a Vm> {
        c.find(&self.scope, reference, None)?.context(DENIED)
    }
    pub fn vm(&self, c: &Catalog, reference: &str) -> Result<Vm> {
        c.find(&self.scope, reference, Some(InstanceKind::Vm))?
            .cloned()
            .context(DENIED)
    }
    pub fn delete(&self, c: &mut Catalog, id: &str) -> Result<()> {
        let v = c.instances.get(id).context(DENIED)?;
        ensure!(v.scope == self.scope, DENIED);
        if v.frozen {
            self.human()?;
        }
        ensure!(!v.running, "stop VM first");
        c.free(id)?;
        c.instances.remove(id);
        Ok(())
    }
    pub fn scopes(&self, c: &Catalog) -> Vec<Value> {
        c.scopes
            .iter()
            .filter(|(n, s)| *n == "global" || **n == self.scope || self.member(s))
            .map(|(n, s)| {
                json!({"kind":"scope", "name":n, "shared":s.shared, "relai":s.relai,"relai_config":s.relai_config,
                "state":if s.relai {"relai"} else {"online"}, "selected":*n == self.scope})
            })
            .collect()
    }
    pub fn keys(&self, c: &Catalog) -> Result<Value> {
        self.human()?;
        Ok(json!(
            c.keys
                .iter()
                .filter(|(_, s)| **s == self.scope)
                .map(|(k, _)| k)
                .collect::<Vec<_>>()
        ))
    }
    pub fn manage(&self, c: &mut Catalog, op: &Op) -> Result<Value> {
        let user = self.human()?;
        match op {
            Op::Scope { name: n, join, key } => {
                name(n)?;
                ensure!(
                    !n.starts_with("home-") && !matches!(n.as_str(), "global" | "vm" | "image"),
                    "scope unavailable"
                );
                if let Some(scope) = c.scopes.get_mut(n) {
                    let key = key
                        .as_deref()
                        .context("scope key required (--key or PASIV_INVITE)")?;
                    ensure!(scope.shared && c.keys.get(&hash(key)) == Some(n), DENIED);
                    if !scope.members.iter().any(|u| u == user) {
                        scope.members.push(user.into());
                    }
                } else {
                    ensure!(!join, DENIED);
                    c.scopes.insert(
                        n.clone(),
                        Scope {
                            members: vec![user.into()],
                            shared: true,
                            ..Scope::default()
                        },
                    );
                }
                return Ok(json!(n));
            }
            Op::Key(KeyOp::Create) => {
                ensure!(self.scope != "global", DENIED);
                let key = random(32)?;
                c.keys.insert(hash(&key), self.scope.clone());
                return Ok(json!(key));
            }
            Op::Key(KeyOp::Revoke { id }) => {
                ensure!(c.keys.get(id) == Some(&self.scope), DENIED);
                c.keys.remove(id);
            }
            _ => bail!("unsupported operation"),
        }
        Ok(Value::Null)
    }
}
impl Catalog {
    pub fn find(
        &self,
        scope: &str,
        reference: &str,
        kind: Option<InstanceKind>,
    ) -> Result<Option<&Vm>> {
        let (prefix, name) = if let Some(s) = reference.strip_prefix("vm/") {
            (Some(InstanceKind::Vm), s)
        } else if let Some(s) = reference.strip_prefix("image/") {
            (Some(InstanceKind::Image), s)
        } else {
            (None, reference)
        };
        ensure!(kind.is_none() || prefix.is_none() || kind == prefix, DENIED);
        let kind = kind.or(prefix);
        let mut matches = self.instances.values().filter(|v| {
            v.scope == scope
                && kind.is_none_or(|k| v.frozen == (k == InstanceKind::Image))
                && (v.id == name
                    || !name.is_empty() && (v.name == name || v.frozen && v.digest == name))
        });
        let result = matches.next();
        ensure!(
            matches.next().is_none(),
            "ambiguous image, specify an image ID"
        );
        Ok(result)
    }

    pub fn free_slot(&self) -> Result<u32> {
        let used: std::collections::BTreeSet<_> = self
            .instances
            .values()
            .filter(|v| !v.frozen)
            .map(|x| x.slot)
            .collect();
        (1..1048575)
            .find(|n| !used.contains(n))
            .context("address pool full")
    }

    pub fn free(&self, id: &str) -> Result<()> {
        ensure!(
            !self
                .instances
                .values()
                .any(|x| x.attached.as_deref() == Some(id)),
            "disk already attached"
        );
        Ok(())
    }
}
// The broker holds an exclusive root lock. Keep live watches in memory and
// publish catalog changes only after the corresponding transaction commits.
pub struct Store {
    conn: rusqlite::Connection,
    pub current: Catalog,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        ensure!(
            !dir.join("catalog").try_exists()?,
            "legacy JSON catalog found; use a new PASIV_ROOT"
        );
        let path = dir.join("catalog.sqlite");
        let conn = rusqlite::Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            ensure!(
                !conn.prepare("SELECT 1 FROM sqlite_schema")?.exists([])?,
                "unrecognized catalog"
            );
            // Never collect existing disks as garbage after a missing or truncated DB.
            for entry in fs::read_dir(dir)? {
                ensure!(
                    !is_id(&entry?.file_name().to_string_lossy()),
                    "missing catalog for existing instance data"
                );
            }
            conn.execute_batch(include_str!("schema.sql"))?;
        } else {
            ensure!(version == 2, "unsupported catalog version {version}");
        }
        let status: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        ensure!(status == "ok", "catalog integrity check failed: {status}");
        ensure!(
            !conn.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "broken catalog reference"
        );
        let mut c = Catalog::default();
        {
            let mut stmt =
                conn.prepare("SELECT name,members,shared,relai,relai_config FROM scopes")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                c.scopes.insert(
                    row.get(0)?,
                    Scope {
                        members: serde_json::from_str(&row.get::<_, String>(1)?)?,
                        shared: row.get(2)?,
                        relai: row.get(3)?,
                        relai_config: row.get(4)?,
                    },
                );
            }
            let mut stmt = conn.prepare("SELECT kind,settings,filesystem FROM instances")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let mut v: Vm = serde_json::from_str(&row.get::<_, String>(1)?)?;
                v.frozen = row.get::<_, String>(0)? == "image";
                v.fs = row.get(2)?;
                c.instances.insert(v.id.clone(), v);
            }
        }
        c.keys = conn
            .prepare("SELECT hash,scope FROM keys")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self { conn, current: c })
    }

    pub fn commit(&mut self, next: Catalog) -> Result<Publication> {
        let old = &self.current;
        checkpoint!("catalog.begin");
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        checkpoint!("catalog.write");
        for (key, s) in &next.scopes {
            if old.scopes.get(key) != Some(s) {
                tx.execute(
                    "INSERT INTO scopes VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
                     members=excluded.members,relai=excluded.relai,relai_config=excluded.relai_config",
                    (key, serde_json::to_string(&s.members)?, s.shared, s.relai, &s.relai_config),
                )?;
            }
        }
        for key in old.keys.keys().filter(|k| !next.keys.contains_key(*k)) {
            tx.execute("DELETE FROM keys WHERE hash=?", [key])?;
        }
        for (key, scope) in &next.keys {
            if !old.keys.contains_key(key) {
                tx.execute("INSERT INTO keys VALUES(?,?)", (key, scope))?;
            }
        }
        for id in old
            .instances
            .keys()
            .filter(|id| !next.instances.contains_key(*id))
        {
            tx.execute("DELETE FROM instances WHERE id=?", [id])?;
        }
        // Release replaced names before inserting their new owners, regardless of ID order.
        for (id, v) in &next.instances {
            if old
                .instances
                .get(id)
                .is_some_and(|prev| prev.name != v.name)
            {
                tx.execute(
                    "UPDATE instances SET settings=? WHERE id=?",
                    (serde_json::to_string(v)?, id),
                )?;
            }
        }
        for (id, i) in &next.instances {
            let prev = old.instances.get(id);
            if prev.is_none() || !i.frozen {
                let kind = if i.frozen { "image" } else { "vm" };
                tx.prepare_cached(
                    "INSERT INTO instances(id,kind,settings,filesystem) VALUES(?,?,?,?) ON CONFLICT(id)
                     DO UPDATE SET settings=excluded.settings WHERE settings<>excluded.settings",
                )?.execute((id, kind, serde_json::to_string(i)?, &i.fs))?;
            }
        }
        checkpoint!("catalog.commit");
        tx.commit()?;
        self.current = next;
        #[cfg(feature = "fault-injection")]
        let result = crate::faults::hit("catalog.durable");
        #[cfg(not(feature = "fault-injection"))]
        let result = Ok(());
        Ok(Publication(result))
    }
    pub fn access(&mut self, q: &Request, user: Option<String>) -> Result<Access> {
        let scope = if let Some(u) = &user {
            let home = format!("home-{}", &hash(u)[..20]);
            if !self.current.scopes.contains_key(&home) {
                let mut next = self.current.clone();
                next.scopes.insert(
                    home.clone(),
                    Scope {
                        members: vec![u.clone()],
                        ..Scope::default()
                    },
                );
                self.commit(next)?.finish()?;
            }
            let id = q.scope.clone().unwrap_or(home);
            ensure!(
                id == "global"
                    || self
                        .current
                        .scopes
                        .get(&id)
                        .is_some_and(|s| s.members.contains(u)),
                DENIED
            );
            id
        } else {
            let id = self
                .current
                .keys
                .get(&hash(q.token.as_deref().context(DENIED)?))
                .context(DENIED)?;
            let selected = q.scope.as_ref().unwrap_or(id);
            ensure!(
                selected == id
                    || selected == "global"
                        && matches!(
                            q.op,
                            Op::List { .. } | Op::Inspect { .. } | Op::Export { .. }
                        ),
                DENIED
            );
            selected.clone()
        };
        Ok(Access { scope, user })
    }
}

#[cfg(all(test, not(feature = "fault-injection")))]
mod tests {
    use super::*;

    #[test]
    fn scope_sources_and_defaults_survive_restart() -> Result<()> {
        let dir = env::temp_dir().join(format!("pasiv-test-{}", random(12)?));
        fs::create_dir(&dir)?;
        let mut store = Store::open(&dir)?;
        let mut c = store.current.clone();
        let user = Access {
            scope: "team".into(),
            user: Some("alice".into()),
        };
        let key = Access {
            scope: "team".into(),
            user: None,
        };
        for scope in ["team", "other"] {
            c.scopes.insert(
                scope.into(),
                Scope {
                    members: vec!["alice".into()],
                    ..Scope::default()
                },
            );
        }
        for (scope, name, frozen) in [
            ("global", "default", true),
            ("other", "default", true),
            ("other", "live", false),
        ] {
            let id = random(12)?;
            c.instances.insert(
                id.clone(),
                Vm {
                    id,
                    name: name.into(),
                    scope: scope.into(),
                    frozen,
                    ..Vm::default()
                },
            );
        }
        store.commit(c)?.finish()?;
        let mut conflict = store.current.clone();
        let mut copy = user.source(&conflict, None)?.clone();
        copy.id = random(12)?;
        conflict.instances.insert(copy.id.clone(), copy);
        conflict.keys.insert("rollback".into(), "team".into());
        assert!(store.commit(conflict).is_err());
        drop(store);
        let mut c = Store::open(&dir)?.current;
        assert!(c.keys.is_empty());
        assert_eq!(key.source(&c, None)?.scope, "global");
        assert_eq!(user.source(&c, Some("other/image/default"))?.scope, "other");
        assert!(!user.source(&c, Some("other/live"))?.frozen);
        assert!(key.source(&c, Some("other/vm/live")).is_err());
        assert!(key.source(&c, Some("global/default"))?.frozen);
        assert!(user.vm(&c, "other/live").is_err());
        let mut local = user.source(&c, None)?.clone();
        local.id = random(12)?;
        local.scope = "team".into();
        c.instances.insert(local.id.clone(), local);
        assert_eq!(user.source(&c, None)?.scope, "team");
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn never_initialize_over_existing_data() -> Result<()> {
        let dir = env::temp_dir().join(format!("pasiv-test-{}", random(12)?));
        fs::create_dir(&dir)?;
        fs::write(dir.join("catalog"), "{}")?;
        assert!(Store::open(&dir).is_err());
        fs::remove_file(dir.join("catalog"))?;
        fs::create_dir(dir.join(random(12)?))?;
        assert!(Store::open(&dir).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
