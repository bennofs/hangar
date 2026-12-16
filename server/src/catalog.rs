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
    pub default: Option<String>,
    pub offline: bool,
}
#[derive(Default, Clone)]
pub struct Catalog {
    pub scopes: Map<Scope>,
    pub keys: Map<String>,
    pub public: Option<String>,
    pub vms: Map<Vm>,
    pub images: Map<Image>,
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
impl Image {
    fn matches(&self, reference: &str) -> bool {
        self.id == reference
            || !self.digest.is_empty() && self.digest == reference
            || !self.name.is_empty() && self.name == reference
    }
}
impl Access {
    pub fn human(&self) -> Result<&str> {
        self.user.as_deref().context("human membership required")
    }
    pub fn visible(&self, i: &Image) -> bool {
        i.public || i.scope == self.scope || i.shares.contains(&self.scope)
    }
    // A visible image from another scope may still collide with a local VM.
    pub fn resolve(&self, c: &Catalog, reference: &str) -> Result<InstanceKind> {
        let vm = self.vm(&c.vms, reference).is_ok();
        let image = !reference.starts_with("vm/")
            && c.images.values().any(|i| {
                self.visible(i) && i.matches(reference.strip_prefix("image/").unwrap_or(reference))
            });
        match (vm, image) {
            (true, true) => {
                bail!("ambiguous name '{reference}'; specify vm/{reference} or image/{reference}")
            }
            (true, false) => Ok(InstanceKind::Vm),
            (false, true) => Ok(InstanceKind::Image),
            _ => bail!(DENIED),
        }
    }
    pub fn delete_image(&self, c: &mut Catalog, reference: &str) -> Result<String> {
        self.human()?;
        let reference = reference.strip_prefix("image/").unwrap_or(reference);
        let mut matches = c
            .images
            .values()
            .filter(|i| i.scope == self.scope && i.matches(reference));
        let id = matches.next().context(DENIED)?.id.clone();
        ensure!(
            matches.next().is_none(),
            "ambiguous image, specify an image ID"
        );
        c.images.remove(&id);
        if c.public.as_ref() == Some(&id) {
            c.public = None;
        }
        for scope in c.scopes.values_mut() {
            if scope.default.as_ref() == Some(&id) {
                scope.default = None;
            }
        }
        Ok(id)
    }
    pub fn image<'a>(&self, c: &'a Catalog, id: Option<&str>) -> Result<&'a Image> {
        let s = id
            .or(c.scopes[&self.scope].default.as_deref())
            .or(c.public.as_deref())
            .context("no default image")?;
        let s = s.strip_prefix("image/").unwrap_or(s);
        let mut matches = c
            .images
            .values()
            .filter(|i| self.visible(i) && i.matches(s));
        let mut best = matches.next().context(DENIED)?;
        let mut ambiguous = false;
        for i in matches {
            if i.scope == self.scope && best.scope != self.scope {
                best = i;
                ambiguous = false;
            } else if (i.scope == self.scope) == (best.scope == self.scope) {
                ambiguous = true;
            }
        }
        ensure!(!ambiguous, "ambiguous image, specify an image ID");
        Ok(best)
    }
    pub fn vm(&self, map: &Map<Vm>, s: &str) -> Result<Vm> {
        let s = s.strip_prefix("vm/").unwrap_or(s);
        map.values()
            .find(|v| v.scope == self.scope && (v.id == s || v.name == s))
            .cloned()
            .context(DENIED)
    }
    pub fn list(&self, c: &Catalog, op: &Op) -> Result<Value> {
        let user = self.human()?;
        match op {
            Op::Scope(ScopeOp::List) => {
                let mut items = Vec::new();
                for (n, s) in &c.scopes {
                    if s.members.iter().any(|u| u == user) {
                        items.push(json!({"scope":n,"shared":s.shared,"offline":s.offline,"default":s.default}));
                    }
                }
                Ok(Value::Array(items))
            }
            Op::Key(KeyOp::List) => {
                let ids: Vec<_> = c
                    .keys
                    .iter()
                    .filter(|(_, s)| **s == self.scope)
                    .map(|(k, _)| k)
                    .collect();
                Ok(json!(ids))
            }
            _ => bail!("unsupported listing"),
        }
    }
    pub fn manage(&self, c: &mut Catalog, op: &Op) -> Result<Value> {
        let user = self.human()?;
        match op {
            Op::Scope(ScopeOp::Create { name: n }) => {
                name(n)?;
                ensure!(
                    !n.starts_with("home-") && !c.scopes.contains_key(n),
                    "scope unavailable"
                );
                let default = c.scopes[&self.scope]
                    .default
                    .clone()
                    .filter(|id| c.images[id].public)
                    .or(c.public.clone());
                c.scopes.insert(
                    n.clone(),
                    Scope {
                        members: vec![user.into()],
                        shared: true,
                        default,
                        ..Scope::default()
                    },
                );
                return Ok(json!(n));
            }
            Op::Scope(ScopeOp::Join { invite }) => {
                let id = c.keys.get(&hash(invite)).context(DENIED)?;
                let s = c.scopes.get_mut(id).context(DENIED)?;
                ensure!(user.starts_with("oidc-") && s.shared, DENIED);
                if !s.members.iter().any(|u| u == user) {
                    s.members.push(user.into())
                }
                return Ok(json!(id));
            }
            Op::Key(KeyOp::Create) => {
                let key = random(32)?;
                c.keys.insert(hash(&key), self.scope.clone());
                return Ok(json!(key));
            }
            Op::Key(KeyOp::Revoke { id }) => {
                ensure!(c.keys.get(id) == Some(&self.scope), DENIED);
                c.keys.remove(id);
            }
            Op::Scope(ScopeOp::DefaultImage {
                image,
                global: false,
            }) => {
                let id = self.image(c, Some(image))?.id.clone();
                c.scopes.get_mut(&self.scope).unwrap().default = Some(id);
            }
            Op::Scope(ScopeOp::DefaultImage {
                image,
                global: true,
            }) => {
                let i = self.image(c, Some(image))?;
                ensure!(i.public, DENIED);
                c.public = Some(i.id.clone());
            }
            Op::Share { image, scope } => {
                let i = self.image(c, Some(image))?;
                ensure!(
                    i.scope == self.scope && c.scopes.contains_key(scope),
                    DENIED
                );
                let id = i.id.clone();
                let shares = &mut c.images.get_mut(&id).unwrap().shares;
                if !shares.contains(scope) {
                    shares.push(scope.clone())
                }
            }
            _ => bail!("unsupported operation"),
        }
        Ok(Value::Null)
    }
}
impl Catalog {
    pub fn free_slot(&self) -> Result<u32> {
        let used: std::collections::BTreeSet<_> = self.vms.values().map(|x| x.slot).collect();
        (1..1048575)
            .find(|n| !used.contains(n))
            .context("address pool full")
    }

    pub fn free(&self, id: &str) -> Result<()> {
        ensure!(
            !self.vms.values().any(|x| x.attached.as_deref() == Some(id)),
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
            ensure!(version == 1, "unsupported catalog version {version}");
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
                conn.prepare("SELECT name,members,shared,offline,default_image FROM scopes")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                c.scopes.insert(
                    row.get(0)?,
                    Scope {
                        members: serde_json::from_str(&row.get::<_, String>(1)?)?,
                        shared: row.get(2)?,
                        offline: row.get(3)?,
                        default: row.get(4)?,
                    },
                );
            }
            let mut stmt = conn.prepare("SELECT kind,settings,public,filesystem FROM instances")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let v: Vm = serde_json::from_str(&row.get::<_, String>(1)?)?;
                if row.get::<_, String>(0)? == "vm" {
                    c.vms.insert(v.id.clone(), v);
                } else {
                    c.images.insert(
                        v.id.clone(),
                        Image {
                            vm: v,
                            public: row.get(2)?,
                            fs: row.get(3)?,
                            shares: vec![],
                        },
                    );
                }
            }
            let mut stmt = conn.prepare("SELECT image,scope FROM shares")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                c.images
                    .get_mut(&row.get::<_, String>(0)?)
                    .context("invalid image share")?
                    .shares
                    .push(row.get(1)?);
            }
        }
        c.keys = conn
            .prepare("SELECT hash,scope FROM keys")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        c.public = conn.query_row("SELECT global_image FROM defaults", [], |row| row.get(0))?;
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
                     members=excluded.members,offline=excluded.offline,default_image=excluded.default_image",
                    (key, serde_json::to_string(&s.members)?, s.shared, s.offline, &s.default),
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
            .vms
            .keys()
            .chain(old.images.keys())
            .filter(|k| !next.vms.contains_key(*k) && !next.images.contains_key(*k))
        {
            tx.execute("DELETE FROM instances WHERE id=?", [id])?;
        }
        // Release replaced names before inserting their new owners, regardless of ID order.
        for (id, i) in &next.images {
            if let Some(prev) = old.images.get(id)
                && prev.name != i.name
            {
                tx.execute(
                    "UPDATE instances SET settings=? WHERE id=?",
                    (serde_json::to_string(&i.vm)?, id),
                )?;
            }
        }
        for (id, i) in &next.images {
            let prev = old.images.get(id);
            if prev.is_none() {
                tx.execute(
                    "INSERT INTO instances(id,kind,settings,public,filesystem) VALUES(?,'image',?,?,?)",
                    (id, serde_json::to_string(&i.vm)?, i.public, &i.fs),
                )?;
            }
            for scope in i
                .shares
                .iter()
                .filter(|s| prev.is_none_or(|p| !p.shares.contains(s)))
            {
                tx.execute("INSERT INTO shares VALUES(?,?)", (id, scope))?;
            }
        }
        {
            let mut put = tx.prepare_cached(
                "INSERT INTO instances(id,kind,settings) VALUES(?,'vm',?) ON CONFLICT(id)
                 DO UPDATE SET settings=excluded.settings WHERE settings<>excluded.settings",
            )?;
            for (id, v) in &next.vms {
                put.execute((id, serde_json::to_string(v)?))?;
            }
        }
        if old.public != next.public {
            tx.execute("UPDATE defaults SET global_image=?", [&next.public])?;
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
                self.current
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
            ensure!(q.scope.as_ref().is_none_or(|s| s == id), DENIED);
            id.clone()
        };
        Ok(Access { scope, user })
    }
}

#[cfg(all(test, not(feature = "fault-injection")))]
mod tests {
    use super::*;

    #[test]
    fn catalog_rolls_back_name_conflicts_and_recovers_pins() -> Result<()> {
        let dir = env::temp_dir().join(format!("pasiv-test-{}", random(12)?));
        fs::create_dir(&dir)?;
        let mut store = Store::open(&dir)?;
        let mut c = Catalog::default();
        for scope in ["owner", "team"] {
            c.scopes.insert(scope.into(), Scope::default());
        }
        let id = random(12)?;
        let vm = Vm {
            id: id.clone(),
            scope: "owner".into(),
            name: "base".into(),
            ..Vm::default()
        };
        c.images.insert(
            id.clone(),
            Image {
                vm: vm.clone(),
                public: true,
                shares: vec!["team".into()],
                fs: None,
            },
        );
        c.public = Some(id.clone());
        store.commit(c)?.finish()?;
        let mut next = store.current.clone();
        next.scopes.get_mut("team").unwrap().default = Some(id.clone());
        store.commit(next)?.finish()?;

        let mut conflict = store.current.clone();
        conflict.keys.insert("rollback".into(), "owner".into());
        let mut copy = vm;
        copy.id = random(12)?;
        conflict.vms.insert(copy.id.clone(), copy.clone());
        assert!(store.commit(conflict).is_err());
        assert!(store.current.keys.is_empty());
        drop(store);

        let mut store = Store::open(&dir)?;
        assert!(store.current.keys.is_empty());
        assert_eq!(store.current.images[&id].shares, ["team"]);
        assert_eq!(store.current.scopes["team"].default.as_ref(), Some(&id));
        let mut next = store.current.clone();
        copy.scope = "team".into();
        next.vms.insert(copy.id.clone(), copy);
        let team = Access {
            scope: "team".into(),
            user: Some("user".into()),
        };
        assert!(team.resolve(&next, "base").is_err());
        assert!(team.resolve(&next, "vm/base")? == InstanceKind::Vm);
        assert!(team.resolve(&next, "image/base")? == InstanceKind::Image);
        assert!(team.delete_image(&mut next, "image/base").is_err());
        let owner = Access {
            scope: "owner".into(),
            user: Some("user".into()),
        };
        owner.delete_image(&mut next, "image/base")?;
        store.commit(next)?.finish()?;
        drop(store);
        let c = Store::open(&dir)?.current;
        assert!(c.images.is_empty() && c.public.is_none() && c.scopes["team"].default.is_none());
        assert_eq!(c.vms.len(), 1);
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
