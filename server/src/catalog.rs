//! Durable scope policy. Only generated IDs are filesystem components.
use super::*;
pub const DENIED: &str = "not found or access denied";
// Rename publishes the catalog even if the following durability barrier fails.
// Callers must adopt the new state before reporting a late error.
#[must_use]
pub struct Publication(Result<()>);

impl Publication {
    pub fn finish(self) -> Result<()> {
        self.0
            .map_err(|e| anyhow::anyhow!("catalog published but sync failed: {e:#}"))
    }

    pub fn remove(self, path: PathBuf) -> Result<()> {
        // Never unlink backing data while a crash could restore its reference.
        // On persistent failure leave it for startup garbage collection.
        if self.0.is_err() {
            File::open(root())?.sync_all()?;
        }
        fs::remove_dir_all(path)?;
        self.finish()
    }
}

type Map<T> = BTreeMap<String, T>;
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Scope {
    pub members: Vec<String>,
    pub shared: bool,
    pub default: Option<String>,
    pub offline: bool,
}
#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Catalog {
    pub scopes: Map<Scope>,
    pub keys: Map<String>,
    pub public: Option<String>,
    pub vms: Map<Vm>,
    pub snaps: Map<Snapshot>,
}
pub struct Access {
    pub scope: String,
    pub user: Option<String>,
}
pub fn name(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 63
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            && !(s.len() == 24 && s.bytes().all(|c| c.is_ascii_hexdigit())),
        "invalid name"
    );
    Ok(())
}
impl Snapshot {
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
    pub fn visible(&self, i: &Snapshot) -> bool {
        !i.resume && (i.public || i.scope == self.scope || i.shares.contains(&self.scope))
    }
    pub fn delete_image(&self, c: &mut Catalog, reference: &str) -> Result<String> {
        self.human()?;
        let mut matches = c
            .snaps
            .values()
            .filter(|i| !i.resume && i.scope == self.scope && i.matches(reference));
        let id = matches.next().context(DENIED)?.id.clone();
        ensure!(
            matches.next().is_none(),
            "ambiguous image, specify an image ID"
        );
        c.snaps.remove(&id);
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
    pub fn image<'a>(&self, c: &'a Catalog, id: Option<&str>) -> Result<&'a Snapshot> {
        let s = id
            .or(c.scopes[&self.scope].default.as_deref())
            .or(c.public.as_deref())
            .context("no default image")?;
        c.snaps
            .values()
            .filter(|i| self.visible(i) && i.matches(s))
            .min_by_key(|i| i.scope != self.scope)
            .context(DENIED)
    }
    pub fn snapshot(&self, c: &Catalog, s: &str) -> Result<Vm> {
        c.snaps
            .values()
            .find(|v| v.scope == self.scope && (v.id == s || !v.name.is_empty() && v.name == s))
            .map(|v| v.vm.clone())
            .context(DENIED)
    }
    pub fn vm(&self, map: &Map<Vm>, s: &str) -> Result<Vm> {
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
                    .filter(|id| c.snaps[id].public)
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
            Op::Scope(ScopeOp::Default { image }) => {
                let id = self.image(c, Some(image))?.id.clone();
                c.scopes.get_mut(&self.scope).unwrap().default = Some(id);
            }
            Op::Image(ImageOp::Default { image }) => {
                let i = self.image(c, Some(image))?;
                ensure!(i.public, DENIED);
                c.public = Some(i.id.clone());
            }
            Op::Image(ImageOp::Share { image, scope }) => {
                let i = self.image(c, Some(image))?;
                ensure!(
                    i.scope == self.scope && c.scopes.contains_key(scope),
                    DENIED
                );
                let id = i.id.clone();
                let shares = &mut c.snaps.get_mut(&id).unwrap().shares;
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

    pub fn access(&mut self, q: &Request, user: Option<String>) -> Result<Access> {
        let scope = if let Some(u) = &user {
            let home = format!("home-{}", &hash(u)[..20]);
            if !self.scopes.contains_key(&home) {
                self.scopes.insert(
                    home.clone(),
                    Scope {
                        members: vec![u.clone()],
                        ..Scope::default()
                    },
                );
                match self.commit() {
                    Ok(published) => published.finish()?,
                    Err(e) => {
                        self.scopes.remove(&home);
                        return Err(e);
                    }
                }
            }
            let id = q.scope.clone().unwrap_or(home);
            ensure!(
                self.scopes.get(&id).is_some_and(|s| s.members.contains(u)),
                DENIED
            );
            id
        } else {
            let id = self
                .keys
                .get(&hash(q.token.as_deref().context(DENIED)?))
                .context(DENIED)?;
            ensure!(q.scope.as_ref().is_none_or(|s| s == id), DENIED);
            id.clone()
        };
        Ok(Access { scope, user })
    }
    pub fn commit(&self) -> Result<Publication> {
        let dir = File::open(root())?;
        let path = root().join("next");
        checkpoint!("catalog.create");
        let mut f = File::create(&path)?;
        let publish = (|| -> Result<()> {
            checkpoint!("catalog.write");
            serde_json::to_writer(&mut f, self)?;
            checkpoint!("catalog.file-sync");
            f.sync_all()?;
            checkpoint!("catalog.rename");
            fs::rename(&path, root().join("catalog"))?;
            Ok(())
        })();
        if let Err(e) = publish {
            // A partial catalog can otherwise hold the last available blocks.
            let _ = fs::remove_file(path);
            return Err(e);
        }
        let sync = (|| {
            checkpoint!("catalog.dir-sync");
            dir.sync_all()?;
            checkpoint!("catalog.durable");
            Ok(())
        })();
        Ok(Publication(sync))
    }
    pub fn free(&self, id: &str) -> Result<()> {
        ensure!(
            !self.vms.values().any(|x| x.attached.as_deref() == Some(id)),
            "disk already attached"
        );
        Ok(())
    }
}
