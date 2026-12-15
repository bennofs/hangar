use crate::*;
use anyhow::{Context, Result, bail, ensure};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
pub fn random() -> String {
    let mut data = [0u8; 32];
    OsRng.fill_bytes(&mut data);
    hash(&data)
}
pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub fn valid(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            && !name.starts_with('.'),
        "invalid name"
    );
    Ok(())
}
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Catalog {
    pub teams: Map<String, Set<String>>,
    #[serde(default)]
    pub offline_scopes: Set<String>,
    pub keys: Map<String, String>,
    pub images: Map<String, String>,
    pub defaults: Map<String, String>,
    pub objects: Map<String, Object>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Object {
    pub id: String,
    pub digest: String,
    pub backend: Backend,
    #[serde(default)]
    pub memory_mib: u32,
    // Runtime feedback only. Recover the actual device setting after restart.
    #[serde(skip)]
    pub memory_target_mib: Option<u32>,
    #[serde(skip)]
    pub memory_psi: Option<(std::time::Instant, MemoryPsi)>,
    #[serde(default)]
    pub cpus: u32,
    pub mode: Mode,
    pub command: Vec<String>,
    pub snapshot: Option<SnapshotMode>,
    pub slot: Option<u32>,
    pub borrowed: Option<String>,
    #[serde(default)]
    pub offline: bool,
}
#[derive(Debug, Clone)]
pub struct Access {
    pub user: Option<String>,
    pub scope: String,
}
impl Access {
    pub fn personal(user: &str) -> Self {
        Self {
            user: Some(user.into()),
            scope: format!("user-{}", hash(user.as_bytes())),
        }
    }
    pub fn path(&self, name: &str) -> Result<String> {
        valid(name)?;
        Ok(format!("{}/{name}", self.scope))
    }
    pub fn user(&self) -> Result<&str> {
        self.user.as_deref().context("user login required")
    }
}
impl Catalog {
    pub fn auth(
        &self,
        user: Option<&str>,
        key: Option<&str>,
        team: Option<&str>,
    ) -> Result<Access> {
        if let Some(key) = key {
            let scope = self
                .keys
                .get(&hash(key.as_bytes()))
                .context("invalid key")?;
            ensure!(team.is_none() || team == Some(scope), "scope mismatch");
            return Ok(Access {
                user: None,
                scope: scope.clone(),
            });
        }
        let user = user.context("login required")?;
        let mut a = Access::personal(user);
        if let Some(s) = team {
            self.member(user, s)?;
            a.scope = s.into()
        }
        Ok(a)
    }
    fn member(&self, user: &str, s: &str) -> Result<()> {
        ensure!(
            self.teams
                .get(s)
                .is_some_and(|members| members.contains(user)),
            "membership required"
        );
        Ok(())
    }
    pub fn create(&mut self, a: &Access, name: &str) -> Result<()> {
        valid(name)?;
        let user = a.user()?;
        ensure!(
            name != "public" && !name.starts_with("user-") && !self.teams.contains_key(name),
            "scope unavailable"
        );
        let personal = Access::personal(user);
        if let Some(d) = self
            .defaults
            .get(&personal.scope)
            .filter(|d| {
                self.images
                    .iter()
                    .any(|(n, v)| n.starts_with("public/") && v == *d)
            })
            .or_else(|| self.images.get("public/default"))
        {
            self.defaults.insert(name.into(), d.clone());
        }
        self.teams.insert(name.into(), Set::from([user.to_owned()]));
        Ok(())
    }
    pub fn issue(&mut self, a: &Access, name: Option<&str>) -> Result<String> {
        let scope = name.unwrap_or(&a.scope);
        self.member(a.user()?, scope)?;
        let k = format!("psv_{}", random());
        self.keys.insert(hash(k.as_bytes()), scope.into());
        Ok(k)
    }
    pub fn restrict_offline(&mut self, a: &Access, name: Option<&str>) -> Result<String> {
        let scope = name.unwrap_or(&a.scope).to_owned();
        if scope != Access::personal(a.user()?).scope {
            self.member(a.user()?, &scope)?;
        }
        ensure!(
            !self.objects.iter().any(|(path, o)| {
                path.starts_with(&format!("{scope}/")) && o.slot.is_some() && !o.offline
            }),
            "stop networked instances before restricting the scope"
        );
        for (path, o) in &mut self.objects {
            if path.starts_with(&format!("{scope}/")) {
                o.offline = true;
            }
        }
        self.offline_scopes.insert(scope.clone());
        Ok(scope)
    }
    pub fn join(&mut self, user: Option<&str>, key: &str) -> Result<String> {
        let team = self
            .keys
            .get(&hash(key.as_bytes()))
            .context("invalid key")?
            .clone();
        if let Some(user) = user {
            self.teams
                .get_mut(&team)
                .context("unknown team")?
                .insert(user.into());
        }
        Ok(team)
    }
    pub fn visible(&self, a: &Access) -> Map<String, String> {
        self.images
            .iter()
            .filter(|(k, _)| {
                k.starts_with("public/") || k.split_once('/').is_some_and(|(s, _)| s == a.scope)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
    pub fn resolve(&self, a: &Access, image: Option<&str>) -> Result<String> {
        let Some(name) = image else {
            return self
                .defaults
                .get(&a.scope)
                .or_else(|| self.images.get("public/default"))
                .cloned()
                .context("no default image");
        };
        if name.starts_with("sha256:") {
            ensure!(
                self.visible(a).values().any(|v| v == name)
                    || self.defaults.get(&a.scope).is_some_and(|d| d == name),
                "unknown image"
            );
            return Ok(name.into());
        }
        if let Some(n) = name.strip_prefix("public/") {
            valid(n)?;
            return self
                .images
                .get(name)
                .cloned()
                .context("unknown public image");
        }
        if name.contains('/') {
            bail!("unknown image")
        }
        self.images
            .get(&a.path(name)?)
            .or_else(|| self.images.get(&format!("public/{name}")))
            .cloned()
            .context("unknown image")
    }
    pub fn publish(&mut self, a: &Access, name: &str, digest: String, public: bool) -> Result<()> {
        valid(name)?;
        let path = if public {
            a.user()?;
            format!("public/{name}")
        } else {
            a.path(name)?
        };
        self.images.insert(path, digest);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(slot: Option<u32>) -> Object {
        Object {
            id: "id".into(),
            digest: "sha256:test".into(),
            backend: Backend::Gvisor,
            memory_mib: 512,
            memory_target_mib: None,
            memory_psi: None,
            cpus: 1,
            mode: Mode::Container,
            command: vec![],
            snapshot: None,
            slot,
            borrowed: None,
            offline: false,
        }
    }

    #[test]
    fn offline_scope_rejects_running_networked_instances_and_converts_stopped_objects() {
        let access = Access::personal("alice");
        let mut catalog = Catalog::default();
        let path = access.path("app").unwrap();
        catalog.objects.insert(path.clone(), object(Some(0)));
        assert!(catalog.restrict_offline(&access, None).is_err());
        assert!(!catalog.offline_scopes.contains(&access.scope));

        catalog.objects.get_mut(&path).unwrap().slot = None;
        assert_eq!(
            catalog.restrict_offline(&access, None).unwrap(),
            access.scope
        );
        assert!(catalog.offline_scopes.contains(&access.scope));
        assert!(catalog.objects[&path].offline);
    }

    #[test]
    fn only_oauth_members_can_restrict_shared_scopes() {
        let access = Access::personal("alice");
        let mut catalog = Catalog::default();
        catalog.teams.insert("team".into(), Set::default());
        assert!(catalog.restrict_offline(&access, Some("team")).is_err());
        catalog
            .teams
            .get_mut("team")
            .unwrap()
            .insert("alice".into());
        assert!(catalog.restrict_offline(&access, Some("team")).is_ok());
    }
}
