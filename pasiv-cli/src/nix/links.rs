//! Reserve coordinator VLANs with the same generation check as the peer links.
use super::*;

const MANAGED: &str = "pasiv/nix-links";
const VIDS: std::ops::RangeInclusive<u16> = 1..=253;

fn peer(client: &Value) -> Value {
    json!({"vm":client["vm"], "interface":1})
}

fn managed(spec: &Value, key: &str) -> bool {
    let owner = &spec["extensions"][MANAGED][key];
    owner.is_string() && spec["links"][key] == json!({"vm":owner,"interface":1})
}

fn edit<T>(api: &Api, store: &Value, mut change: impl FnMut(&mut Value) -> Result<T>) -> Result<T> {
    let infra = store::internal(api)?;
    for _ in 0..32 {
        let stores = Catalog::load(&infra)?;
        let current = stores.find(store["vm"].as_str().context("Missing coordinator ID")?)?;
        let mut spec = current["spec"].clone();
        ensure!(
            current["vm"] == store["vm"]
                && current["incarnation"] == store["incarnation"]
                && current["generation"].is_u64()
                && (spec["extensions"][MANAGED].is_null()
                    || spec["extensions"][MANAGED].is_object())
                && spec["uplink"] == "outbound"
                && spec["interfaces"].as_u64().unwrap_or(0) >= 2,
            "Nix coordinator configuration changed"
        );
        let result = change(&mut spec)?;
        if spec == current["spec"] {
            return Ok(result);
        }
        match infra.mutate(
            "update",
            current,
            json!({"spec":spec,"allowed_extensions":["pasiv"]}),
        ) {
            Ok(_) => return Ok(result),
            Err(e) if e.to_string().starts_with("expected generation ") => continue,
            Err(e) => return Err(e),
        }
    }
    bail!("Too many concurrent Nix coordinator updates")
}

pub(super) fn configure(api: &Api, store: &Value, op: &str, vid: u16) -> Result<()> {
    Builder {
        api: &store::internal(api)?,
        vm: store,
    }
    .exec(&[INSTALLED_BOOT, op, &vid.to_string()], io::empty())
    .with_context(|| format!("Failed to run {op} for VLAN {vid}"))?;
    Ok(())
}

pub(super) fn bind_client(api: &Api, store: &Value, vid: u16, id: &str) -> Result<()> {
    Builder {
        api: &store::internal(api)?,
        vm: store,
    }
    .exec(
        &[INSTALLED_BOOT, "coordinator-link", &vid.to_string(), id],
        io::empty(),
    )
    .context("Could not prepare the coordinator for enrollment")?;
    Ok(())
}

// The client VM stays alive until after cleanup. Other allocators cannot
// reclaim its reservations between coordinator-unlink and the spec update.
pub(super) fn release(api: &Api, store: &Value, client: &Value, keep: Option<u16>) -> Result<()> {
    edit(api, store, |spec| {
        for vid in VIDS {
            let key = format!("1.{vid}");
            if Some(vid) != keep && managed(spec, &key) && spec["links"][&key] == peer(client) {
                configure(api, store, "coordinator-unlink", vid)?;
                spec["links"].as_object_mut().unwrap().remove(&key);
                spec["extensions"][MANAGED]
                    .as_object_mut()
                    .unwrap()
                    .remove(&key);
            }
        }
        Ok(())
    })
}

pub(super) fn connect(api: &Api, store: &Value, client: &mut Value) -> Result<u16> {
    let (vid, stale) = edit(api, store, |spec| {
        let catalog = Catalog::load(api)?;
        ensure!(
            spec["links"]["1"].is_null(),
            "Coordinator interface 1 is occupied"
        );
        let id = client["vm"].as_str().context("Missing client ID")?;
        let live = catalog.find(id)?;
        ensure!(
            live["vm"] == id && live["incarnation"] == client["incarnation"],
            "Nix client disappeared"
        );
        let mut stale = Vec::new();
        let mut free = None;
        for vid in VIDS {
            let key = format!("1.{vid}");
            let link = &spec["links"][&key];
            if link.is_null() {
                free.get_or_insert(vid);
            } else if managed(spec, &key) && catalog.lookup(link["vm"].as_str().unwrap())?.is_none()
            {
                // Claim all deleted peers in one CAS before touching guest
                // state. Exactly one allocator will perform their cleanup.
                stale.push(vid);
                free.get_or_insert(vid);
            }
        }
        let vid = free.context("All 253 Nix coordinator VLANs are in use")?;
        for tag in stale.iter().copied().chain([vid]) {
            let key = format!("1.{tag}");
            spec["links"][&key] = peer(client);
            spec["extensions"][MANAGED][&key] = client["vm"].clone();
        }
        Ok((vid, stale))
    })?;
    if stale.contains(&vid) {
        configure(api, store, "coordinator-unlink", vid)?;
    }
    if stale.iter().any(|&tag| tag != vid) {
        release(api, store, client, Some(vid))?;
    }
    let mut spec = client["spec"].clone();
    ensure!(
        spec["links"]["1"].is_null(),
        "Client interface 1 is occupied"
    );
    spec["links"]["1"] = json!({"vm":store["vm"],"interface":1,"vlan":vid});
    *client = api.mutate("update", client, json!({"spec":spec}))?;
    Ok(vid)
}

pub(super) fn resume(api: &Api, store: &Value, client: &Value) -> Result<()> {
    let spec = &client["spec"];
    let link = &spec["links"]["1"];
    let vid = link["vlan"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| VIDS.contains(n))
        .context("Missing Nix VLAN. Recreate this client")?;
    let key = format!("1.{vid}");
    ensure!(
        spec["uplink"] == "outbound"
            && spec["interfaces"].as_u64().unwrap_or(0) >= 2
            && link["vm"] == store["vm"]
            && link["interface"] == 1
            && store["spec"]["links"][&key] == peer(client),
        "Nix peer link changed"
    );
    configure(api, store, "coordinator-link", vid)
}
