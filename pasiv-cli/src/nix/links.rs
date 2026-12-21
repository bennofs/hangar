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

fn edit<T>(
    api: &Api,
    store: &Value,
    mut initial: Option<&Catalog>,
    mut change: impl FnMut(&Catalog, &mut Value) -> Result<T>,
) -> Result<T> {
    for _ in 0..32 {
        let reloaded;
        let catalog = match initial.take() {
            Some(catalog) => catalog,
            None => {
                reloaded = Catalog::load(api)?;
                &reloaded
            }
        };
        let current = catalog.find(store["vm"].as_str().context("Missing coordinator ID")?)?;
        let mut spec = current["spec"].clone();
        ensure!(
            current["vm"] == store["vm"]
                && current["generation"].is_u64()
                && (spec["extensions"][MANAGED].is_null()
                    || spec["extensions"][MANAGED].is_object())
                && spec["uplink"] == "outbound"
                && spec["interfaces"].as_u64().unwrap_or(0) >= 2,
            "Nix coordinator configuration changed"
        );
        let result = change(catalog, &mut spec)?;
        if spec == current["spec"] {
            return Ok(result);
        }
        match api.mutate(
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
    Builder { api, vm: store }
        .exec(&[BOOT, op, &vid.to_string()], io::empty())
        .with_context(|| format!("Failed to run {op} for VLAN {vid}"))?;
    Ok(())
}

// Only a trusted CLI session can set this binding. Use an environment
// variable so older coordinators can still configure the same VLAN.
pub(super) fn bind_client(api: &Api, store: &Value, vid: u16, id: &str) -> Result<()> {
    Builder { api, vm: store }
        .exec(
            &[
                "sh",
                "-ec",
                r#"i=0
        until "$1" coordinator-ready; do
            i=$((i + 1))
            [ "$i" -lt 120 ] || exit 1
            sleep 0.25
        done
        export PASIV_NIX_ENROLL_VM="$3"
        exec "$1" coordinator-link "$2""#,
                "pasiv",
                BOOT,
                &vid.to_string(),
                id,
            ],
            io::empty(),
        )
        .context("Could not prepare the coordinator for enrollment")?;
    Ok(())
}

// The client VM stays alive until after cleanup. Other allocators cannot
// reclaim its reservations between coordinator-unlink and the spec update.
pub(super) fn release(api: &Api, store: &Value, client: &Value, keep: Option<u16>) -> Result<()> {
    edit(api, store, None, |_, spec| {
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

// A fresh copy cannot be in the first catalog. Its generation-checked
// update below proves it is still present. A conflict reloads both peers.
pub(super) fn connect(
    api: &Api,
    store: &Value,
    client: &mut Value,
    initial: Option<&Catalog>,
) -> Result<u16> {
    let mut just_copied = initial.is_some();
    let (vid, stale) = edit(api, store, initial, |catalog, spec| {
        ensure!(
            spec["links"]["1"].is_null(),
            "Coordinator interface 1 is occupied"
        );
        let id = client["vm"].as_str().context("Missing client ID")?;
        if !std::mem::take(&mut just_copied) {
            ensure!(catalog.find(id)?["vm"] == id, "Nix client disappeared");
        }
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
        .context("Missing Nix VLAN. Recreate this legacy client")?;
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
