//! A separate network namespace gives every VMM the same restore-safe tap name.
//! The host firewall is installed before the uplink is brought up.
use super::*;
pub mod advertisements;
use std::fmt::Write as _;
use std::process::Stdio;
fn ip(args: &[&str]) -> Result<()> {
    // These arguments are broker-generated interface names, addresses and
    // fixed operations. Never log subprocess output or policy contents.
    run(Command::new("ip").args(args))
        .inspect_err(|e| eprintln!("pasivd: ip {}: {}", args.join(" "), diagnostic(e)))
        .with_context(|| format!("ip {}", args.join(" ")))?;
    Ok(())
}
mod pool;
pub use pool::{Lease, Pool};
fn unlink(v: &Vm) -> Result<()> {
    let h = v.iface();
    // sysfs can be mounted for a different network namespace than the
    // broker's. Query the namespace where ip created the veth instead.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    match rustix::net::netdevice::name_to_index(&socket, h.as_str()) {
        Ok(_) => {
            ip(&["link", "del", &h])?;
            fault_point!("network.unlinked");
        }
        Err(rustix::io::Errno::NODEV) => (),
        Err(e) => return Err(e).context("looking up VM network interface"),
    }
    Ok(())
}
pub fn remove(v: &Vm) -> Result<()> {
    let _guard = lock()?;
    unlink(v)?;
    let h = v.iface();
    if Path::new("/run/netns").join(&h).try_exists()? {
        ip(&["netns", "del", &h])?;
        fault_point!("network.namespace.removed");
    }
    // destroy is idempotent when the table has already gone away.
    apply(None, &remove_rules(&h)).with_context(|| format!("removing VM firewall for {h}"))?;
    fault_point!("network.removed");
    Ok(())
}
pub fn prepare(v: &Vm) -> Result<()> {
    let h = v.iface();

    ip(&["netns", "add", &h])?;
    fault_point!("network.namespace");
    namespace_rules(&h)?;
    attach(v)
}

pub fn attach(v: &Vm) -> Result<()> {
    let h = v.iface();
    let Some(lease) = v.lease else { return Ok(()) };
    let guest = lease.guest.to_string();
    let prefix = lease.prefix();
    ip(&[
        "link", "add", &h, "type", "veth", "peer", "name", "uplink", "netns", &h,
    ])?;
    fault_point!("network.veth");
    // Link-local next hops work for both families (RFC 5549). The host
    // routes the same guest addresses regardless of which side owns them.
    ip(&["-6", "addr", "add", "fe80::1/64", "dev", &h, "nodad"])?;
    policy(v)?;
    fault_point!("network.firewall");
    ip(&["link", "set", &h, "up"])?;
    setup(&h)?;
    ip(&[
        "-4",
        "route",
        "add",
        &format!("{guest}/32"),
        "via",
        "inet6",
        "fe80::2",
        "dev",
        &h,
    ])?;
    ip(&["-6", "route", "add", &prefix, "via", "fe80::2", "dev", &h])
}

pub fn policy(v: &Vm) -> Result<()> {
    let lease = v.lease.context("missing lease")?;
    apply(
        None,
        &host_rules(
            &v.iface(),
            &lease.guest.to_string(),
            &lease.prefix(),
            v.machine.uplink,
        ),
    )
}

pub fn reload_firewall() -> Result<()> {
    let incoming = match env::var_os("PASIV_INCOMING_RULES_FILE") {
        Some(path) => fs::read_to_string(path).context("reading incoming firewall rules")?,
        None => String::new(),
    };
    apply(None, &incoming_rules(&incoming))
}

// A single table owns all VM maps and base hooks. Reload replaces only the
// base hook dispatch rules and incoming chain, leaving VM entries intact.
fn incoming_rules(incoming: &str) -> String {
    format!(
        r#"
add table inet pasiv
add map inet pasiv vm_input {{ type ifname : verdict; }}
add map inet pasiv vm_out {{ type ifname : verdict; }}
add map inet pasiv vm_in {{ type ifname : verdict; }}
add chain inet pasiv input {{ type filter hook input priority -100; policy accept; }}
add chain inet pasiv post {{ type nat hook postrouting priority srcnat; policy accept; }}
add chain inet pasiv forward {{ type filter hook forward priority -100; policy accept; }}
add chain inet pasiv incoming
flush chain inet pasiv input
flush chain inet pasiv post
flush chain inet pasiv forward
flush chain inet pasiv incoming
table inet pasiv {{
 chain input {{
  iifname vmap @vm_input
 }}
 chain post {{
  iifname "pz*" oifname != "pz*" masquerade
 }}
 chain forward {{
  iifname vmap @vm_out
  oifname vmap @vm_in
 }}
 chain incoming {{
{incoming}
 }}
}}
"#
    )
}

fn remove_rules(h: &str) -> String {
    format!(
        r#"add table inet pasiv
add map inet pasiv vm_input {{ type ifname : verdict; }}
add map inet pasiv vm_out {{ type ifname : verdict; }}
add map inet pasiv vm_in {{ type ifname : verdict; }}
destroy element inet pasiv vm_input {{ "{h}" }}
destroy element inet pasiv vm_out {{ "{h}" }}
destroy element inet pasiv vm_in {{ "{h}" }}
destroy chain inet pasiv in_{h}
destroy chain inet pasiv out_{h}
destroy chain inet pasiv fwd_in_{h}
"#
    )
}

// Host-originated packets never traverse the forward hook.
// Return from out_* on VM-to-VM traffic so forward also checks fwd_in_*.
fn host_rules(h: &str, guest: &str, prefix: &str, access: Access) -> String {
    let peer_policy = if access == Access::Shared {
        "accept"
    } else {
        "drop"
    };
    let remove = remove_rules(h);
    format!(
        r#"{remove}table inet pasiv {{
 chain in_{h} {{
  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
  ip saddr {guest} ct direction reply ct state established accept
  ip6 saddr {prefix} ct direction reply ct state established accept
  drop
 }}
 chain out_{h} {{
  ip saddr != {guest} drop
  ip6 saddr != {prefix} drop
  oifname "pz*" return
  ct direction reply ct state established accept
  ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
  ip6 daddr != 2000::/3 drop
  accept
 }}
 chain fwd_in_{h} {{
  iifname "pz*" ct direction reply ct state established accept
  iifname "pz*" {peer_policy}
  ct state established,related accept
  jump incoming
  drop
 }}
}}
add element inet pasiv vm_input {{ "{h}" : jump in_{h} }}
add element inet pasiv vm_out {{ "{h}" : jump out_{h} }}
add element inet pasiv vm_in {{ "{h}" : jump fwd_in_{h} }}
"#
    )
}

fn apply(ns: Option<&str>, rules: &str) -> Result<()> {
    let mut cmd = if let Some(ns) = ns {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", ns, "nft"]);
        cmd
    } else {
        Command::new("nft")
    };
    let mut child = cmd
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting nft")?;
    #[cfg(feature = "fault-injection")]
    let rules = if ns.is_none()
        && let Ok(table) = env::var("PASIV_TEST_TABLE")
    {
        ensure!(
            table
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid test table"
        );
        rules
            .replace("inet pasiv", &format!("inet {table}"))
            .replace(r#"iifname "pz*" oifname != "pz*" masquerade"#, "")
    } else {
        rules.to_owned()
    };
    let write = child.stdin.take().unwrap().write_all(rules.as_bytes());
    check_output("nft", &child.wait_with_output()?).context("applying network policy")?;
    write.context("writing nft rules")
}
fn advertise(v: &Vm, lease: Lease) -> Result<()> {
    let mut cmd = Command::new("systemd-run");
    cmd.args([
        "--collect",
        "--service-type=notify",
        &format!("--unit=pasiv-dhcp-{}", v.id),
        &format!("--property=BindsTo={}", v.unit()),
        &format!("--property=After={}", v.unit()),
        &format!("--property=NetworkNamespacePath=/run/netns/{}", v.iface()),
        "--property=DynamicUser=yes",
        "--property=PrivateDevices=yes",
        "--property=NoNewPrivileges=yes",
        "--property=ProtectHome=yes",
        "--property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW",
        "--property=AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW",
        "--property=Restart=on-failure",
    ])
    .arg(match env::var("PASIV_BIN") {
        Ok(bin) => PathBuf::from(bin),
        Err(_) => env::current_exe()?,
    })
    .arg("router")
    .arg(serde_json::to_string(&lease)?);
    start_unit(&mut cmd, "starting DHCP router")?;
    Ok(())
}
fn namespace_rules(ns: &str) -> Result<()> {
    apply(
        Some(ns),
        r#"table inet pasiv {
 chain forward { type filter hook forward priority filter; policy drop;
 iifname "tap0" oifname "uplink" accept
 iifname "uplink" oifname "tap0" accept
 }
 chain input { type filter hook input priority filter; policy accept;
 # tap0 input is intentionally open so guests can reach DHCP/RA and host services in netns.
 iifname "br*" drop
 }
}"#,
    )
}

fn setup(ns: &str) -> Result<()> {
    // After boot new devices inherit disable_ipv6=1 from tap setup.
    ip(&[
        "netns",
        "exec",
        ns,
        "sysctl",
        "-qw",
        "net.ipv6.conf.uplink.disable_ipv6=0",
    ])?;
    ip(&["-n", ns, "link", "set", "uplink", "up"])?;
    ip(&[
        "-n",
        ns,
        "-6",
        "addr",
        "add",
        "fe80::2/64",
        "dev",
        "uplink",
        "nodad",
    ])?;
    ip(&[
        "-n", ns, "-6", "route", "add", "default", "via", "fe80::1", "dev", "uplink",
    ])?;
    ip(&[
        "-n", ns, "-4", "route", "add", "default", "via", "inet6", "fe80::1", "dev", "uplink",
    ])
}

pub fn tap(v: &Vm) -> Result<()> {
    let ns = v.iface();
    ip(&[
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv6.conf.default.disable_ipv6=1",
    ])?;
    // Enter the namespace once. Batch mode stops at the first error,
    // leaving the usual namespace teardown to remove partial devices.
    let mut batch = String::new();
    for i in 0..v.machine.interfaces {
        writeln!(batch, "tuntap add dev tap{i} mode tap user {}", v.live.uid)?;
        writeln!(batch, "link add br{i} up type bridge mcast_snooping 0")?;
        if i != 0 || v.lease.is_none() {
            writeln!(batch, "link set tap{i} master br{i} up")?;
        }
    }
    let mut child = Command::new("ip")
        .args(["-n", &ns, "-batch", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting ip batch")?;
    let write = child.stdin.take().unwrap().write_all(batch.as_bytes());
    check_output("ip", &child.wait_with_output()?).context("setting up VM taps")?;
    write.context("writing VM tap configuration")?;
    if let Some(lease) = v.lease {
        configure_tap(v, lease)?;
    }
    Ok(())
}

// Stage DHCP inside the isolated namespace before publishing a live host
// route. A competing allocation can still win until stage_publish.
pub fn configure_tap(v: &Vm, lease: Lease) -> Result<()> {
    let ns = v.iface();
    let local = |args: &[&str]| ip(&[&["-n", &ns][..], args].concat());
    let [guest, gateway, _, gateway6] = lease.addresses(v.mac_bytes(0));
    local(&["link", "set", "tap0", "nomaster"])?;
    local(&["link", "set", "tap0", "address", "02:02:02:02:02:03", "up"])?;
    ip(&[
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv4.ip_forward=1",
        "net.ipv4.conf.tap0.proxy_arp=1",
        "net.ipv6.conf.all.forwarding=1",
        // Send router advertisements from fe80::1, never a MAC-derived address.
        "net.ipv6.conf.tap0.addr_gen_mode=1",
        "net.ipv6.conf.tap0.disable_ipv6=0",
    ])?;
    local(&[
        "addr",
        "replace",
        &gateway,
        "peer",
        &format!("{guest}/32"),
        "dev",
        "tap0",
    ])?;
    let router6 = std::net::Ipv6Addr::from(u128::from(lease.subnet) + 1);
    local(&[
        "-6",
        "addr",
        "replace",
        &format!("{router6}/64"),
        "dev",
        "tap0",
        "nodad",
    ])?;
    local(&[
        "-6",
        "addr",
        "replace",
        &format!("{gateway6}/64"),
        "dev",
        "tap0",
        "nodad",
    ])?;
    advertise(v, lease)
}

pub fn disconnect(v: &Vm) -> Result<()> {
    let ns = v.iface();
    unlink(v)?;
    apply(None, &remove_rules(&ns))?;
    runtime::release_transient_units(&[format!("pasiv-dhcp-{}.service", v.id)])?;
    ip(&["-n", &ns, "link", "set", "tap0", "down"])?;
    ip(&["-n", &ns, "addr", "flush", "dev", "tap0"])?;
    ip(&[
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv6.conf.tap0.disable_ipv6=1",
        "net.ipv4.conf.tap0.proxy_arp=0",
    ])?;
    ip(&["-n", &ns, "link", "set", "tap0", "master", "br0", "up"])?;
    Ok(())
}

// Serialize topology changes across supervisors, including the catalog
// commit that makes a new endpoint visible to its peer.
pub fn lock() -> Result<File> {
    let f = File::options()
        .create(true)
        .append(true)
        .open(root().join("network.lock"))?;
    f.lock()?;
    Ok(f)
}

fn reciprocal(v: &Vm, i: &str, link: &Link, other: &Vm) -> bool {
    matches!(other.state.as_str(), "running" | "paused")
        && other.id == link.vm
        && other
            .machine
            .links
            .get(&link.interface.to_string())
            .is_some_and(|back| back.vm == v.id && back.interface.to_string() == i)
}

fn devices(ns: &str) -> Result<BTreeMap<String, String>> {
    let devices: Value =
        serde_json::from_str(&run(Command::new("ip").args(["-n", ns, "-j", "link"]))?)?;
    let mut peers = BTreeMap::new();
    for d in devices.as_array().context("ip link")? {
        if let Some(name) = d["ifname"].as_str().filter(|n| n.starts_with("peer")) {
            peers.insert(
                name.into(),
                d["ifalias"].as_str().unwrap_or_default().into(),
            );
        }
    }
    Ok(peers)
}

// Both ends carry the full opposite endpoint as an alias. An incomplete
// setup has no alias and is rebuilt on recovery. Leave other pairs alone.
pub fn wire(v: &Vm) -> Result<()> {
    let c = db()?;
    let left = v.iface();
    let mut current = devices(&left)?;
    let mut create = Vec::new();
    for (i, link) in &v.machine.links {
        let Some(other) = global_vm(&c, &link.vm)? else {
            continue;
        };
        if !reciprocal(v, i, link, &other) {
            continue;
        }
        let x = format!("peer{i}");
        let alias = format!("{}:{}", other.id, link.interface);
        if current.get(&x) == Some(&alias) {
            current.remove(&x);
        } else {
            create.push((other.iface(), x, alias, i, link.interface));
        }
    }
    for name in current.keys() {
        ip(&["-n", &left, "link", "del", name])?;
    }
    for (right, x, alias, i, j) in create {
        let y = format!("peer{j}");
        if devices(&right)?.contains_key(&y) {
            ip(&["-n", &right, "link", "del", &y])?;
        }
        ip(&[
            "-n", &left, "link", "add", &x, "type", "veth", "peer", "name", &y, "netns", &right,
        ])?;
        for (ns, dev, k) in [(&left, &x, i.clone()), (&right, &y, j.to_string())] {
            ip(&[
                "-n",
                ns,
                "link",
                "set",
                dev,
                "master",
                &format!("br{k}"),
                "up",
            ])?;
        }
        ip(&[
            "-n",
            &right,
            "link",
            "set",
            &y,
            "alias",
            &format!("{}:{i}", v.id),
        ])?;
        ip(&["-n", &left, "link", "set", &x, "alias", &alias])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_rules_define_shared_vmaps_and_base_chains() {
        let rules = incoming_rules("tcp dport 443 accept");
        for expected in [
            "add table inet pasiv",
            "add map inet pasiv vm_input { type ifname : verdict; }",
            "add map inet pasiv vm_out { type ifname : verdict; }",
            "add map inet pasiv vm_in { type ifname : verdict; }",
            "iifname vmap @vm_input",
            "iifname vmap @vm_out",
            "oifname vmap @vm_in",
            "iifname \"pz*\" oifname != \"pz*\" masquerade",
            "tcp dport 443 accept",
        ] {
            assert!(rules.contains(expected), "missing {expected} in:\n{rules}");
        }
    }

    #[test]
    fn remove_rules_destroy_elements_and_chains() {
        let rules = remove_rules("pzabcdef012345");
        for expected in [
            "destroy element inet pasiv vm_input { \"pzabcdef012345\" }",
            "destroy element inet pasiv vm_out { \"pzabcdef012345\" }",
            "destroy element inet pasiv vm_in { \"pzabcdef012345\" }",
            "destroy chain inet pasiv in_pzabcdef012345",
            "destroy chain inet pasiv out_pzabcdef012345",
            "destroy chain inet pasiv fwd_in_pzabcdef012345",
        ] {
            assert!(rules.contains(expected), "missing {expected} in:\n{rules}");
        }
        assert!(!rules.contains("destroy table inet pz"));
    }

    #[test]
    fn reciprocal_links_require_both_interfaces_and_ids() -> Result<()> {
        let mut a = Vm::new("a", Machine::default())?;
        let mut b = Vm::new("b", Machine::default())?;
        a.state = "running".into();
        b.state = "paused".into();
        let link = Link {
            vm: b.id.clone(),
            interface: 2,
        };
        assert!(!reciprocal(&a, "0", &link, &b));
        b.machine.links.insert(
            "2".into(),
            Link {
                vm: a.id.clone(),
                interface: 0,
            },
        );
        assert!(reciprocal(&a, "0", &link, &b));
        assert!(!reciprocal(&a, "1", &link, &b));
        b.state = "stopped".into();
        assert!(!reciprocal(&a, "0", &link, &b));
        Ok(())
    }
    #[test]
    fn outbound_accepts_only_peer_replies() {
        let rules = host_rules("pz1", "10.0.0.1", "fd00::/64", Access::Outbound);
        assert!(rules.contains(
            r#"iifname "pz*" ct direction reply ct state established accept
  iifname "pz*" drop"#
        ));
        assert!(rules.contains("ip saddr != 10.0.0.1 drop"));
        assert!(rules.contains("ip6 saddr != fd00::/64 drop"));
    }
    #[test]
    fn host_rules_return_for_vm_to_vm_and_populate_vmaps() {
        let rules = host_rules(
            "pzabcdef012345",
            "10.192.0.2",
            "fd84:7061:7370::/64",
            Access::Shared,
        );
        assert!(rules.contains("oifname \"pz*\" return"));
        assert!(!rules.contains("oifname \"pz*\" accept"));
        assert!(rules.contains("iifname \"pz*\" accept"));
        assert!(rules.contains(
            "add element inet pasiv vm_input { \"pzabcdef012345\" : jump in_pzabcdef012345 }"
        ));
        assert!(rules.contains(
            "add element inet pasiv vm_out { \"pzabcdef012345\" : jump out_pzabcdef012345 }"
        ));
        assert!(rules.contains(
            "add element inet pasiv vm_in { \"pzabcdef012345\" : jump fwd_in_pzabcdef012345 }"
        ));
    }
}
