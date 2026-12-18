//! A separate network namespace gives every VMM the same restore-safe tap name.
//! The host firewall is installed before the uplink is brought up.
use super::*;
pub mod advertisements;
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
pub fn remove(v: &Vm) -> Result<()> {
    let h = v.iface();
    // sysfs can be mounted for a different network namespace than the
    // broker's. Query the namespace where ip created the veth instead.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    match rustix::net::netdevice::name_to_index(&socket, h.as_str()) {
        Ok(_) => {
            ip(&["link", "del", &h])?;
            checkpoint!("network.unlinked");
        }
        Err(rustix::io::Errno::NODEV) => (),
        Err(e) => return Err(e).context("looking up VM network interface"),
    }
    if Path::new("/run/netns").join(&h).try_exists()? {
        ip(&["netns", "del", &h])?;
        checkpoint!("network.namespace.removed");
    }
    // destroy is idempotent when the table has already gone away.
    apply(None, &remove_rules(&h)).with_context(|| format!("removing VM firewall for {h}"))?;
    checkpoint!("network.removed");
    Ok(())
}
pub fn prepare(v: &Vm) -> Result<()> {
    let h = v.iface();

    ip(&["netns", "add", &h])?;
    checkpoint!("network.namespace");
    let Some(lease) = v.lease else { return Ok(()) };
    let [guest, ..] = lease.addresses();
    let prefix = lease.prefix();
    ip(&[
        "link", "add", &h, "type", "veth", "peer", "name", "uplink", "netns", &h,
    ])?;
    checkpoint!("network.veth");
    // Link-local next hops work for both families (RFC 5549). The host
    // routes the same guest addresses regardless of which side owns them.
    ip(&["-6", "addr", "add", "fe80::1/64", "dev", &h, "nodad"])?;
    ip(&[
        "link",
        "set",
        "dev",
        &h,
        "group",
        &v.network_group.to_string(),
    ])?;
    apply(None, &host_rules(&h, &guest, &prefix, v.network_group))?;
    checkpoint!("network.firewall");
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

pub fn reload_firewall() -> Result<()> {
    let incoming = match env::var_os("PASIV_INCOMING_RULES_FILE") {
        Some(path) => fs::read_to_string(path).context("reading incoming firewall rules")?,
        None => String::new(),
    };
    apply(None, &incoming_rules(&incoming))
}

// A jump can only target a chain in the same table. Replace its contents
// in one transaction, leaving all VM forwarding chains attached.
fn incoming_rules(incoming: &str) -> String {
    format!(
        r#"
add table inet pasiv
add chain inet pasiv incoming
flush chain inet pasiv incoming
table inet pasiv {{
 chain incoming {{
{incoming}
 }}
}}
"#
    )
}

fn remove_rules(h: &str) -> String {
    format!("destroy table inet {h}\nadd table inet pasiv\ndestroy chain inet pasiv {h}\n")
}

// Host-originated packets never traverse this hook.
fn host_rules(h: &str, guest: &str, prefix: &str, group: u32) -> String {
    let remove = remove_rules(h);
    format!(
        r#"
{remove}table inet {h} {{
 chain input {{
 type filter hook input priority -100; policy accept;
 iifname "{h}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
 iifname "{h}" ip saddr {guest} ct direction reply ct state established accept
 iifname "{h}" ip6 saddr {prefix} ct direction reply ct state established accept
 iifname "{h}" drop
 }}
 chain post {{
 type nat hook postrouting priority srcnat; policy accept;
 iifname "{h}" oifname != "pz*" masquerade
 }}
 }}
 table inet pasiv {{
 chain {h} {{
 type filter hook forward priority -100; policy accept;
 iifname "{h}" ip saddr != {guest} drop
 iifname "{h}" ip6 saddr != {prefix} drop
 iifname "{h}" oifname "pz*" meta oifgroup != {group} drop
 iifname "pz*" oifname "{h}" meta iifgroup != {group} drop
 iifname "{h}" oifname "pz*" accept
 iifname "pz*" oifname "{h}" accept
 iifname "{h}" ct direction reply ct state established accept
 iifname "{h}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
 iifname "{h}" ip6 daddr != 2000::/3 drop
 oifname "{h}" ct state established,related accept
 oifname "{h}" jump incoming
 oifname "{h}" drop
 }}
 }}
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
    let write = child.stdin.take().unwrap().write_all(rules.as_bytes());
    check_output("nft", &child.wait_with_output()?).context("applying network policy")?;
    write.context("writing nft rules")
}
fn advertise(v: &Vm) -> Result<()> {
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
    .arg(env::current_exe()?)
    .arg("router")
    .arg(serde_json::to_string(&v.lease.context("missing uplink")?)?);
    start_unit(
        &mut cmd,
        &format!("pasiv-dhcp-{}.service", v.id),
        "starting DHCP router",
    )?;
    Ok(())
}
fn setup(ns: &str) -> Result<()> {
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
    ])?;
    apply(
        Some(ns),
        r#"table inet pasiv {
 chain forward { type filter hook forward priority filter; policy drop;
 iifname "tap0" oifname "uplink" accept
 iifname "uplink" oifname "tap0" accept
 }
 chain input { type filter hook input priority filter; policy accept;
 iifname "br*" drop
 }
}"#,
    )
}

pub fn tap(v: &Vm) -> Result<()> {
    let ns = v.iface();
    let local = |args: &[&str]| ip(&[&["-n", &ns][..], args].concat());
    ip(&[
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv6.conf.default.disable_ipv6=1",
    ])?;
    for i in 0..v.machine.interfaces {
        let tap = format!("tap{i}");
        local(&[
            "tuntap",
            "add",
            "dev",
            &tap,
            "mode",
            "tap",
            "user",
            &v.live.uid.to_string(),
        ])?;
        if i != 0 || !v.machine.uplink {
            let br = format!("br{i}");
            local(&["link", "add", &br, "type", "bridge", "mcast_snooping", "0"])?;
            local(&["link", "set", &br, "up"])?;
            local(&["link", "set", &tap, "master", &br, "up"])?;
        }
    }
    if let Some(lease) = v.lease {
        let [guest, gateway, _, gateway6] = lease.addresses();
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
        let dns6 = std::net::Ipv6Addr::from(u128::from(lease.subnet) + 1);
        local(&[
            "-6",
            "addr",
            "replace",
            &format!("{dns6}/64"),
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
        if v.machine.mode.firmware() {
            advertise(v)?;
        }
    }
    Ok(())
}

// The two ends live exclusively inside the VMM namespaces. Deleting either
// end removes the pair, including when a VM restarts.
pub fn wire(vms: &[Vm], links: &[Link]) -> Result<()> {
    for v in vms {
        let ns = v.iface();
        let devices: Value =
            serde_json::from_str(&run(Command::new("ip").args(["-n", &ns, "-j", "link"]))?)?;
        for d in devices.as_array().context("ip link")? {
            if let Some(name) = d["ifname"].as_str().filter(|n| n.starts_with("peer")) {
                ip(&["-n", &ns, "link", "del", name])?;
            }
        }
    }
    let by_id: BTreeMap<_, _> = vms.iter().map(|v| (&v.id, v)).collect();
    for [(a, i), (b, j)] in links {
        let left = by_id.get(a).context("unknown VM")?.iface();
        let right = by_id.get(b).context("unknown VM")?.iface();
        let (x, y) = (format!("peer{i}"), format!("peer{j}"));
        ip(&[
            "-n", &left, "link", "add", &x, "type", "veth", "peer", "name", &y, "netns", &right,
        ])?;
        for (ns, dev, k) in [(&left, x, i), (&right, y, j)] {
            ip(&[
                "-n",
                ns,
                "link",
                "set",
                &dev,
                "master",
                &format!("br{k}"),
                "up",
            ])?;
        }
    }
    Ok(())
}
