//! A separate network namespace gives every VMM the same restore-safe tap name.
//! Only the broker changes the host end, which starts disconnected.
use super::*;
pub mod advertisements;
use std::process::Stdio;
fn ip(args: &[&str]) -> Result<()> {
    run(Command::new("ip").args(args))?;
    Ok(())
}
// The namespace route points to tap0 for online VMs or to the private
// injection TUN for Relai. Neither path crosses the scope's egress policy.
pub fn tunnel(v: &Vm, port: u16, udp: bool) -> Result<socket2::Socket> {
    use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsFd;
    let kind = if udp { Type::DGRAM } else { Type::STREAM };
    let ns = File::open(Path::new("/run/netns").join(v.iface()))?;
    let device = if v.online { "tap0" } else { "inject0" };
    let socket = thread::Builder::new()
        .spawn(move || -> Result<Socket> {
            move_into_link_name_space(ns.as_fd(), Some(LinkNameSpaceType::Network))?;
            let socket = Socket::new(Domain::IPV4, kind, None)?;
            socket.bind_device(Some(device.as_bytes()))?;
            Ok(socket)
        })?
        .join()
        .unwrap()?;
    let address = std::net::SocketAddrV4::new(addresses(v)[0].parse()?, port);
    socket.connect_timeout(&address.into(), Duration::from_secs(5))?;
    Ok(socket)
}

pub fn addresses(v: &Vm) -> [String; 4] {
    slot_addresses(v.slot)
}
// A /44 of private space reserves 20 bits for the catalog slot.
fn subnet(slot: u32) -> u128 {
    0xfd847061737000000000000000000000 | (u128::from(slot) << 64)
}
pub fn prefix(slot: u32) -> String {
    format!("{}/64", std::net::Ipv6Addr::from(subnet(slot)))
}
fn slot_addresses(slot: u32) -> [String; 4] {
    let n = slot * 4;
    let a = |i: u32| std::net::Ipv4Addr::from(0x0ac00000 + n + i).to_string();
    let b = |i: u128| std::net::Ipv6Addr::from(subnet(slot) + i).to_string();
    [a(2), a(1), b(2), b(1)]
}
// Close all affected host links in one batch before changing either stage.
fn gates<'a>(links: impl IntoIterator<Item = &'a Vm>, open: bool) -> Result<()> {
    let mut rules = String::new();
    for v in links {
        let h = v.iface();
        for chain in ["rx", "tx"] {
            rules.push_str(&format!("flush chain netdev {h} {chain}\n"));
            if open {
                rules.push_str(&format!("add rule netdev {h} {chain} accept\n"));
            }
        }
    }
    if !rules.is_empty() {
        apply(None, &rules)?;
    }
    Ok(())
}
pub fn enable<'a>(links: impl IntoIterator<Item = &'a Vm>) -> Result<()> {
    gates(links, true)
}
fn outer(v: &Vm) -> String {
    format!("ps{}", &v.id[..12])
}
pub fn remove(v: &Vm) -> Result<()> {
    remove_link(v.iface())?;
    let ns = outer(v);
    if Path::new("/run/netns").join(&ns).exists() {
        ip(&["netns", "del", &ns])?;
    }
    Ok(())
}
fn remove_link(h: String) -> Result<()> {
    if Path::new("/sys/class/net").join(&h).exists() {
        ip(&["link", "del", &h])?
    }
    if Path::new("/run/netns").join(&h).exists() {
        ip(&["netns", "del", &h])?
    }
    for family in ["netdev", "inet"] {
        let _ = Command::new("nft")
            .args(["delete", "table", family, &h])
            .output();
    }
    Ok(())
}
// Each VM has its own pair of namespaces. Only the outer namespace has
// a host link. A private /24 and /64 connect the stages, even when either
// stage is a plain router. No guest can address another VM on this link.
const TRANSIT: [&str; 4] = ["10.0.2.15", "10.0.2.2", "fd42:feed::2", "fd42:feed::1"];
pub fn prepare(v: &Vm) -> Result<()> {
    let h = v.iface();
    let scope = outer(v);
    let [a, g, b, l] = addresses(v);
    ip(&["netns", "add", &h])?;
    ip(&["netns", "add", &scope])?;
    ip(&[
        "link", "add", &h, "type", "veth", "peer", "name", "uplink", "netns", &scope,
    ])?;
    ip(&[
        "-n", &h, "link", "add", "uplink", "type", "veth", "peer", "name", "tap0", "netns", &scope,
    ])?;
    ip(&["addr", "add", &format!("{g}/30"), "dev", &h])?;
    ip(&["-6", "addr", "add", &format!("{l}/64"), "dev", &h, "nodad"])?;
    let rules = format!(
        r#"
 table netdev {h} {{
 chain rx {{ type filter hook ingress device "{h}" priority -500; policy drop; }}
 chain tx {{ type filter hook egress device "{h}" priority -500; policy drop; }}
 }}
 table inet {h} {{
 chain input {{
 type filter hook input priority -100; policy accept;
 iifname "{h}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
 iifname "{h}" drop
 }}
 chain forward {{
 type filter hook forward priority -100; policy accept;
 iifname "{h}" ip saddr != {a} drop
 iifname "{h}" ip6 saddr != {b} drop
 iifname "{h}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
 iifname "{h}" ip6 daddr != 2000::/3 drop
 iifname "{h}" oifname "pv*" drop
 oifname "{h}" ct state established,related accept
 oifname "{h}" drop
 }}
 chain post {{
 type nat hook postrouting priority srcnat; policy accept;
 iifname "{h}" masquerade
 }}
 }}
 "#
    );
    apply(None, &rules)?;
    ip(&["link", "set", &h, "up"])?;
    setup(&scope, [&a, &g, &b, &l])?;
    setup(&h, TRANSIT)
}

fn setup(ns: &str, [a, g, b, l]: [&str; 4]) -> Result<()> {
    let local = |args: &[&str]| ip(&[&["-n", ns][..], args].concat());
    local(&["link", "set", "uplink", "up"])?;
    local(&[
        "addr",
        "add",
        &format!("{a}/32"),
        "peer",
        &format!("{g}/32"),
        "dev",
        "uplink",
    ])?;
    local(&[
        "-6",
        "addr",
        "add",
        &format!("{b}/64"),
        "dev",
        "uplink",
        "nodad",
    ])?;
    local(&["route", "add", "default", "via", g])?;
    local(&["-6", "route", "add", "default", "via", l])?;
    local(&[
        "link",
        "add",
        "br0",
        "type",
        "bridge",
        "mcast_snooping",
        "0",
    ])?;
    local(&["link", "set", "br0", "up"])?;
    ip(&[
        "netns",
        "exec",
        ns,
        "sysctl",
        "-qw",
        // Let systemd dynamic users implement ICMP grants with ping sockets.
        "net.ipv4.ping_group_range=61184 65519",
        "net.ipv4.conf.all.arp_ignore=1",
        "net.ipv6.conf.br0.disable_ipv6=1",
        // Keep kernel solicitations on the proxy TAP from replacing Relai’s learned guest MAC.
        "net.ipv6.conf.default.disable_ipv6=1",
        "net.ipv6.conf.uplink.accept_ra=0",
    ])?;
    // A plain routing stage rewrites guest sources to its own uplink.
    // Forward DNS from a retained Relai DHCP lease after switching online.
    apply(
        Some(ns),
        r#"
        table inet pasiv {
            chain dns {
                type nat hook prerouting priority dstnat; policy accept;
                iifname "tap0" fib daddr type local meta l4proto { tcp, udp } th dport 53 ip daddr 10.192.0.0/10 dnat ip to 1.1.1.1
                iifname "tap0" fib daddr type local meta l4proto { tcp, udp } th dport 53 ip6 daddr fd84:7061:7370::/44 dnat ip6 to 2606:4700:4700::1111
            }
            chain post {
                type nat hook postrouting priority srcnat; policy accept;
                oifname "uplink" masquerade
            }
        }
    "#,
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
    let mut child = cmd.args(["-f", "-"]).stdin(Stdio::piped()).spawn()?;
    child.stdin.take().unwrap().write_all(rules.as_bytes())?;
    ensure!(child.wait()?.success(), "network policy failed");
    Ok(())
}
pub fn tap(v: &Vm, scope: Option<&str>) -> Result<()> {
    ip(&[
        "-n",
        &v.iface(),
        "tuntap",
        "add",
        "dev",
        "tap0",
        "mode",
        "tap",
        "user",
        &v.uid.to_string(),
    ])?;
    stages(v, scope)
}

pub fn configure<'a>(links: impl IntoIterator<Item = (&'a Vm, Option<&'a str>)>) -> Result<()> {
    let links: Vec<_> = links.into_iter().collect();
    gates(links.iter().map(|x| x.0), false)?;
    for &(v, scope) in &links {
        stages(v, scope)?;
    }
    enable(links.iter().map(|x| x.0))
}

fn stages(v: &Vm, scope: Option<&str>) -> Result<()> {
    stage(v, true, scope)?;
    stage(v, false, (!v.online).then_some(v.relai_config.as_str()))
}

fn advertise(v: &Vm) -> Result<()> {
    let mut cmd = Command::new("systemd-run");
    cmd.args([
        "--quiet",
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
    .arg(v.slot.to_string());
    run(&mut cmd)?;
    Ok(())
}

// Only policy fields come from clients. In particular a request cannot
// select broker files, redirect logs or name inherited descriptors.
pub fn validate(policy: &str) -> Result<()> {
    let fields: toml::value::Table = toml::from_str(policy)?;
    for key in fields.keys() {
        ensure!(
            matches!(key.as_str(), "rules" | "dns" | "fetch"),
            "unsupported Relai policy field: {key}"
        );
    }
    let mut child = Command::new(env::var("PASIV_RELAI")?)
        .args(["check", "/dev/stdin"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(policy.as_bytes())?;
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "invalid Relai policy: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

fn active(unit: &str) -> Result<bool> {
    Ok(Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()?
        .success())
}

fn stage(v: &Vm, scope: bool, policy: Option<&str>) -> Result<()> {
    let ns = if scope { outer(v) } else { v.iface() };
    let unit = format!("pasiv-relai-{ns}.service");
    let dhcp = format!("pasiv-dhcp-{}.service", v.id);
    let firmware = !scope && v.uefi;
    let [guest, gateway, _, gateway6] = if scope {
        TRANSIT.map(str::to_owned)
    } else {
        addresses(v)
    };
    let prefix = if scope {
        "fd42:feed::/64".into()
    } else {
        prefix(v.slot)
    };
    let local = |args: &[&str]| ip(&[&["-n", &ns][..], args].concat());
    let dir = v.dir().join(&ns);
    let file = dir.join("network.toml");
    let running = active(&unit)?;
    if let Some(policy) = policy {
        let config = format!(
            "ipv4 = \"{guest}\"\ngateway = \"{gateway}\"\nipv6 = \"{prefix}\"\ninbound = [1]\n{policy}\n[log]\nbudget = 8388608\n"
        );
        fs::create_dir_all(&dir)?;
        let changed = fs::read_to_string(&file).ok().as_ref() != Some(&config);
        if changed {
            let tmp = dir.join("next");
            fs::write(&tmp, config)?;
            fs::rename(tmp, &file)?;
        }
        if running {
            // VM policy reloads preserve tunnels. Scope changes must take
            // effect before the host gates reopen, including existing flows.
            if scope && changed {
                run(Command::new("systemctl").args(["restart", &unit]))?;
            }
            return Ok(());
        }
        if firmware && active(&dhcp)? {
            run(Command::new("systemctl").args(["stop", &dhcp]))?;
        }
        ip(&[
            "netns",
            "exec",
            &ns,
            "sysctl",
            "-qw",
            "net.ipv4.ip_forward=0",
            "net.ipv6.conf.all.forwarding=0",
            "net.ipv6.conf.tap0.disable_ipv6=1",
        ])?;
        local(&["addr", "flush", "dev", "tap0"])?;
        local(&[
            "link",
            "set",
            "tap0",
            "address",
            "02:00:00:00:00:04",
            "master",
            "br0",
            "up",
        ])?;
        fs::write(dir.join("resolv.conf"), "nameserver 1.1.1.1\n")?;
        run(Command::new("systemd-run").args([
            "--quiet",
            "--collect",
            "--service-type=notify",
            &format!("--unit={unit}"),
            &format!("--property=BindsTo={}", v.unit()),
            &format!("--property=After={}", v.unit()),
            &format!("--property=NetworkNamespacePath=/run/netns/{ns}"),
            &format!(
                "--property=BindReadOnlyPaths={}:/run/pasiv-relai-{ns}/policy {}/resolv.conf:/etc/resolv.conf",
                dir.display(),
                dir.display()
            ),
            &format!("--property=RuntimeDirectory=pasiv-relai-{ns}"),
            &format!("--property=WorkingDirectory=/run/pasiv-relai-{ns}"),
            "--property=DynamicUser=yes",
            "--property=NoNewPrivileges=yes",
            "--property=ProtectHome=yes",
            "--property=Restart=on-failure",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
            "--property=AmbientCapabilities=CAP_NET_ADMIN",
            "--property=TimeoutStartSec=10",
            &env::var("PASIV_PYTHON")?,
            "-I",
            &env::var("PASIV_RELAI_LAUNCHER")?,
            &env::var("PASIV_IP")?,
            &env::var("PASIV_SETPRIV")?,
            &env::var("PASIV_RELAI")?,
            &guest,
            &gateway,
        ]))?;
    } else {
        if running {
            run(Command::new("systemctl").args(["stop", &unit]))?;
        }
        local(&["link", "set", "tap0", "nomaster"])?;
        local(&["link", "set", "tap0", "address", "02:02:02:02:02:03", "up"])?;
        ip(&[
            "netns",
            "exec",
            &ns,
            "sysctl",
            "-qw",
            "net.ipv4.ip_forward=1",
            "net.ipv6.conf.all.forwarding=1",
            "net.ipv6.conf.tap0.disable_ipv6=0",
        ])?;
        local(&[
            "addr",
            "replace",
            &format!("{gateway}/{}", if scope { 24 } else { 30 }),
            "dev",
            "tap0",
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
        local(&[
            "-6",
            "addr",
            "replace",
            "fe80::1/64",
            "dev",
            "tap0",
            "nodad",
        ])?;
        if firmware && !active(&dhcp)? {
            advertise(v)?;
        }
    }
    Ok(())
}
