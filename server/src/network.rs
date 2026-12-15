//! A separate network namespace gives every VMM the same restore-safe tap name.
//! Only the broker changes the host end, which starts disconnected.
use super::*;
use std::process::Stdio;
fn ip(args: &[&str]) -> Result<()> {
    run(Command::new("ip").args(args))?;
    Ok(())
}
// Only replies to broker-marked connections may reach host sockets.
const TUNNEL_MARK: u32 = 0x70617369;

pub fn tunnel(v: &Vm, port: u16, udp: bool) -> Result<socket2::Socket> {
    use socket2::{Domain, Socket, Type};
    let kind = if udp { Type::DGRAM } else { Type::STREAM };
    // UEFI guests have a router namespace. Connect from their on-link
    // gateway so replies never require a default route.
    let socket = if v.uefi {
        use std::os::fd::AsRawFd;
        let ns = File::open(Path::new("/run/netns").join(v.iface()))?;
        thread::Builder::new()
            .spawn(move || -> Result<Socket> {
                unsafe {
                    cvt(libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET))?;
                }
                let socket = Socket::new(Domain::IPV4, kind, None)?;
                socket.bind_device(Some(b"tap0"))?;
                Ok(socket)
            })?
            .join()
            .unwrap()?
    } else {
        let socket = Socket::new(Domain::IPV4, kind, None)?;
        socket.bind_device(Some(v.iface().as_bytes()))?;
        socket.set_mark(TUNNEL_MARK)?;
        socket
    };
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
// A single nft batch applies an entire scope transition to both directions.
pub fn gates<'a>(links: impl IntoIterator<Item = (&'a Vm, bool)>) -> Result<()> {
    let mut rules = String::new();
    for (v, online) in links {
        let h = v.iface();
        rules.push_str(&format!(
            "flush chain netdev {h} rx\nflush chain netdev {h} tx\n"
        ));
        if online {
            rules.push_str(&open_gates(&h));
            continue;
        }
        let [guest, gateway, ..] = addresses(v);
        let [host, peer] = if v.uefi {
            transit(v.slot)
        } else {
            [gateway, guest.clone()]
        };
        rules.push_str(&format!(
            r#"add rule netdev {h} tx arp saddr ip {host} arp daddr ip {peer} accept
add rule netdev {h} rx arp saddr ip {peer} arp daddr ip {host} accept
"#
        ));
        let subnet = prefix(v.slot);
        for chain in ["rx", "tx"] {
            rules.push_str(&format!(
                "add rule netdev {h} {chain} ip6 daddr {{ fe80::/10, ff02::/16, {subnet} }} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept\n"
            ));
        }
        // Ingress precedes conntrack. The input chain requires a marked reply.
        if !v.uefi {
            rules.push_str(&format!(
                r#"add rule netdev {h} tx ip saddr {host} ip daddr {guest} meta mark {TUNNEL_MARK} accept
add rule netdev {h} rx ip saddr {guest} ip daddr {host} ip protocol {{ tcp, udp }} accept
"#));
        }
    }
    if !rules.is_empty() {
        apply(&rules)?;
    }
    Ok(())
}
fn open_gates(h: &str) -> String {
    format!("add rule netdev {h} rx accept\nadd rule netdev {h} tx accept\n")
}
pub fn remove(v: &Vm) -> Result<()> {
    remove_link(v.iface())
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
pub fn prepare(v: &Vm) -> Result<()> {
    prepare_link(v.iface(), v.slot, v.uefi)
}
// UEFI guests use a router in their namespace so DHCP and RA never
// need a listening socket or an input exception on the host.
fn transit(slot: u32) -> [String; 2] {
    [0, 1].map(|i| std::net::Ipv4Addr::from(0x0aa00000 + slot * 2 + i).to_string())
}
fn prepare_link(h: String, slot: u32, routed: bool) -> Result<()> {
    let [a, g, b, l] = slot_addresses(slot);
    ip(&["netns", "add", &h])?;
    ip(&[
        "link", "add", &h, "type", "veth", "peer", "name", "uplink", "netns", &h,
    ])?;
    let block = prefix(slot);
    if routed {
        let [host, _] = transit(slot);
        ip(&["addr", "add", &format!("{host}/31"), "dev", &h])?;
        ip(&["-6", "addr", "add", "fe80::1/64", "dev", &h, "nodad"])?;
    } else {
        ip(&["addr", "add", &format!("{g}/30"), "dev", &h])?;
        ip(&["-6", "addr", "add", &format!("{l}/64"), "dev", &h, "nodad"])?;
    }
    let source = if routed { &block } else { &b };
    let rules = format!(
        r#"
 table netdev {h} {{
 chain rx {{ type filter hook ingress device "{h}" priority -500; policy drop; }}
 chain tx {{ type filter hook egress device "{h}" priority -500; policy drop; }}
 }}
 table inet {h} {{
 chain output {{
 type filter hook output priority -100; policy accept;
 oifname "{h}" ip daddr {a} meta mark {TUNNEL_MARK} ct mark set {TUNNEL_MARK}
 }}
 chain input {{
 type filter hook input priority -100; policy accept;
 iifname "{h}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
 iifname "{h}" ip saddr {a} ct direction reply ct mark {TUNNEL_MARK} accept
 iifname "{h}" drop
 }}
 chain forward {{
 type filter hook forward priority -100; policy accept;
 iifname "{h}" ip saddr != {a} drop
 iifname "{h}" ip6 saddr != {source} drop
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
    apply(&rules)?;
    ip(&["link", "set", &h, "up"])?;
    if routed {
        let [_, peer] = transit(slot);
        ip(&["route", "add", &format!("{a}/32"), "via", &peer, "dev", &h])?;
        ip(&["-6", "route", "add", &block, "via", "fe80::2", "dev", &h])?;
    }
    Ok(())
}
fn apply(rules: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(rules.as_bytes())?;
    ensure!(child.wait()?.success(), "network policy failed");
    Ok(())
}
pub fn tap(v: &Vm, online: bool) -> Result<()> {
    let h = v.iface();
    let ns = |a: &[&str]| ip(&[&["-n", h.as_str()][..], a].concat());
    ns(&[
        "tuntap",
        "add",
        "dev",
        "tap0",
        "mode",
        "tap",
        "user",
        &v.uid.to_string(),
    ])?;
    if v.uefi {
        return router(v, online);
    }
    ns(&["link", "add", "br0", "type", "bridge"])?;
    for d in ["tap0", "uplink"] {
        ns(&["link", "set", d, "master", "br0"])?;
        ns(&["link", "set", d, "up"])?
    }
    ns(&["link", "set", "br0", "up"])
}

// A pull has its own routed uplink and the same host and peer restrictions
// as a VM. The downloader never receives a tap, KVM or network capabilities.
fn fetch_name(id: &str) -> String {
    format!("pvf{}", &id[..12])
}
pub fn remove_fetch(id: &str) -> Result<()> {
    remove_link(fetch_name(id))
}
pub fn prepare_fetch(id: &str, slot: u32) -> Result<String> {
    let h = fetch_name(id);
    prepare_link(h.clone(), slot, false)?;
    let [a, g, b, l] = slot_addresses(slot);
    let ns = |args: &[&str]| ip(&[&["-n", h.as_str()][..], args].concat());
    ns(&["addr", "add", &format!("{a}/30"), "dev", "uplink"])?;
    ns(&[
        "-6",
        "addr",
        "add",
        &format!("{b}/64"),
        "dev",
        "uplink",
        "nodad",
    ])?;
    ns(&["link", "set", "uplink", "up"])?;
    ns(&["route", "add", "default", "via", &g])?;
    ns(&["-6", "route", "add", "default", "via", &l])?;
    apply(&open_gates(&h))?;
    Ok(h)
}

fn router(v: &Vm, online: bool) -> Result<()> {
    let h = v.iface();
    let ns = |args: &[&str]| ip(&[&["-n", &h][..], args].concat());
    let [_, g, _, l] = addresses(v);
    let [host, peer] = transit(v.slot);
    ip(&[
        "netns",
        "exec",
        &h,
        "sysctl",
        "-qw",
        "net.ipv4.ip_forward=1",
        "net.ipv6.conf.all.forwarding=1",
    ])?;
    ns(&["addr", "add", &format!("{peer}/31"), "dev", "uplink"])?;
    ns(&["-6", "addr", "add", "fe80::2/64", "dev", "uplink", "nodad"])?;
    ns(&["link", "set", "uplink", "up"])?;
    ns(&["route", "add", "default", "via", &host])?;
    ns(&[
        "-6", "route", "add", "default", "via", "fe80::1", "dev", "uplink",
    ])?;
    ns(&["addr", "add", &format!("{g}/30"), "dev", "tap0"])?;
    ns(&[
        "-6",
        "addr",
        "add",
        &format!("{l}/64"),
        "dev",
        "tap0",
        "nodad",
    ])?;
    ns(&["link", "set", "tap0", "up"])?;

    advertise(v, online)
}

pub fn routes(v: &Vm, online: bool) -> Result<()> {
    if v.uefi {
        run(Command::new("systemctl").args(["stop", &format!("pasiv-dhcp-{}.service", v.id)]))?;
        return advertise(v, online);
    }
    let [_, gw, _, gw6] = addresses(v);
    runtime::guest(v, Guest::Routes(online.then_some([gw, gw6])))?;
    Ok(())
}

fn advertise(v: &Vm, online: bool) -> Result<()> {
    let [a, g, ..] = addresses(v);
    let h = v.iface();
    let router = if online {
        format!("--dhcp-option=option:router,{g}")
    } else {
        "--dhcp-option=option:router".into()
    };
    run(Command::new("systemd-run").args([
        "--quiet",
        "--collect",
        "--service-type=forking",
        &format!("--unit=pasiv-dhcp-{}", v.id),
        &format!("--property=BindsTo={}", v.unit()),
        &format!("--property=After={}", v.unit()),
        &format!("--property=NetworkNamespacePath=/run/netns/{h}"),
        "--property=DynamicUser=yes",
        "--property=PrivateDevices=yes",
        "--property=NoNewPrivileges=yes",
        "--property=ProtectHome=yes",
        "--property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN",
        "--property=AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN",
        "--property=Restart=on-failure",
        &env::var("PASIV_DNSMASQ")?,
        "--conf-file=",
        "--pid-file=",
        "--port=0",
        "--interface=tap0",
        "--bind-interfaces",
        "--leasefile-ro",
        "--dhcp-authoritative",
        "--no-ping",
        "--dhcp-broadcast",
        &format!("--dhcp-range={a},{a},255.255.255.252,2m"),
        &router,
        if online {
            "--ra-param=tap0,10"
        } else {
            "--ra-param=tap0,10,0"
        },
        "--dhcp-option=option:dns-server,1.1.1.1",
        "--enable-ra",
        "--dhcp-range=::,constructor:tap0,ra-only,64,1h",
        "--dhcp-option=option6:dns-server,[2606:4700:4700::1111]",
    ]))?;
    Ok(())
}
