//! Exercise the same Ethernet boundary as the descriptor backends. All
//! upstreams and packet sockets belong to the test process.
use super::*;
use std::{
    io::{Read, Write},
    net::*,
    os::{
        fd::AsRawFd,
        unix::net::{UnixDatagram, UnixStream},
    },
};
use wire::*;
const CLIENT: &str = "10.0.2.15:3456";
struct Lab {
    e: Engine,
    dir: PathBuf,
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.e.shutdown().unwrap();
        fs::remove_dir_all(&self.dir).unwrap()
    }
}
impl Lab {
    fn new(s: &str) -> Self {
        let dir = env::temp_dir().join(format!("relai-{}", crate::random_u64().unwrap()));
        let cfg = Config::parse(&format!("{s}\n[log]\ndirectory='{}'", dir.display())).unwrap();
        let audit = audit::Journal::open(cfg.log.clone(), &cfg.pcap).unwrap();
        Self {
            e: Engine::new(cfg, audit, false),
            dir,
        }
    }
    fn push(&mut self, b: &[u8]) {
        let mut f = ethernet(MAC, b);
        f[6..12].fill(2);
        self.e.frame(&f).unwrap()
    }
    fn tick(&mut self) {
        self.e.tick(&mut [0; 65590]);
        thread::sleep(Duration::from_millis(1))
    }
    fn pop(&mut self) -> Vec<u8> {
        for _ in 0..1000 {
            self.tick();
            if let Some(b) = self.e.out.pop_front() {
                return b[14..].to_vec();
            }
        }
        panic!("missing reply")
    }
    fn tcp(&mut self, dst: SocketAddr, request: &[u8]) -> Vec<u8> {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        b.write_all(request).unwrap();
        b.shutdown(Shutdown::Write).unwrap();
        let mut client =
            stack::Endpoint::new(CLIENT.parse().unwrap(), Some(dst), 1500, 65536, 64, a).unwrap();
        let mut out = vec![];
        for _ in 0..2000 {
            let input = self.e.out.pop_front().map(|b| b[14..].to_vec());
            for packet in client.step(input).unwrap() {
                self.push(&packet)
            }
            self.tick();
            let mut buf = [0; 1024];
            match b.read(&mut buf) {
                Ok(0) => return out,
                Ok(n) => out.extend(&buf[..n]),
                Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock),
            }
        }
        panic!("TCP stalled {:?}, {:?}", client.state(), out)
    }
}
#[test]
fn dual_stack_udp() {
    for (client, addr) in [(CLIENT, "127.0.0.1:0"), ("[fd00::2]:3456", "[::1]:0")] {
        let s = UdpSocket::bind(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let dst = s.local_addr().unwrap();
        let mut l = Lab::new(&format!(
            "ipv6='fd00::/64'\n[[rules]]\nprotocol='udp'\nhost='{}'\nport={}",
            dst.ip(),
            dst.port()
        ));
        let k = Key(client.parse().unwrap(), dst, 17);
        l.push(&udp(k, b"hello"));
        let mut b = [0; 32];
        let (n, peer) = s.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], b"hello");
        s.send_to(b"world", peer).unwrap();
        assert_eq!(l.pop(), udp(k.reverse(), b"world"));
        let mut bad = udp(k, b"bad");
        *bad.last_mut().unwrap() ^= 1;
        l.push(&bad);
        s.set_nonblocking(true).unwrap();
        assert!(s.recv(&mut b).is_err());
    }
}
#[test]
fn tcp_half_close() {
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = s.local_addr().unwrap();
    let mut l = Lab::new(&format!(
        "[[rules]]\nprotocol='tcp'\nhost='127.0.0.1'\nport={}",
        dst.port()
    ));
    let t = thread::spawn(move || {
        let (mut s, _) = s.accept().unwrap();
        let mut b = vec![];
        s.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"hello");
        s.write_all(b"world").unwrap()
    });
    assert_eq!(l.tcp(dst, b"hello"), b"world");
    t.join().unwrap()
}
#[test]
fn fetch_filters_and_streams() {
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = s.local_addr().unwrap();
    let mut l = Lab::new(&format!(
        "[dns]\n'local.test'=['127.0.0.1']\n[[fetch]]\nrule='GET http://local.test:{}/:name?ok'",
        dst.port()
    ));
    let t = thread::spawn(move || {
        let (mut s, _) = s.accept().unwrap();
        let mut b = [0; 1024];
        let n = s.read(&mut b).unwrap();
        let req = std::str::from_utf8(&b[..n]).unwrap();
        assert!(req.starts_with("GET /foo?ok "));
        assert!(!req.contains("secret"));
        s.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: secret\r\nAlt-Svc: h3\r\nContent-Length: 4\r\n\r\ntest").unwrap()
    });
    let out=l.tcp(dst,format!("GET /%66oo?ok HTTP/1.1\r\nHost: local.test:{}\r\nCookie: secret\r\nConnection: close\r\n\r\n",dst.port()).as_bytes());
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"
    );
    t.join().unwrap()
}
#[test]
fn packet_routes_and_inbound() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let (x, y) = UnixDatagram::pair().unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[routes.vpn]\nfd={}\n[[rules]]\nprotocol='udp'\nhost='192.0.2.1'\nport=1000\nroute='vpn'",
        a.as_raw_fd(),
        x.as_raw_fd()
    ));
    let k = Key(
        CLIENT.parse().unwrap(),
        "192.0.2.1:1000".parse().unwrap(),
        17,
    );
    let mut buf = [0; 512];
    y.set_nonblocking(true).unwrap();
    l.push(&udp(k, b"ping"));
    let n = y.recv(&mut buf).unwrap();
    assert_eq!(buf[..n], udp(k, b"ping"));
    y.send(&udp(k.reverse(), b"pong")).unwrap();
    assert_eq!(l.pop(), udp(k.reverse(), b"pong"));
    let j = Key(k.0, "192.0.2.1:2000".parse().unwrap(), 17);
    y.send(&udp(j.reverse(), b"stray")).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    b.send(&udp(j.reverse(), b"hi")).unwrap();
    assert_eq!(l.pop(), udp(j.reverse(), b"hi"));
    l.push(&udp(j, b"reply"));
    b.set_nonblocking(true).unwrap();
    let n = b.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], udp(j, b"reply"));
}
#[test]
fn dns_and_wildcards() {
    let mut l = Lab::new(
        "[dns]\n'example.org'=['192.0.2.4']\n[[rules]]\nprotocol='udp'\nhost='*'\nport=53",
    );
    let k = Key(CLIENT.parse().unwrap(), "1.1.1.1:53".parse().unwrap(), 17);
    for (name, code) in [("example", 0), ("invalid", 5)] {
        let mut b = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        b.extend(name.as_bytes());
        b.extend(b"\x03org\x00\x00\x01\x00\x01");
        l.push(&udp(k, &b));
        let r = l.pop();
        let p = parse(&r).unwrap();
        assert_eq!(p.body[11] & 15, code);
        if code == 0 {
            assert!(r.ends_with(&[192, 0, 2, 4]))
        }
    }
}

#[test]
fn tls_intercept_and_passthrough() {
    for intercept in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let mut l = Lab::new("");
        let key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = ca.self_signed(&key).unwrap();
        fs::write(l.dir.join("ca.pem"), cert.pem()).unwrap();
        fs::write(l.dir.join("key.pem"), key.serialize_pem()).unwrap();
        let c=Config::parse(&format!("ca_cert='{0}/ca.pem'\nca_key='{0}/key.pem'\n[dns]\n'local.test'=['127.0.0.1']\n[[rules]]\nprotocol='tls'\nport={1}\nhost='local.test'\nintercept={2}\n[log]\ndirectory='{0}'",l.dir.display(),dst.port(),intercept)).unwrap();
        let server = tls::server(&c, "local.test", &l.e.audit).unwrap();
        l.e.policy.lock().unwrap().reload(c).unwrap();
        l.e.cfg = l.e.policy.lock().unwrap().cfg.clone();
        let remote = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut s = rustls::StreamOwned::new(server, sock);
            let mut b = [0; 5];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"hello");
            s.write_all(b"world").unwrap();
            s.conn.send_close_notify();
            s.flush().unwrap()
        });
        let (a, b) = UnixStream::pair().unwrap();
        let local = thread::spawn(move || {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let cfg = rustls::ClientConfig::builder_with_provider(tls::provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let client =
                rustls::ClientConnection::new(Arc::new(cfg), "local.test".try_into().unwrap())
                    .unwrap();
            b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut s = rustls::StreamOwned::new(client, b);
            s.write_all(b"hello").unwrap();
            s.flush().unwrap();
            let mut b = [0; 5];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"world");
        });
        let mut client =
            stack::Endpoint::new(CLIENT.parse().unwrap(), Some(dst), 1500, 65536, 64, a).unwrap();
        for _ in 0..2500 {
            if local.is_finished() {
                break;
            }
            let input = l.e.out.pop_front().map(|b| b[14..].to_vec());
            for packet in client.step(input).unwrap() {
                l.push(&packet)
            }
            l.tick()
        }
        local.join().unwrap();
        remote.join().unwrap()
    }
}

#[test]
fn route_change_revokes_and_never_falls_back() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    host.set_nonblocking(true).unwrap();
    let dst = host.local_addr().unwrap();
    let k = Key(CLIENT.parse().unwrap(), dst, 17);
    let base = format!(
        "[routes.vpn]\nfd={}\n[[rules]]\nprotocol='udp'\nhost='127.0.0.1'\nport={}\n",
        a.as_raw_fd(),
        dst.port()
    );
    let mut l = Lab::new(&base);
    l.push(&udp(k, b"old"));
    let mut buf = [0; 100];
    let (_, peer) = host.recv_from(&mut buf).unwrap();
    let updated = Config::parse(&format!(
        "{base}route='vpn'\n[log]\ndirectory='{}'",
        l.dir.display()
    ))
    .unwrap();
    l.e.policy.lock().unwrap().reload(updated).unwrap();
    l.e.cfg = l.e.policy.lock().unwrap().cfg.clone();
    host.send_to(b"late", peer).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    l.push(&udp(k, b"new"));
    b.set_nonblocking(true).unwrap();
    let n = b.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], udp(k, b"new"));
    drop(b);
    let mut f = ethernet(MAC, &udp(k, b"never direct"));
    f[6..12].fill(2);
    assert!(l.e.frame(&f).is_err());
    assert!(host.recv(&mut buf).is_err())
}

#[test]
fn inbound_expires_and_counts_against_limit() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[limits]\nflows=1\nidle_secs=1",
        a.as_raw_fd()
    ));
    let k = Key(
        CLIENT.parse().unwrap(),
        "192.0.2.1:1111".parse().unwrap(),
        17,
    );
    let j = Key(k.0, "192.0.2.1:2222".parse().unwrap(), 17);
    b.send(&udp(k.reverse(), b"hi")).unwrap();
    l.pop();
    b.send(&udp(j.reverse(), b"drop")).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    thread::sleep(Duration::from_millis(1020));
    l.tick();
    l.push(&udp(k, b"late"));
    b.set_nonblocking(true).unwrap();
    assert!(b.recv(&mut [0; 100]).is_err());
    b.send(&udp(j.reverse(), b"new")).unwrap();
    assert_eq!(l.pop(), udp(j.reverse(), b"new"));
}

#[test]
fn hostile_and_truncated_frames() {
    let mut l = Lab::new("");
    let k = Key(
        "10.0.2.99:4567".parse().unwrap(),
        "127.0.0.1:9999".parse().unwrap(),
        17,
    );
    let mut f = ethernet(MAC, &udp(k, b"hello"));
    f[6..12].fill(2);
    for n in 0..=f.len() {
        l.e.frame(&f[..n]).unwrap()
    }
    assert!(l.e.out.is_empty());
    assert!(
        Config::parse("[[rules]]\nprotocol='tcp'\nhost='*'\nport=80\nroute='missing'").is_err()
    );
    assert!(Config::parse("ipv6='fd00::1/64'").is_err());
}

#[test]
fn routed_tcp_uses_independent_stack() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let mut l = Lab::new(&format!(
        "[routes.vpn]\nfd={}\n[[rules]]\nprotocol='tcp'\nhost='192.0.2.44'\nport=443\nroute='vpn'",
        a.as_raw_fd()
    ));
    let dst = "192.0.2.44:443".parse().unwrap();
    let (server, mut peer) = UnixStream::pair().unwrap();
    let mut upstream = stack::Endpoint::new(dst, None, 1500, 65536, 64, server).unwrap();
    b.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let task = thread::spawn(move || {
        let mut buf = [0; 1600];
        let mut received = false;
        for _ in 0..1500 {
            let packet = b.recv(&mut buf).ok().map(|n| buf[..n].to_vec());
            if let Some(raw) = &packet {
                assert_eq!(
                    parse(raw).unwrap().key.0.ip(),
                    CLIENT.parse::<SocketAddr>().unwrap().ip()
                );
            }
            for p in upstream.step(packet).unwrap() {
                b.send(&p).unwrap();
            }
            if let Ok(5) = peer.read(&mut buf) {
                assert_eq!(&buf[..5], b"hello");
                peer.write_all(b"world").unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
                received = true;
            }
            if received
                && matches!(
                    upstream.state(),
                    smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait
                )
            {
                break;
            }
            thread::sleep(Duration::from_millis(1))
        }
        assert!(received);
    });
    assert_eq!(l.tcp(dst, b"hello"), b"world");
    task.join().unwrap()
}

#[test]
fn denied_fetch_never_connects() {
    for req in [
        "GET /ok HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1",
        "CONNECT /ok HTTP/1.1",
        "GET /ok HTTP/1.1\r\nUpgrade: websocket",
        "GET /other HTTP/1.1",
        "POST /ok HTTP/1.1\r\nContent-Length: 1048577",
    ] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = server.local_addr().unwrap();
        let mut l = Lab::new(&format!(
            "[[fetch]]\nrule='GET http://{dst}/ok'\n[[fetch]]\nrule='POST http://{dst}/ok json'"
        ));
        let response = l.tcp(dst, format!("{req}\r\nHost: {dst}\r\n\r\n").as_bytes());
        assert!(response.is_empty());
        server.set_nonblocking(true).unwrap();
        assert!(server.accept().is_err());
    }
}

#[test]
#[ignore = "longer timing and failure-recovery exercise"]
fn reliability() {
    for _ in 0..16 {
        let group: Vec<_> = (0..4)
            .map(|_| {
                thread::spawn(|| {
                    let mut l = Lab::new("");
                    for _ in 0..100 {
                        let n = crate::random_u64().unwrap() as usize % 1024;
                        let mut frame = vec![0; n];
                        getrandom::getrandom(&mut frame).unwrap();
                        let _ = l.e.frame(&frame);
                    }
                    thread::sleep(Duration::from_millis(crate::random_u64().unwrap() % 50));
                    tcp_half_close();
                    denied_fetch_never_connects();
                    fetch_filters_and_streams();
                })
            })
            .collect();
        for t in group {
            t.join().unwrap()
        }
    }
}

#[cfg(target_os = "linux")]
mod bench;

#[test]
fn echo_and_route_mtu() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let mut l = Lab::new(&format!(
        "ipv6='fd00::/64'\n[routes.vpn]\nfd={}\nmtu=1280\n[[rules]]\nprotocol='icmp'\nhost='2001:db8::1'\nroute='vpn'",
        a.as_raw_fd()
    ));
    let src = "fd00::2".parse().unwrap();
    let dst = "2001:db8::1".parse().unwrap();
    let mut body = vec![128, 0, 0, 0, 1, 2, 0, 7];
    body.resize(1300, 42);
    l.push(&ip(src, dst, 58, body.clone()));
    let r = l.pop();
    let error = parse(&r).unwrap();
    assert_eq!(error.body[0], 2);
    assert_eq!(word(&error.body[6..]), 1280);
    body.truncate(24);
    let q = ip(src, dst, 58, body.clone());
    l.push(&q);
    b.set_nonblocking(true).unwrap();
    let mut buf = [0; 512];
    let n = b.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], q);
    body[0] = 129;
    body[7] = 8;
    b.send(&ip(dst, src, 58, body.clone())).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    body[7] = 7;
    let reply = ip(dst, src, 58, body);
    b.send(&reply).unwrap();
    assert_eq!(l.pop(), reply)
}

#[test]
fn unsolicited_router_refresh() {
    let mut l = Lab::new("ipv6='fd00::/64'");
    l.e.next_advertisement = Some(Instant::now());
    l.tick();
    let frame = l.e.out.pop_front().unwrap();
    assert_eq!(&frame[..6], &[0x33, 0x33, 0, 0, 0, 1]);
    let packet = parse(&frame[14..]).unwrap();
    assert_eq!(packet.key.1.ip(), ALL_NODES);
    assert_eq!(packet.body[0], 134);
    assert!(
        l.e.next_advertisement
            .unwrap()
            .duration_since(Instant::now())
            .as_secs()
            < 1800
    );
    l.tick();
    assert!(l.e.out.is_empty());
    assert!(Lab::new("").e.next_advertisement.is_none());
}

#[test]
fn address_configuration() {
    let mut l = Lab::new("ipv6='fd00::/64'");
    let mut discover = vec![0; 240];
    discover[..3].copy_from_slice(&[1, 1, 6]);
    discover[28..34].fill(2);
    discover[236..].copy_from_slice(&[99, 130, 83, 99]);
    discover.extend([53, 1, 1, 255]);
    l.push(&udp(
        Key(
            "0.0.0.0:68".parse().unwrap(),
            "255.255.255.255:67".parse().unwrap(),
            17,
        ),
        &discover,
    ));
    let r = l.pop();
    let p = parse(&r).unwrap();
    assert_eq!(&p.body[24..28], &l.e.cfg.v4().octets());
    assert_eq!(p.body[250], 2);
    let src = "fe80::2".parse().unwrap();
    let dst = "ff02::2".parse().unwrap();
    l.push(&ip(src, dst, 58, vec![133, 0, 0, 0, 0, 0, 0, 0]));
    let r = l.pop();
    let p = parse(&r).unwrap();
    assert_eq!(p.body[0], 134);
    assert_eq!(p.body[26], 64);
    let gw = "fd00::1".parse::<Ipv6Addr>().unwrap();
    assert!(p.body.ends_with(&gw.octets()));
    let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
    ns.extend(gw.octets());
    l.push(&ip(src, dst, 58, ns));
    assert_eq!(parse(&l.pop()).unwrap().body[0], 136);
}

#[test]
fn gzip_limit_and_request_reuse() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = server.local_addr().unwrap();
    let mut l = Lab::new(&format!(
        "[limits]\nbody_bytes=128\n[[fetch]]\nrule='GET http://{dst}/ok'\n[[fetch]]\nrule='POST http://{dst}/post json'"
    ));
    let thread = thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let mut b = [0; 1024];
        let n = s.read(&mut b).unwrap();
        assert!(b[..n].starts_with(b"GET /ok "));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        server
    });
    let mut encoder = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    write!(encoder, "{{\"name\":\"{}\"}}", "a".repeat(512)).unwrap();
    let body = encoder.finish().unwrap();
    assert!(body.len() < 128);
    let mut request=format!("GET /ok HTTP/1.1\r\nHost: {dst}\r\n\r\nPOST /post HTTP/1.1\r\nHost: {dst}\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",body.len()).into_bytes();
    request.extend(body);
    let result = l.tcp(dst, &request);
    assert!(result.ends_with(b"\r\n\r\nok"));
    let server = thread.join().unwrap();
    server.set_nonblocking(true).unwrap();
    assert!(server.accept().is_err());
}

#[test]
#[cfg(target_os = "linux")]
fn direct_echo_on_ping_sockets() {
    let mut l = Lab::new(
        "ipv6='fd00::/64'\n[[rules]]\nprotocol='icmp'\nhost='127.0.0.1'\n[[rules]]\nprotocol='icmp'\nhost='::1'",
    );
    for (client, peer, proto, request, reply) in [
        ("10.0.2.15", "127.0.0.1", 1, 8, 0),
        ("fd00::2", "::1", 58, 128, 129),
    ] {
        let (src, dst) = (client.parse().unwrap(), peer.parse().unwrap());
        let mut b = vec![request, 0, 0, 0, 12, 34, 0, 42, 1, 2, 3, 4];
        l.push(&ip(src, dst, proto, b.clone()));
        b[0] = reply;
        assert_eq!(l.pop(), ip(dst, src, proto, b))
    }
}

#[test]
fn tcp_dns_is_local_even_under_tcp_allow() {
    let mut l = Lab::new(
        "[dns]\n'local.test'=['127.0.0.1']\n[[rules]]\nprotocol='tcp'\nhost='192.0.2.8'\nport=53",
    );
    let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend(b"\x05local\x04test\0\0\x01\0\x01");
    let mut message = (question.len() as u16).to_be_bytes().to_vec();
    message.extend(question);
    let response = l.tcp("192.0.2.8:53".parse().unwrap(), &message);
    assert_eq!(word(&response) as usize, response.len() - 2);
    assert!(response.ends_with(&[127, 0, 0, 1]));
}

#[test]
#[ignore = "uses real socket timeouts"]
fn failed_upstreams_and_recovery() {
    for fault in ["missing", "stall", "truncated", "conflicting", "reset"] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = server.local_addr().unwrap();
        let mut l = Lab::new(&format!(
            "[limits]\nhandshake_secs=1\n[[fetch]]\nrule='GET http://{dst}/ok'"
        ));
        let upstream = thread::spawn(move || {
            if fault == "missing" {
                return;
            }
            server.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut s = loop {
                if let Ok((s, _)) = server.accept() {
                    break s;
                }
                assert!(start.elapsed().as_secs() < 3);
                thread::sleep(Duration::from_millis(1))
            };
            if fault == "reset" {
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                return;
            }
            assert!(s.read(&mut [0; 1024]).unwrap() > 0);
            match fault{
                "stall"=>thread::sleep(Duration::from_millis(1300)),
                "truncated"=>s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nshort").unwrap(),
                _=>s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 42\r\n\r\n").unwrap()
            }
        });
        let result = l.tcp(
            dst,
            format!("GET /ok HTTP/1.1\r\nHost: {dst}\r\n\r\n").as_bytes(),
        );
        if fault == "truncated" {
            assert!(result.ends_with(b"short"))
        } else {
            assert!(result.is_empty())
        }
        upstream.join().unwrap();
        fetch_filters_and_streams()
    }
}
