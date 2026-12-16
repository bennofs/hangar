//! Exercise the same Ethernet boundary as the descriptor backends. All
//! upstreams and packet sockets belong to the test process.
use super::*;
use provider::MAGIC;
use std::{
    io::{Read, Write},
    net::*,
    os::{
        fd::AsRawFd,
        unix::net::{UnixDatagram, UnixStream},
    },
};
use wire::*;
fn claim_bytes(line: &[u8]) -> Vec<u8> {
    [MAGIC.as_slice(), line].concat()
}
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
            "ipv6='fd00::/64'\n[[rules]]\nmode='pass'\nprotocol='udp'\nhost='{}'\nport={}",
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
        "[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='127.0.0.1'\nport={}",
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
        "[dns]\n'local.test'=['127.0.0.1']\n[[fetch]]\nmode='pass'\nrules=['GET http://local.test:{0}/other', 'GET http://local.test:{0}/:name?ok']",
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
fn inbound_udp_provider_and_capture() {
    let (a, b) = UnixDatagram::pair().unwrap();
    b.set_nonblocking(true).unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='192.0.2.1'\nport=1000\nhook_token='private-test-token'",
        a.as_raw_fd()
    ));
    let mut pcap = l.e.cfg.pcap.clone();
    pcap.enabled = true;
    pcap.directory = l.dir.join("capture").to_str().unwrap().into();
    l.e.audit = audit::Journal::open(l.e.cfg.log.clone(), &pcap).unwrap();
    let api = Key(
        "192.0.2.99:4567".parse().unwrap(),
        "10.0.2.2:1094".parse().unwrap(),
        17,
    );
    let mut buf = [0; 512];
    let dns = Key(api.0, "10.0.2.2:53".parse().unwrap(), 17);
    b.send(&udp(
        dns,
        b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x05relai\x08internal\0\0\x01\0\x01",
    ))
    .unwrap();
    l.tick();
    let n = b.recv(&mut buf).unwrap();
    assert!(buf[..n].ends_with(&[10, 0, 2, 2]));
    b.send(&udp(api, &claim_bytes(b"CLAIM bad"))).unwrap();
    l.tick();
    assert!(b.recv(&mut buf).is_err());
    b.send(&udp(api, &claim_bytes(b"CLAIM private-test-token")))
        .unwrap();
    l.tick();
    let n = b.recv(&mut buf).unwrap();
    assert_eq!(buf[..n], udp(api.reverse(), b"OK"));
    let k = Key(
        CLIENT.parse().unwrap(),
        "192.0.2.1:1000".parse().unwrap(),
        17,
    );
    l.push(&udp(k, b"ping"));
    let n = b.recv(&mut buf).unwrap();
    assert_eq!(buf[..n], udp(api.reverse(), &udp(k, b"ping")));
    let other = Key("192.0.2.100:4567".parse().unwrap(), api.1, 17);
    b.send(&udp(other, &claim_bytes(b"CLAIM private-test-token")))
        .unwrap();

    l.tick();
    assert!(b.recv(&mut buf).is_err());
    assert!(l.e.out.is_empty());
    // An unclaimed peer can only reach the shared guest port. Its bytes
    // must never be treated as an inner packet on the claimed flow.
    let wrong = udp(k.reverse(), b"wrong provider");
    b.send(&udp(other, &wrong)).unwrap();
    let shared = Key(other.0, "10.0.2.15:1094".parse().unwrap(), 17);
    assert_eq!(l.pop(), udp(shared, &wrong));
    b.send(&udp(api, &udp(k.reverse(), b"pong"))).unwrap();
    assert_eq!(l.pop(), udp(k.reverse(), b"pong"));
    l.e.audit.lock().unwrap().tick().unwrap();
    let file = fs::File::open(
        fs::read_dir(&pcap.directory)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
    )
    .unwrap();
    let mut capture = vec![];
    ruzstd::decoding::StreamingDecoder::new(file)
        .unwrap()
        .read_to_end(&mut capture)
        .unwrap();
    for packet in [udp(k, b"ping"), udp(k.reverse(), b"pong")] {
        assert_eq!(
            capture
                .windows(packet.len())
                .filter(|p| *p == packet)
                .count(),
            1
        );
    }
    let token = b"private-test-token";
    assert!(!capture.windows(token.len()).any(|p| p == token));
    assert!(!capture.windows(4).any(|p| p == [192, 0, 2, 99]));
    let j = Key(k.0, "192.0.2.1:2000".parse().unwrap(), 17);
    b.send(&udp(api, &udp(j.reverse(), b"stray"))).unwrap();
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
fn inbound_tcp_claim_and_revocation() {
    let (a, b) = UnixDatagram::pair().unwrap();
    b.set_nonblocking(true).unwrap();
    let base = format!(
        "inbound=[{}]\n[[rules]]\nprotocol='tls'\nhost='github.com'\nport=443",
        a.as_raw_fd()
    );
    let mut l = Lab::new(&format!("{base}\nmode='hook'\nhook_token='secret'"));
    let (socket, mut provider) = UnixStream::pair().unwrap();
    let mut client = stack::Endpoint::new(
        "192.0.2.77:9999".parse().unwrap(),
        Some("10.0.2.2:1094".parse().unwrap()),
        1500,
        65536,
        64,
        socket,
    )
    .unwrap();
    provider.set_nonblocking(true).unwrap();
    provider.write_all(&claim_bytes(b"CLAIM secret\n")).unwrap();
    let mut buf = [0; 1600];
    let mut reply = vec![];
    for _ in 0..500 {
        let input = b.recv(&mut buf).ok().map(|n| buf[..n].to_vec());
        for packet in client.step(input).unwrap() {
            b.send(&packet).unwrap();
        }
        l.tick();
        if let Ok(n) = provider.read(&mut buf) {
            reply.extend_from_slice(&buf[..n])
        }
        if reply.len() >= 3 {
            break;
        }
    }
    assert_eq!(reply, b"OK\n");
    assert!(l.e.out.is_empty());
    assert!(l.e.providers.claim("secret", false).is_some());
    let update = Config::parse(&format!(
        "{base}\nmode='pass'\n[log]\ndirectory='{}'",
        l.dir.display()
    ))
    .unwrap();
    l.e.reload(update).unwrap();
    assert!(l.e.providers.claim("secret", false).is_none());
}

#[test]
fn provider_tokens_are_protocol_specific() {
    let (a, b) = UnixDatagram::pair().unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[[rules]]\nmode='hook'\nprotocol='tls'\nhost='github.com'\nport=443\nhook_token='secret'\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='*'\nport=443\nhook_token='other'",
        a.as_raw_fd()
    ));
    b.set_nonblocking(true).unwrap();
    let api = Key(
        CLIENT.parse().unwrap(),
        "10.0.2.2:1094".parse().unwrap(),
        17,
    );
    b.send(&udp(api, &claim_bytes(b"CLAIM secret"))).unwrap();
    l.push(&udp(api, &claim_bytes(b"CLAIM other")));
    l.tick();
    assert!(l.e.providers.claim("secret", true).is_none());
    assert!(l.e.providers.claim("other", true).is_none());
    assert!(b.recv(&mut [0; 64]).is_err());
    assert!(l.e.out.is_empty());
    for token in ["", "two words", "line\nbreak"] {
        assert!(
            Config::parse(&format!(
                "[[rules]]\nmode='hook'\nprotocol='tcp'\nhost='*'\nport=443\nhook_token={token:?}"
            ))
            .is_err()
        );
    }
}

#[test]
fn dns_and_wildcards() {
    let mut l = Lab::new(
        "[dns]\n'example.org'=['192.0.2.4']\n[[rules]]\nmode='pass'\nprotocol='udp'\nhost='*'\nport=53",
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
fn tls_mitm_and_passthrough() {
    fn read_header(s: &mut impl Read) -> Vec<u8> {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            s.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        header
    }

    for (tls_mitm, claimed, fetch) in [
        (true, false, false),
        (false, false, false),
        (true, true, false),
        (false, true, false),
        (true, false, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut l = Lab::new(&format!("provider_port={port}"));
        let key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = ca.self_signed(&key).unwrap();
        fs::write(l.dir.join("ca.pem"), cert.pem()).unwrap();
        fs::write(l.dir.join("key.pem"), key.serialize_pem()).unwrap();
        let mode = if claimed {
            "mode='hook'\nhook_token='vpn'"
        } else {
            "mode='pass'"
        };
        let mut c=Config::parse(&format!("provider_port={port}\nca_cert='{0}/ca.pem'\nca_key='{0}/key.pem'\n[dns]\n'local.test'=['127.0.0.1']\n[[rules]]\nprotocol='tls'\nport={1}\nhost='local.test'\ntls_mitm={tls_mitm}\n{mode}\n[log]\ndirectory='{0}'",l.dir.display(),dst.port())).unwrap();
        if fetch {
            c.layers.push(
                policy::Layer::parse(&format!(
                    "[[fetch]]\nmode='pass'\nrule='GET https://local.test:{}/ok'",
                    dst.port()
                ))
                .unwrap(),
            );
        }
        // A mismatched upstream certificate only succeeds with interception.
        let name = if tls_mitm { "wrong.test" } else { "local.test" };
        let server = tls::server(&c, name, &l.e.audit).unwrap();
        l.e.reload(c).unwrap();
        let tunnel = claimed.then(|| claim_tcp(&mut l, dst));
        let remote = thread::spawn(move || {
            let (sock, task) = if let Some((socket, task)) = tunnel {
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                (app::Transport::Local(socket), Some(task))
            } else {
                let (sock, _) = listener.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                (app::Transport::Host(sock), None)
            };
            let mut s = rustls::StreamOwned::new(server, sock);
            let mut b = [0; 5];
            s.read_exact(&mut b).unwrap();
            if fetch {
                assert_eq!(&b, b"GET /");
                read_header(&mut s);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld")
                    .unwrap();
            } else {
                assert_eq!(&b, b"hello");
                s.write_all(b"world").unwrap();
            }
            s.conn.send_close_notify();
            s.flush().unwrap();
            drop(s);
            if let Some(task) = task {
                task.join().unwrap()
            }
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
            if fetch {
                write!(
                    s,
                    "GET /ok HTTP/1.1\r\nHost: local.test:{}\r\nConnection: close\r\n\r\n",
                    dst.port()
                )
                .unwrap();
                s.flush().unwrap();
                let header = read_header(&mut s);
                assert!(header.starts_with(b"HTTP/1.1 200"));
            } else {
                s.write_all(b"hello").unwrap();
                s.flush().unwrap();
            }
            let mut b = [0; 5];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"world");
        });
        let mut client =
            stack::Endpoint::new(CLIENT.parse().unwrap(), Some(dst), 1500, 65536, 64, a).unwrap();
        for _ in 0..2500 {
            if local.is_finished() && remote.is_finished() {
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
fn token_change_revokes_and_never_falls_back() {
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    host.set_nonblocking(true).unwrap();
    let dst = host.local_addr().unwrap();
    let k = Key(CLIENT.parse().unwrap(), dst, 17);
    let base = format!(
        "[[rules]]\nprotocol='udp'\nhost='127.0.0.1'\nport={}\n",
        dst.port()
    );
    let mut l = Lab::new(&format!("{base}mode='pass'"));
    l.push(&udp(k, b"old"));
    let mut buf = [0; 100];
    let (_, peer) = host.recv_from(&mut buf).unwrap();
    let updated = Config::parse(&format!(
        "{base}mode='hook'\nhook_token='vpn'\n[log]\ndirectory='{}'",
        l.dir.display()
    ))
    .unwrap();
    l.e.policy.lock().unwrap().reload(updated).unwrap();
    l.e.cfg = l.e.policy.lock().unwrap().cfg.clone();
    host.send_to(b"late", peer).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    l.push(&udp(k, b"new"));
    assert!(host.recv(&mut buf).is_err())
}

#[test]
fn inbound_delivery_is_unrestricted_and_return_paths_expire() {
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
    b.send(&udp(j.reverse(), b"deliver")).unwrap();
    assert_eq!(l.pop(), udp(j.reverse(), b"deliver"));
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
        Config::parse("[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='*'\nport=80\nroute='missing'")
            .is_err()
    );
    assert!(Config::parse("ipv6='fd00::1/64'").is_err());
}

#[test]
fn claimed_tcp_uses_independent_stack() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut l = Lab::new(&format!(
        "provider_port={port}\n[[rules]]\nmode='hook'\nprotocol='tcp'\nhost='192.0.2.44'\nport=443\nhook_token='vpn'"
    ));
    l.e.providers.listen(&l.e.cfg).unwrap();
    let dst = "192.0.2.44:443".parse().unwrap();
    let (mut peer, task) = claim_tcp(&mut l, dst);
    let server = thread::spawn(move || {
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0; 5];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        peer.write_all(b"world").unwrap();
    });
    assert_eq!(l.tcp(dst, b"hello"), b"world");
    server.join().unwrap();
    task.join().unwrap()
}

fn claim_tcp(l: &mut Lab, dst: SocketAddr) -> (UnixStream, thread::JoinHandle<()>) {
    let port = l.e.cfg.provider_port();
    let mut b = TcpStream::connect(("127.0.0.1", port)).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    b.set_nodelay(true).unwrap();
    b.write_all(&MAGIC[..7]).unwrap();
    l.tick();
    assert!(l.e.out.is_empty());
    b.write_all(&MAGIC[7..]).unwrap();
    b.write_all(b"CLAIM v").unwrap();
    l.tick();
    assert!(l.e.providers.claim("vpn", false).is_none());
    b.write_all(b"pn\n").unwrap();
    l.tick();
    let mut ok = [0; 3];
    b.read_exact(&mut ok).unwrap();
    assert_eq!(&ok, b"OK\n");
    let (server, peer) = UnixStream::pair().unwrap();
    let mut upstream = stack::Endpoint::new(dst, None, 1500, 65536, 64, server).unwrap();
    b.set_nonblocking(true).unwrap();
    let task = thread::spawn(move || {
        let mut buf = [0; 1600];
        let mut rx = vec![];
        let mut started = false;
        for _ in 0..1500 {
            if let Ok(n) = b.read(&mut buf) {
                if n == 0 {
                    break;
                }
                rx.extend_from_slice(&buf[..n])
            }
            let packet = if rx.len() >= 4 {
                let n = u32::from_be_bytes(rx[..4].try_into().unwrap()) as usize;
                (rx.len() >= 4 + n).then(|| rx.drain(..4 + n).skip(4).collect::<Vec<_>>())
            } else {
                None
            };
            if let Some(raw) = &packet {
                started = true;
                assert_eq!(
                    parse(raw).unwrap().key.0.ip(),
                    CLIENT.parse::<SocketAddr>().unwrap().ip()
                );
            }
            for p in upstream.step(packet).unwrap() {
                b.write_all(&(p.len() as u32).to_be_bytes()).unwrap();
                b.write_all(&p).unwrap();
            }
            if started
                && matches!(
                    upstream.state(),
                    smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait
                )
            {
                break;
            }
            thread::sleep(Duration::from_millis(1))
        }
        assert!(started);
    });
    (peer, task)
}

#[test]
fn stacked_fetch_checks_every_layer_on_reuse() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = server.local_addr().unwrap();
    let mut l = Lab::new("");
    let mut cfg = Config::parse(&format!("[log]\ndirectory='{}'", l.dir.display())).unwrap();
    cfg.layers = ["outer", "inner"]
        .map(|path| {
            policy::Layer::parse(&format!(
                "[[fetch]]\nmode='pass'\nrules=['GET http://{dst}/ok','GET http://{dst}/{path}']"
            ))
            .unwrap()
        })
        .into();
    l.e.reload(cfg).unwrap();
    let responder = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut buf = [0; 512];
        let n = stream.read(&mut buf).unwrap();
        assert!(buf[..n].starts_with(b"GET /ok "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        server
    });
    let request = format!(
        "GET /ok HTTP/1.1\r\nHost: {dst}\r\n\r\nGET /inner HTTP/1.1\r\nHost: {dst}\r\n\r\n"
    );
    assert!(l.tcp(dst, request.as_bytes()).ends_with(b"\r\n\r\nok"));
    let server = responder.join().unwrap();
    server.set_nonblocking(true).unwrap();
    assert!(server.accept().is_err());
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
            "[[fetch]]\nmode='pass'\nrules=['GET http://{dst}/ok', 'POST http://{dst}/ok json']"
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
fn host_udp_provider_echo_and_mtu() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut l = Lab::new(&format!(
        "provider_port={port}\nipv6='fd00::/64'\n[[rules]]\nmode='hook'\nprotocol='icmp'\nhost='2001:db8::1'\nhook_token='vpn'"
    ));
    l.e.providers.listen(&l.e.cfg).unwrap();
    let b = UdpSocket::bind("[::1]:0").unwrap();
    b.connect((Ipv6Addr::LOCALHOST, port)).unwrap();
    b.set_nonblocking(true).unwrap();
    b.send(b"ordinary").unwrap();
    let packet = l.pop();
    let p = parse(&packet).unwrap();
    assert_eq!(p.key.1, SocketAddr::new(l.e.cfg.v4().into(), port));
    assert_eq!(&p.body[8..], b"ordinary");
    l.push(&udp(p.key.reverse(), b"reply"));
    let mut response = [0; 5];
    assert_eq!(b.recv(&mut response).unwrap(), 5);
    assert_eq!(&response, b"reply");
    b.send(&claim_bytes(b"CLAIM vpn")).unwrap();
    l.tick();
    assert_eq!(b.recv(&mut [0; 5]).unwrap(), 2);
    let src = "fd00::2".parse().unwrap();
    let dst = "2001:db8::1".parse().unwrap();
    let mut body = vec![128, 0, 0, 0, 1, 2, 0, 7];
    body.resize(1500, 42);
    l.push(&ip(src, dst, 58, body.clone()));
    let r = l.pop();
    let error = parse(&r).unwrap();
    assert_eq!(error.body[0], 2);
    assert_eq!(word(&error.body[6..]), 1500);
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
    let config = "ipv4='10.255.255.254'\ngateway='10.192.0.1'\nipv6='fd00::/64'";
    assert!(Config::parse(config).is_err());
    let mut l = Lab::new(&format!("{config}\nipv4_prefix_len=10"));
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
    assert_eq!(&p.body[251..257], &[1, 4, 255, 192, 0, 0]);
    assert!(p.body.windows(6).any(|w| w == [3, 4, 10, 192, 0, 1]));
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
        "[limits]\nbody_bytes=128\n[[fetch]]\nmode='pass'\nrule='GET http://{dst}/ok'\n[[fetch]]\nmode='pass'\nrule='POST http://{dst}/post json'"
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
        "ipv6='fd00::/64'\n[[rules]]\nmode='pass'\nprotocol='icmp'\nhost='127.0.0.1'\n[[rules]]\nmode='pass'\nprotocol='icmp'\nhost='::1'",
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
        "[dns]\n'local.test'=['127.0.0.1']\n[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='192.0.2.8'\nport=53",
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
            "[limits]\nhandshake_secs=1\n[[fetch]]\nmode='pass'\nrule='GET http://{dst}/ok'"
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

#[test]
fn shared_port_udp_forwards_short_and_mismatched_datagrams() {
    let (a, b) = UnixDatagram::pair().unwrap();
    b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='*'\nport=443\nhook_token='secret'",
        a.as_raw_fd()
    ));
    let api = Key(
        "192.0.2.77:9999".parse().unwrap(),
        "10.0.2.2:1094".parse().unwrap(),
        17,
    );
    let guest = Key(api.0, "10.0.2.15:1094".parse().unwrap(), 17);
    let mut almost = *MAGIC;
    almost[15] ^= 1;
    for payload in [&MAGIC[..0], &MAGIC[..15], &almost, b"hello"] {
        b.send(&udp(api, payload)).unwrap();
        assert_eq!(l.pop(), udp(guest, payload));
        l.push(&udp(guest.reverse(), b"world"));
        let mut buf = [0; 128];
        let n = b.recv(&mut buf).unwrap();
        assert_eq!(buf[..n], udp(api.reverse(), b"world"));
    }
}

#[test]
fn shared_port_tcp_forwards_on_first_difference() {
    for split in [0, 7, 15] {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut l = Lab::new(&format!(
            "provider_port={port}\n[[rules]]\nmode='hook'\nprotocol='tcp'\nhost='*'\nport=443\nhook_token='secret'"
        ));
        l.e.providers.listen(&l.e.cfg).unwrap();
        let mut remote = TcpStream::connect(("127.0.0.1", port)).unwrap();
        remote.set_nodelay(true).unwrap();
        remote.set_nonblocking(true).unwrap();
        remote.write_all(&MAGIC[..split]).unwrap();
        l.tick();
        assert!(l.e.out.is_empty());
        remote.write_all(&[MAGIC[split] ^ 1]).unwrap();
        let syn = l.pop();
        let dst = parse(&syn).unwrap().key.1;
        assert_eq!(dst, SocketAddr::new(l.e.cfg.v4().into(), port));
        let (socket, mut app) = UnixStream::pair().unwrap();
        app.set_nonblocking(true).unwrap();
        let mut guest = stack::Endpoint::new(dst, None, 1500, 65536, 64, socket).unwrap();
        let mut input = Some(syn);
        let mut received = vec![];
        let mut response = vec![];
        for _ in 0..500 {
            for packet in guest.step(input.take()).unwrap() {
                l.push(&packet);
            }
            let mut buf = [0; 64];
            if let Ok(n) = app.read(&mut buf) {
                received.extend_from_slice(&buf[..n]);
                if received.len() == split + 1 {
                    app.write_all(b"reply").unwrap();
                }
            }
            l.tick();
            if let Ok(n) = remote.read(&mut buf) {
                response.extend_from_slice(&buf[..n]);
            }
            if response.len() >= 5 {
                break;
            }
            input = l.e.out.pop_front().map(|b| b[14..].to_vec());
        }
        let mut expected = MAGIC[..=split].to_vec();
        expected[split] ^= 1;
        assert_eq!(received, expected);
        assert_eq!(response, b"reply");
    }
}

#[test]
fn shared_gateway_tcp_bridges_both_directions() {
    let (a, b) = UnixDatagram::pair().unwrap();
    b.set_nonblocking(true).unwrap();
    let mut l = Lab::new(&format!(
        "inbound=[{}]\n[[rules]]\nmode='hook'\nprotocol='tcp'\nhost='*'\nport=443\nhook_token='secret'",
        a.as_raw_fd()
    ));
    let (front, mut peer) = UnixStream::pair().unwrap();
    let (back, mut app) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    app.set_nonblocking(true).unwrap();
    let mut sender = stack::Endpoint::new(
        "192.0.2.77:9999".parse().unwrap(),
        Some("10.0.2.2:1094".parse().unwrap()),
        1500,
        65536,
        64,
        front,
    )
    .unwrap();
    let mut guest = stack::Endpoint::new(
        "10.0.2.15:1094".parse().unwrap(),
        None,
        1500,
        65536,
        64,
        back,
    )
    .unwrap();
    peer.write_all(b"hello").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut buf = [0; 1600];
    let mut received = vec![];
    let mut response = vec![];
    let mut replied = false;
    for _ in 0..500 {
        let input = b.recv(&mut buf).ok().map(|n| buf[..n].to_vec());
        for packet in sender.step(input).unwrap() {
            b.send(&packet).unwrap();
        }
        let input = l.e.out.pop_front().map(|b| b[14..].to_vec());
        for packet in guest.step(input).unwrap() {
            l.push(&packet);
        }
        if !replied && let Ok(n) = app.read(&mut buf) {
            received.extend_from_slice(&buf[..n]);
            if n == 0 && received.len() == 5 {
                app.write_all(b"world").unwrap();
                app.shutdown(Shutdown::Write).unwrap();
                replied = true;
            }
        }
        l.tick();
        if let Ok(n) = peer.read(&mut buf) {
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
    }
    assert_eq!(received, b"hello");
    assert_eq!(response, b"world");
}

#[test]
fn link_udp_path_mtu() {
    for (provider, gateway, overhead) in [
        ("192.0.2.99:4567", "10.0.2.2:1094", 28),
        ("[2001:db8::99]:4567", "[fd00::1]:1094", 48),
    ] {
        let (a, b) = UnixDatagram::pair().unwrap();
        let (other, wrong) = UnixDatagram::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let mut l = Lab::new(&format!(
            "inbound=[{},{}]\nipv6='fd00::/64'\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='192.0.2.1'\nport=1000\nhook_token='vpn'\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='2001:db8::1'\nport=1000\nhook_token='vpn'",
            a.as_raw_fd(),
            other.as_raw_fd()
        ));
        let api = Key(provider.parse().unwrap(), gateway.parse().unwrap(), 17);
        b.send(&udp(api, &claim_bytes(b"CLAIM vpn"))).unwrap();
        l.tick();
        let mut buf = [0; 1600];
        let n = b.recv(&mut buf).unwrap();
        assert_eq!(buf[..n], udp(api.reverse(), b"OK"));
        for (src, dst, header) in [
            (CLIENT, "192.0.2.1:1000", 28),
            ("[fd00::2]:3456", "[2001:db8::1]:1000", 48),
        ] {
            let k = Key(src.parse().unwrap(), dst.parse().unwrap(), 17);
            let packet = |size: usize| udp(k, &vec![7; size - header]);
            let (limit, outer) = if header == 28 {
                (1500, 1400)
            } else {
                (1400, 1280)
            };
            l.push(&packet(limit - overhead + 1));
            let resp = l.pop();
            let e = parse(&resp).unwrap();
            assert_eq!(word(&e.body[6..]) as usize, limit - overhead);
            assert!(b.recv(&mut buf).is_err());
            let inner = packet(limit - overhead);
            l.push(&inner);
            let n = b.recv(&mut buf).unwrap();
            assert_eq!(n, limit);
            let mut icmp = if overhead == 28 {
                vec![3, 4, 0, 0]
            } else {
                vec![2, 0, 0, 0]
            };
            icmp.extend((outer as u32).to_be_bytes());
            icmp.extend(&buf[..overhead]);
            let error = |body| {
                ip(
                    api.0.ip(),
                    api.1.ip(),
                    if overhead == 28 { 1 } else { 58 },
                    body,
                )
            };
            wrong.send(&error(icmp.clone())).unwrap();
            let mut invalid = icmp.clone();
            *invalid.last_mut().unwrap() ^= 1;
            b.send(&error(invalid)).unwrap();
            l.tick();
            assert!(l.e.out.is_empty());
            b.send(&error(icmp)).unwrap();
            let resp = l.pop();
            let e = parse(&resp).unwrap();
            assert!(inner.starts_with(&e.body[8..]));
            if header == 28 {
                assert_eq!(&e.body[..2], &[3, 4]);
                assert_eq!(word(&e.body[6..]) as usize, outer - overhead);
                l.push(&inner);
                assert_eq!(l.pop(), resp);
                l.push(&packet(outer - overhead));
                assert_eq!(b.recv(&mut buf).unwrap(), outer);
            } else {
                assert_eq!(&e.body[..2], &[1, 0]);
                l.push(&packet(100));
                assert_eq!(&parse(&l.pop()).unwrap().body[..2], &[1, 0]);
                assert!(b.recv(&mut buf).is_err());
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires unshare with user and network namespaces and iproute2"]
fn linux_udp_path_mtu() {
    if std::env::var_os("RELAI_MTU_NETNS").is_none() {
        let status = std::process::Command::new("unshare")
            .args(["-Urn", "sh", "-ec", "ip link set lo mtu 1400 up; exec \"$1\" --ignored --exact tests::linux_udp_path_mtu", "sh"])
            .arg(std::env::current_exe().unwrap())
            .env("RELAI_MTU_NETNS", "1")
            .status().unwrap();
        assert!(status.success());
        return;
    }
    for (host, overhead) in [("127.0.0.1:0", 28), ("[::1]:0", 48)] {
        let port = TcpListener::bind(host)
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut l = Lab::new(&format!(
            "provider_port={port}\n[[rules]]\nmode='hook'\nprotocol='udp'\nhost='192.0.2.1'\nport=1000\nhook_token='vpn'"
        ));
        l.e.providers.listen(&l.e.cfg).unwrap();
        let b = UdpSocket::bind(host).unwrap();
        b.connect((b.local_addr().unwrap().ip(), port)).unwrap();
        b.set_nonblocking(true).unwrap();
        b.send(&claim_bytes(b"CLAIM vpn")).unwrap();
        l.tick();
        let mut buf = [0; 1500];
        assert_eq!(b.recv(&mut buf).unwrap(), 2);
        let id = l.e.providers.claim("vpn", true).unwrap();
        let k = Key(
            CLIENT.parse().unwrap(),
            "192.0.2.1:1000".parse().unwrap(),
            17,
        );
        let mtu = 1400 - overhead;
        for _ in 0..2 {
            l.push(&udp(k, &vec![1; mtu - 28 + 1]));
            let resp = l.pop();
            let e = parse(&resp).unwrap();
            assert_eq!(&e.body[..2], &[3, 4]);
            assert_eq!(word(&e.body[6..]) as usize, mtu);
            assert!(b.recv(&mut buf).is_err());
        }
        let packet = udp(k, &vec![1; mtu - 28]);
        l.push(&packet);
        let n = b.recv(&mut buf).unwrap();
        assert_eq!(buf[..n], packet);
        assert_eq!(l.e.providers.claim("vpn", true), Some(id));
        b.send(&udp(k.reverse(), b"pong")).unwrap();
        assert_eq!(l.pop(), udp(k.reverse(), b"pong"));
    }
}
