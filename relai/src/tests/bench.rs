//! Compare complete loopback transfers. Each concurrent session has its own
//! proxy, guest and upstream. CPU and peak RSS include all three.
use super::*;
use crate::app::Transport;
use nix::sys::resource::{UsageWho, getrusage};
use nix::sys::time::TimeValLike;
use std::os::fd::OwnedFd;

enum Device {
    Descriptor(Ingress, OwnedFd, OwnedFd),
    Virtio(Box<vhost::fixture::Guest>),
}
impl Device {
    fn new(mode: &str, root: &std::path::Path) -> Self {
        if mode == "vhost" {
            return Self::Virtio(Box::new(
                vhost::fixture::Guest::new(&root.join("guest")).unwrap(),
            ));
        }
        let stream = mode == "stream";
        let (guest, host): (OwnedFd, OwnedFd) = if stream {
            let (a, b) = UnixStream::pair().unwrap();
            (a.into(), b.into())
        } else {
            let (a, b) = UnixDatagram::pair().unwrap();
            (a.into(), b.into())
        };
        nonblock(host.as_raw_fd()).unwrap();
        let link = Link {
            fd: host.as_raw_fd(),
            ..Link::default()
        };
        Self::Descriptor(
            if stream {
                Ingress::Stream(link)
            } else {
                Ingress::Raw(link)
            },
            guest,
            host,
        )
    }
    fn exchange(
        &mut self,
        l: &mut Lab,
        packet: Option<&[u8]>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) {
        let frame = packet.map(|p| {
            let mut b = ethernet(MAC, p);
            b[6..12].fill(2);
            b
        });
        let mut buf = [0; 65590];
        match self {
            Self::Virtio(v) => {
                if let Some(b) = v.exchange(&mut l.e, frame.as_deref(), &mut buf).unwrap() {
                    out.push_back(b[14..].to_vec())
                }
            }
            Self::Descriptor(link, guest, _host) => {
                use nix::sys::socket::{MsgFlags, recv};
                let fd = guest.as_raw_fd();
                if let Some(b) = frame {
                    if matches!(link, Ingress::Stream(_)) {
                        unistd::write(fd, &(b.len() as u32).to_be_bytes()).unwrap();
                    }
                    assert_eq!(unistd::write(fd, &b).unwrap(), b.len());
                }
                assert!(link.pump(&mut l.e, &mut buf).unwrap());
                loop {
                    let n = if matches!(link, Ingress::Stream(_)) {
                        if recv(fd, &mut buf[..4], MsgFlags::MSG_DONTWAIT).is_err() {
                            break;
                        }
                        let size = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
                        recv(fd, &mut buf[..size], MsgFlags::MSG_WAITALL).unwrap()
                    } else if let Ok(n) = recv(fd, &mut buf, MsgFlags::MSG_DONTWAIT) {
                        n
                    } else {
                        break;
                    };
                    out.push_back(buf[14..n].to_vec())
                }
            }
        }
    }
}

fn transfer(proto: &str, mode: &str, capture: bool, size: usize) -> Duration {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = if proto == "udp" {
        socket.local_addr().unwrap()
    } else {
        listener.local_addr().unwrap()
    };
    let secure = matches!(proto, "tls" | "tls_mitm");
    let rule = if proto == "fetch" {
        format!(
            "[[fetch]]\nmode='pass'\nrule='GET http://local.test:{}/data'",
            dst.port()
        )
    } else {
        format!(
            "[[rules]]\nmode='pass'\nhost='local.test'\nport={}\nprotocol='{}'\ntls_mitm={}",
            dst.port(),
            if secure { "tls" } else { proto },
            proto == "tls_mitm"
        )
    };
    let mut l = Lab::new("");
    let mut cfg = Config::parse(&format!(
        "[dns]\n'local.test'=['127.0.0.1']\n{}\n[log]\ndirectory='{}'\n[pcap]\nenabled={capture}\ndirectory='{}/pcap'",
        rule.replace("tls_mitm=true", "tls_mitm=false"),
        l.dir.display(),
        l.dir.display()
    ))
    .unwrap();
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = ca.self_signed(&key).unwrap();
    cfg.issuer = Some(rcgen::Issuer::new(ca, key));
    if proto == "tls_mitm" {
        cfg.layers[0].rules[0].tls_mitm = true
    }
    let journal = audit::Journal::open(cfg.log.clone(), &cfg.pcap).unwrap();
    l.e = Engine::new(cfg, journal, false);
    let mut device = (mode != "direct").then(|| Device::new(mode, &l.dir));
    let mut out = std::collections::VecDeque::new();
    if proto == "udp" {
        let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
        direct.connect(dst).unwrap();
        let k = Key(CLIENT.parse().unwrap(), dst, 17);
        let data = [42; 1024];
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let start = Instant::now();
        for _ in 0..size / data.len() {
            let mut buf = [0; 1024];
            if let Some(d) = &mut device {
                d.exchange(&mut l, Some(&udp(k, &data)), &mut out)
            } else {
                direct.send(&data).unwrap();
            }
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            socket.send_to(&buf[..n], peer).unwrap();
            if let Some(d) = &mut device {
                while out.is_empty() {
                    d.exchange(&mut l, None, &mut out);
                    assert!(start.elapsed().as_secs() < 30)
                }
                assert_eq!(out.pop_front().unwrap(), udp(k.reverse(), &data))
            } else {
                direct.recv(&mut buf).unwrap();
                assert_eq!(buf, data)
            }
        }
        return start.elapsed();
    }
    let request = format!(
        "GET /data HTTP/1.1\r\nHost: local.test:{}\r\nConnection: close\r\n\r\n",
        dst.port()
    );
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    response.resize(response.len() + size, 42);
    let expected = response.clone();
    let server = secure.then(|| tls::server(&l.e.cfg, "local.test", &l.e.audit).unwrap());
    let remote = thread::spawn(move || {
        let mut s = Transport::Plain(listener.accept().unwrap().0.into());
        if let Some(c) = server {
            s = s.tls(c.into())
        }
        let mut b = [0; 1];
        let mut bytes = vec![];
        while !bytes.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            bytes.push(b[0])
        }
        s.write_all(&response).unwrap();
        s.finish().unwrap()
    });
    let start = Instant::now();
    let mut endpoint = None;
    let mut client = if device.is_some() {
        let (a, b) = UnixStream::pair().unwrap();
        endpoint = Some(
            stack::Endpoint::new(CLIENT.parse().unwrap(), Some(dst), 1500, 65536, 64, a).unwrap(),
        );
        Transport::Plain(b.into())
    } else {
        Transport::Plain(TcpStream::connect(dst).unwrap().into())
    };
    if secure {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client = client.tls(
            rustls::ClientConnection::new(Arc::new(cfg), "local.test".try_into().unwrap())
                .unwrap()
                .into(),
        );
    }
    let local = thread::spawn(move || {
        client.write_all(request.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut result = vec![0; expected.len()];
        client.read_exact(&mut result).unwrap();
        assert_eq!(expected, result);
    });
    if let Some(d) = &mut device {
        while !local.is_finished() {
            assert!(start.elapsed().as_secs() < 30, "benchmark timeout");
            let packets = endpoint.as_mut().unwrap().step(out.pop_front()).unwrap();
            if packets.is_empty() {
                d.exchange(&mut l, None, &mut out)
            }
            for b in packets {
                d.exchange(&mut l, Some(&b), &mut out)
            }
            thread::yield_now()
        }
    }
    local.join().unwrap();
    remote.join().unwrap();
    start.elapsed()
}

#[test]
#[ignore = "run with tests/benchmark.sh"]
fn benchmark() {
    let case = env::var("RELAI_CASE").unwrap_or("tcp raw off".into());
    let fields = case.split_whitespace().collect::<Vec<_>>();
    let size: usize = env::var("RELAI_BYTES").map_or(65536, |v| v.parse().unwrap());
    let count = env::var("RELAI_CONCURRENCY").map_or(4, |v| v.parse::<usize>().unwrap());
    assert!(size.is_multiple_of(1024) && size > 0 && count > 0);
    let usage = || getrusage(UsageWho::RUSAGE_SELF).unwrap();
    let cpu = || usage().user_time().num_microseconds() + usage().system_time().num_microseconds();
    let before = cpu();
    let start = Instant::now();
    let mut latency = thread::scope(|s| {
        (0..count)
            .map(|_| s.spawn(|| transfer(fields[0], fields[1], fields[2] == "on", size)))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap().as_secs_f64() * 1000.)
            .collect::<Vec<_>>()
    });
    latency.sort_by(f64::total_cmp);
    println!(
        "RESULT {case} {:.3} {:.3} {:.3} {}",
        (size * count) as f64 / start.elapsed().as_secs_f64() / 1048576.,
        latency[count / 2],
        (cpu() - before) as f64 / 1000.,
        usage().max_rss()
    )
}
