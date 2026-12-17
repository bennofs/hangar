//! Local recursive server fixtures keep TTL and retry tests independent of host DNS.
use super::*;
use crate::{
    policy::{Config, Policy, Shared, VerifiedPair},
    wire,
};
use simple_dns::{ResourceRecord, rdata::CNAME};
use std::{net::TcpListener, thread};

const HOST: &str = "origin.test";
const IP: &str = "192.0.2.10";
fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
}
fn policy(servers: Vec<SocketAddr>) -> Shared {
    let cfg = Config::parse("[[rules]]\nmode='pass'\nprotocol='tls'\nhost='origin.test'\nport=443")
        .unwrap();
    let p = Policy::new(cfg);
    p.lock().unwrap().servers = Arc::new(move |_| Ok(servers.clone()));
    p
}
fn request(kind: TYPE) -> Vec<u8> {
    let mut req = Packet::new_query(1234);
    req.questions.push(Question::new(
        Name::new(HOST).unwrap(),
        QTYPE::TYPE(kind),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    req.build_bytes_vec().unwrap()
}
fn address(name: &'static str, ip: &str, ttl: u32) -> ResourceRecord<'static> {
    let data = match ip.parse().unwrap() {
        IpAddr::V4(v) => RData::A(v.into()),
        IpAddr::V6(v) => RData::AAAA(v.into()),
    };
    ResourceRecord::new(Name::new(name).unwrap(), CLASS::IN, ttl, data)
}
fn respond(socket: &UdpSocket, kind: TYPE, answers: Vec<ResourceRecord<'static>>) {
    respond_for(socket, HOST, kind, answers)
}
fn respond_for(socket: &UdpSocket, host: &str, kind: TYPE, answers: Vec<ResourceRecord<'static>>) {
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).unwrap();
    let q = Packet::parse(&buf[..n]).unwrap();
    assert_eq!(q.questions[0].qname, Name::new(host).unwrap());
    assert_eq!(q.questions[0].qtype, QTYPE::TYPE(kind));
    assert!(q.has_flags(PacketFlag::RECURSION_DESIRED));
    let mut reply = q.into_reply();
    reply.answers = answers;
    socket
        .send_to(&reply.build_bytes_vec_compressed().unwrap(), peer)
        .unwrap();
}
#[test]
fn host_configuration() {
    assert_eq!(
        resolv_conf(
            "search example.org\n nameserver 127.0.0.53 # stub\nnameserver ::1\nnameserver bad"
        ),
        vec![
            "127.0.0.53:53".parse().unwrap(),
            "[::1]:53".parse().unwrap()
        ]
    );
    let config = "resolver #1\n  nameserver[0] : 192.0.2.1\nresolver #2\n  domain   : corp.test\n  nameserver[0] : 2001:db8::1\n  port : 5300\nDNS configuration (for scoped queries)\nresolver #3\n  domain : app.corp.test\n  nameserver[0] : 192.0.2.3";
    assert_eq!(
        mac_servers(config, "app.corp.test"),
        vec!["[2001:db8::1]:5300".parse().unwrap()]
    );
    assert_eq!(
        mac_servers(config, "othercorp.test"),
        vec!["192.0.2.1:53".parse().unwrap()]
    );
}
#[test]
fn ttl_rotation_and_reverification() {
    let s = socket();
    let p = policy(vec![s.local_addr().unwrap()]);
    let responder = thread::spawn(move || {
        respond(
            &s,
            TYPE::A,
            vec![
                address(HOST, IP, 7200),
                address("other.test", "192.0.2.55", 86400),
            ],
        );
        respond(
            &s,
            TYPE::A,
            vec![address(HOST, IP, 5), address(HOST, "192.0.2.20", 0)],
        );
        respond(&s, TYPE::A, vec![address(HOST, IP, 86400)]);
        respond(&s, TYPE::A, vec![]);
    });
    let start = Instant::now();
    let key = (HOST.to_owned(), IP.parse().unwrap());
    let other = (HOST.to_owned(), "192.0.2.20".parse().unwrap());
    let bytes = wire::dns(&p, &request(TYPE::A), false).unwrap();
    let answer = Packet::parse(&bytes).unwrap();
    assert_eq!(answer.id(), 1234);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].ttl, 7200);
    let until = p.lock().unwrap().pairs[&key].trusted_until;
    assert!(until >= start + Duration::from_secs(7200));
    p.lock().unwrap().pairs.get_mut(&key).unwrap().fresh_until =
        Instant::now() + Duration::from_secs(31);
    let bytes = wire::dns(&p, &request(TYPE::A), true).unwrap();
    let answer = Packet::parse(&bytes).unwrap();
    assert_eq!(answer.answers.len(), 1);
    assert!((29..=31).contains(&answer.answers[0].ttl));

    p.lock().unwrap().pairs.get_mut(&key).unwrap().fresh_until = Instant::now();
    let bytes = wire::dns(&p, &request(TYPE::A), false).unwrap();
    let answer = Packet::parse(&bytes).unwrap();
    assert_eq!(answer.answers[0].ttl, 5);
    assert_eq!(answer.answers[1].ttl, 0);
    let cached = Policy::resolve(&p, HOST, TYPE::A).unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].ip, key.1);
    assert!(cached[0].ttl <= 5);
    Policy::expire(&p);
    let generation = {
        let mut state = p.lock().unwrap();
        assert_eq!(state.pairs.len(), 2);
        assert!(state.pairs[&key].fresh_until <= Instant::now() + Duration::from_secs(5));
        assert!(state.pairs[&other].fresh_until <= Instant::now());
        assert_eq!(state.pairs[&key].trusted_until, until);
        assert!(state.pairs[&other].trusted_until >= start + Duration::from_secs(3600));
        assert!(state.known(0, HOST, other.1));
        state
            .pairs
            .values_mut()
            .for_each(|pair| *pair = VerifiedPair::expired());
        state.generation
    };
    Policy::expire(&p);
    {
        let mut state = p.lock().unwrap();
        assert_eq!(state.generation, generation + 1);
        assert!(!state.pairs.contains_key(&other));
        assert!(state.pairs[&key].fresh_until >= start + Duration::from_secs(86400));
        for t in state.pairs.values_mut() {
            *t = VerifiedPair::expired()
        }
    }
    Policy::expire(&p);
    let state = p.lock().unwrap();
    assert!(state.pairs.is_empty());
    assert_eq!(state.generation, generation + 2);
    responder.join().unwrap()
}
#[test]
fn client_sees_only_final_addresses_across_cname_queries() {
    let s = socket();
    let p = policy(vec![s.local_addr().unwrap()]);
    let worker = thread::spawn(move || {
        let alias = |name, target, ttl| {
            ResourceRecord::new(
                Name::new(name).unwrap(),
                CLASS::IN,
                ttl,
                RData::CNAME(CNAME(Name::new(target).unwrap())),
            )
        };
        respond(&s, TYPE::A, vec![alias(HOST, "alias.test", 15)]);
        respond_for(
            &s,
            "alias.test",
            TYPE::A,
            vec![
                alias("alias.test", "cdn.test", 30),
                address("cdn.test", IP, 60),
            ],
        );
    });
    let bytes = wire::dns(&p, &request(TYPE::A), false).unwrap();
    worker.join().unwrap();
    let reply = Packet::parse(&bytes).unwrap();
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(reply.answers[0], address(HOST, IP, 15));
    assert_eq!(reply.answers[0].ttl, 15);
    p.lock().unwrap().servers = Arc::new(|_| panic!("unexpected upstream DNS request"));
    let cached = Policy::resolve(&p, HOST, TYPE::A).unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].ip, IP.parse::<IpAddr>().unwrap());
    assert!(cached[0].ttl <= 15);
    assert_eq!(p.lock().unwrap().dns_usage(), 1);
    for target in ["alias.test", "cdn.test"] {
        assert_eq!(Policy::resolve(&p, target, TYPE::A), Err(RCODE::Refused));
    }
    let bytes = wire::dns(&p, &request(TYPE::CNAME), false).unwrap();
    let reply = Packet::parse(&bytes).unwrap();
    assert_eq!(reply.rcode(), RCODE::NoError);
    assert!(reply.answers.is_empty());
}

#[test]
fn verified_authority_follows_only_its_alias() {
    let s = socket();
    let p = policy(vec![s.local_addr().unwrap()]);
    let worker = thread::spawn(move || {
        respond(
            &s,
            TYPE::AAAA,
            vec![
                address("other.test", "2001:db8::99", 9999),
                address("cdn.test", "2001:db8::1", 9000),
                ResourceRecord::new(
                    Name::new(HOST).unwrap(),
                    CLASS::IN,
                    5000,
                    RData::CNAME(CNAME(Name::new("cdn.test").unwrap())),
                ),
            ],
        );
    });
    let start = Instant::now();
    let addr = "[2001:db8::1]:443".parse().unwrap();
    Policy::verify(&p, HOST, addr).unwrap();
    worker.join().unwrap();
    p.lock().unwrap().servers = Arc::new(|_| panic!("unexpected upstream DNS request"));
    let cached = Policy::resolve(&p, HOST, TYPE::AAAA).unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].ip, addr.ip());
    assert!(cached[0].ttl <= 5000);
    let state = p.lock().unwrap();
    assert_eq!(state.pairs.len(), 1);
    let until = state.pairs[&(HOST.into(), "2001:db8::1".parse().unwrap())].fresh_until;
    assert!(
        until >= start + Duration::from_secs(5000)
            && until <= Instant::now() + Duration::from_secs(5000)
    );
}
#[test]
fn truncated_udp_falls_back_to_tcp() {
    let udp = socket();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    let p = policy(vec![addr]);
    let worker = thread::spawn(move || {
        let mut b = [0; 512];
        let (n, peer) = udp.recv_from(&mut b).unwrap();
        let mut r = Packet::parse(&b[..n]).unwrap().into_reply();
        r.set_flags(PacketFlag::TRUNCATION);
        udp.send_to(&r.build_bytes_vec().unwrap(), peer).unwrap();
        let (mut stream, _) = tcp.accept().unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let mut query = vec![0; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut query).unwrap();
        assert_eq!(query, b[..n]);
        r.remove_flags(PacketFlag::TRUNCATION);
        for i in 1..=40 {
            r.answers.push(address(HOST, &format!("192.0.2.{i}"), 123))
        }
        let data = r.build_bytes_vec_compressed().unwrap();
        stream
            .write_all(&(data.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&data).unwrap();
    });
    let reply = wire::dns(&p, &request(TYPE::A), true).unwrap();
    let reply = Packet::parse(&reply).unwrap();
    assert_eq!(reply.answers.len(), 40);
    assert!(reply.answers.iter().all(|r| r.ttl == 123));
    worker.join().unwrap()
}
#[test]
fn mismatched_question_cannot_authorize_and_nxdomain_is_preserved() {
    let a = socket();
    let b = socket();
    let p = policy(vec![a.local_addr().unwrap(), b.local_addr().unwrap()]);
    let worker = thread::spawn(move || {
        for s in [&a, &b] {
            let mut buf = [0; 512];
            let (n, peer) = s.recv_from(&mut buf).unwrap();
            let mut r = Packet::parse(&buf[..n]).unwrap().into_reply();
            if s.local_addr().unwrap() == a.local_addr().unwrap() {
                r.questions[0].qname = Name::new("other.test").unwrap();
                r.answers.push(address(HOST, IP, 7200));
            } else {
                *r.rcode_mut() = RCODE::NameError;
            }
            s.send_to(&r.build_bytes_vec().unwrap(), peer).unwrap();
        }
    });
    let reply = wire::dns(&p, &request(TYPE::A), false).unwrap();
    assert_eq!(Packet::parse(&reply).unwrap().rcode(), RCODE::NameError);
    assert!(p.lock().unwrap().pairs.is_empty());
    worker.join().unwrap();
}

#[test]
fn late_expiry_failure_cannot_remove_a_fresh_pair() {
    let socket = socket();
    let shared = policy(vec![socket.local_addr().unwrap()]);
    let key = (HOST.to_owned(), IP.parse().unwrap());
    shared
        .lock()
        .unwrap()
        .pairs
        .insert(key.clone(), VerifiedPair::expired());
    let worker = shared.clone();
    let expiry = thread::spawn(move || Policy::expire(&worker));
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).unwrap();
    // Hold back the refresh response until the guest's newer lookup completes.
    let p = shared.clone();
    let guest = thread::spawn(move || Policy::resolve(&p, HOST, TYPE::A).unwrap());
    respond(&socket, TYPE::A, vec![address(HOST, IP, 7200)]);
    guest.join().unwrap();
    let mut failed = Packet::parse(&buf[..n]).unwrap().into_reply();
    *failed.rcode_mut() = RCODE::ServerFailure;
    socket
        .send_to(&failed.build_bytes_vec().unwrap(), peer)
        .unwrap();
    expiry.join().unwrap();
    let state = shared.lock().unwrap();
    assert_eq!(state.generation, 0);
    assert!(state.pairs[&key].trusted_until > Instant::now() + Duration::from_secs(7100));
}

#[test]
fn rule_refresh_tracks_rotation_and_static_overrides() {
    let socket = socket();
    let p = policy(vec![socket.local_addr().unwrap()]);
    let config = |ips: &str| {
        Config::parse(&format!(
            r#"
[dns]
'origin.test' = [{ips}]
'only-dns.test' = []
[[rules]]
mode='pass'
protocol='udp'
host='origin.test'
port=123
[[rules]]
mode='pass'
protocol='tcp'
host='origin.test'
port=80
[[rules]]
mode='pass'
protocol='tcp'
host='*'
port=443
[[rules]]
mode='pass'
protocol='tcp'
host='192.0.2.1'
port=22
"#
        ))
        .unwrap()
    };
    let worker = thread::spawn(move || {
        respond(&socket, TYPE::A, vec![address(HOST, IP, 30)]);
        respond(&socket, TYPE::AAAA, vec![address(HOST, "2001:db8::1", 60)]);
        respond(&socket, TYPE::A, vec![address(HOST, "192.0.2.11", 60)]);
        respond(&socket, TYPE::AAAA, vec![]);
    });
    let old = IP.parse().unwrap();
    let fixed = "192.0.2.99".parse().unwrap();
    p.lock().unwrap().reload(config("")).unwrap();
    Policy::refresh_rules(&p);
    {
        let state = p.lock().unwrap();
        assert!(
            state
                .choose(SocketAddr::new(old, 123), crate::policy::Proto::Udp, None)
                .is_some()
        );
        assert!(state.known(0, HOST, "2001:db8::1".parse().unwrap()));
    }
    Policy::refresh_rules(&p);
    worker.join().unwrap();
    p.lock().unwrap().servers = Arc::new(|_| panic!("unexpected upstream DNS request"));
    let cached = Policy::resolve(&p, HOST, TYPE::A).unwrap();
    assert_eq!(cached.len(), 2);
    assert!(cached.iter().any(|a| a.ip == old && a.ttl <= 30));
    assert!(
        cached
            .iter()
            .any(|a| a.ip == "192.0.2.11".parse::<IpAddr>().unwrap() && a.ttl <= 60)
    );
    {
        let mut state = p.lock().unwrap();
        assert!(state.known(0, HOST, old));
        assert!(state.known(0, HOST, "192.0.2.11".parse().unwrap()));
        state.reload(config("'192.0.2.99'")).unwrap();
    }
    Policy::refresh_rules(&p);
    let mut state = p.lock().unwrap();
    assert!(state.pairs.is_empty());
    assert!(state.known(0, HOST, fixed));
    assert!(!state.known(0, HOST, old));
    state.reload(config("")).unwrap();
    assert!(!state.known(0, HOST, fixed));
}

#[test]
fn lost_udp_query_is_retried_within_the_original_deadline() {
    let socket = socket();
    let addr = socket.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let mut buf = [0; 512];
        socket.recv_from(&mut buf).unwrap();
        respond(&socket, TYPE::A, vec![address(HOST, IP, 60)]);
    });
    let start = Instant::now();
    let records = query(addr, HOST, TYPE::A, start + Duration::from_secs(2), None)
        .unwrap()
        .unwrap();
    assert_eq!(records.len(), 1);
    assert!(start.elapsed() >= Duration::from_millis(250));
    worker.join().unwrap();
}

#[test]
fn short_deadline_does_not_allow_a_late_retry() {
    let socket = socket();
    let addr = socket.local_addr().unwrap();
    let until = Instant::now() + Duration::from_millis(50);
    assert!(query(addr, HOST, TYPE::A, until, None).is_err());
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0; 512];
    socket.recv_from(&mut buf).unwrap();
    assert_eq!(
        socket.recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn startup_returns_and_refreshes_hosts_in_parallel_before_dns_replies() {
    let socket = socket();
    let p = policy(vec![socket.local_addr().unwrap()]);
    let cfg = Config::parse(
        "[[rules]]\nmode='pass'\nprotocol='tls'\nhost='origin.test'\nport=443\n\
         [[rules]]\nmode='pass'\nprotocol='tls'\nhost='second.test'\nport=443",
    )
    .unwrap();
    p.lock().unwrap().reload(cfg).unwrap();
    let start = Instant::now();
    let (started, ready) = std::sync::mpsc::channel();
    thread::spawn(move || started.send(crate::start_refresh(p).unwrap()).unwrap());
    let _refresh = ready.recv_timeout(Duration::from_secs(3)).unwrap();

    // Hold both replies until both requests arrive. A serial sweep stalls here.
    for kind in [TYPE::A, TYPE::AAAA] {
        let mut names = HashSet::new();
        let mut replies = Vec::new();
        for _ in 0..2 {
            let mut buf = [0; 512];
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            let q = Packet::parse(&buf[..n]).unwrap();
            assert_eq!(q.questions[0].qtype, QTYPE::TYPE(kind));
            names.insert(q.questions[0].qname.to_string());
            replies.push((q.into_reply().build_bytes_vec().unwrap(), peer));
        }
        assert_eq!(
            names,
            HashSet::from([HOST.to_owned(), "second.test".into()])
        );
        for (reply, peer) in replies {
            socket.send_to(&reply, peer).unwrap();
        }
    }
    // Four transmissions from two workers share one pacing budget.
    assert!(start.elapsed() >= 3 * Pacer::INTERVAL);
}

#[test]
fn rule_refresh_discards_answers_after_reload() {
    let socket = socket();
    let p = policy(vec![socket.local_addr().unwrap()]);
    let worker = p.clone();
    let refresh = thread::spawn(move || Policy::refresh_rules(&worker));
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).unwrap();
    let config = Config::parse(
        "[dns]\n'origin.test'=['192.0.2.99']\n[[rules]]\nmode='pass'\nprotocol='tls'\nhost='origin.test'\nport=443",
    ).unwrap();
    p.lock().unwrap().reload(config).unwrap();
    let mut reply = Packet::parse(&buf[..n]).unwrap().into_reply();
    reply.answers.push(address(HOST, IP, 3600));
    socket
        .send_to(&reply.build_bytes_vec().unwrap(), peer)
        .unwrap();
    refresh.join().unwrap();
    let state = p.lock().unwrap();
    assert!(!state.known(0, HOST, IP.parse().unwrap()));
    assert!(state.known(0, HOST, "192.0.2.99".parse().unwrap()));
}

#[test]
fn global_expiry_preserves_an_identical_inner_static_grant() {
    let socket = socket();
    let p = policy(vec![socket.local_addr().unwrap()]);
    let mut c =
        Config::parse("[[rules]]\nmode='pass'\nprotocol='tls'\nhost='origin.test'\nport=443")
            .unwrap();
    c.layers
        .push(crate::policy::Layer::parse("[dns]\n'origin.test'=['192.0.2.10']").unwrap());
    p.lock().unwrap().reload(c).unwrap();
    let worker = thread::spawn(move || {
        respond(&socket, TYPE::A, vec![address(HOST, IP, 60)]);
        respond(&socket, TYPE::AAAA, vec![]);
        respond(&socket, TYPE::A, vec![]);
    });
    let ip = IP.parse().unwrap();
    Policy::refresh_rules(&p);
    {
        let mut s = p.lock().unwrap();
        assert!(s.known(0, HOST, ip));
        *s.pairs.get_mut(&(HOST.into(), ip)).unwrap() = VerifiedPair::expired();
    }
    Policy::expire(&p);
    worker.join().unwrap();
    let s = p.lock().unwrap();
    assert!(!s.known(0, HOST, ip));
    assert!(s.known(1, HOST, ip));
}
