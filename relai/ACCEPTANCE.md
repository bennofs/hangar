# relai

Proxy IPv4 and IPv6 traffic for one client per Ethernet link. Assume the client is
hostile. Trust the host firewall for inbound filtering. Deny client-initiated
traffic by default. Relai originates upstream traffic through direct host
sockets or an authenticated provider.

## Operation

- Validate TOML without starting the proxy. Watch for edits and replacements
  on Linux and macOS. Apply valid changes atomically. Report invalid changes
  and keep the last valid configuration.
- Accept an open Ethernet file descriptor where applicable. Run unprivileged
  once descriptors are supplied. Leave host routes, firewall and DNS alone.
- Signal readiness when traffic can flow. Shut down cleanly on request or
  client disconnect. Leave supervision and certificate distribution external.
- Bound client-controlled resource use, including flows, queues, idle
  lifetimes, DNS caches, incomplete handshakes and concurrent FETCH bodies.
  Provide finite defaults and configurable limits without hardcoded maxima.

## Networking

- Support vhost-user for Cloud Hypervisor on Linux, a raw Ethernet socket
  for vfkit on macOS and raw Ethernet descriptors.
- Run as a standalone Linux gateway inside a Pasiv container VM. Keep
  the uplink separate and isolate peers on point-to-point interfaces,
  even with identical client addresses and transport tuples. Exercise
  the gateway with `nim c tests/pod.nim` followed by
  `sudo unshare -n tests/pod target/debug/relai`
  on a Linux host with iproute2, util-linux and BusyBox.
- Support rootless gVisor on Linux as a `runsc --passt-binary` replacement
  for outbound IPv4 only. Handle the version probe and launch flags. Exchange
  framed Ethernet over the Unix stream socket passed via `--fd`. Return
  success to `runsc` only when ready and exit on socket closure.
- Take one fixed IPv4 address and, for dual stack, one IPv6 /64 at startup.
  Provide DHCPv4, router advertisements, gateway and DNS settings, ARP and
  NDP where applicable. Reject spoofed sources. No address pool or lease
  management.
- Allowlist ICMPv4 and ICMPv6 echo destinations. Return relevant errors
  to the originating flow, including unreachable and packet-too-big errors.
- Apply backpressure on slow links without stalling unrelated flows.
  Preserve TCP half-close and UDP datagram boundaries.

## Inbound sockets and providers

- Accept connected Unix datagram sockets for inbound access. Deliver raw
  IP packets addressed to the guest without firewalling. Track return paths
  for matching replies. Apply outbound policy to other client traffic.
- Accept bearer-token claims on host interfaces and via the gateway on
  inbound sockets. Use a protected network. Keep the guest Ethernet
  capture independent of provider connections and never log claim tokens.
- Carry raw IP packets over TCP for TCP, TLS and FETCH rules and over UDP
  for UDP and ICMP. Preserve the client source IP and originate TCP with an
  independent stack. Only accept replies and related errors for flows on
  the matching claim. Expire claims and revoke flows on policy changes.

## Outbound DNS and policy

- Handle all UDP and TCP port 53 traffic as DNS, even under wildcard
  rules. Automatically allow DNS for hostnames in outbound rules,
  including FETCH, plus explicit DNS entries. A wildcard destination
  grants no DNS access. Refuse other names. DNS permission alone never
  grants access to the destination.
- Use the host-selected resolver or return configured addresses locally.
- Keep verified IP and name mappings in both directions. Trust Relai's
  DNS answers, including static overrides. Authorize each verified pair for
  the longer of its TTL and one hour, even as answers rotate. Serve cached
  addresses only during their actual DNS lifetime, with the remaining TTL.
  Query upstream on a cache miss. Remove superseded
  overrides. Never learn mappings from passively observed traffic.
- Match verified pairs first. On a miss, verify a permitted TLS SNI or
  HTTP authority through the host-selected resolver or static override.
  Require the requested name to map to the destination IP, even on shared
  addresses. Cache verified results. Dial only the checked IP.
- Increment one global generation counter on every successful config
  reload and any other change that could invalidate an authorization.
  At DNS expiry, first reverify the name and IP. Renew the pair without
  incrementing the counter on success. On failure, remove the pair and
  increment the counter.
- Record the generation with each authorization. Before each transfer on
  an open flow, compare generations. If unchanged, skip reauthorization.
  Otherwise reauthorize before forwarding. Terminate flows denied or
  assigned a different token and require a new connection or flow.
  Record the new generation for continuing flows.
- Allow TCP, UDP and TLS by host and port, with optional `*` fallback.
  Wildcards reach only public addresses outside the host. Specific rules
  take precedence over wildcards. Enforce FETCH before TLS rules
  and TLS before raw TCP. Never retry a denial under a broader rule.
- Require `mode = "pass"` or `mode = "hook"` for
  every rule, including FETCH. Only hook rules take a `hook_token`
  and they require it. Never fall back to direct access when a proxy is
  unavailable. UDP rules
  apply independently, including QUIC.
- Pass TLS through unchanged by default. On TLS rules, `tls_mitm = true`
  terminates client TLS with the supplied CA certificate and private key
  and opens a new TLS connection without upstream certificate validation,
  regardless of route.

## FETCH

- Support Spokeye's anonymous HTTP(S) FETCH rules. For HTTPS use the
  supplied CA and validate upstream certificates on every route.
  Match scheme, host, port, canonical path and optional raw query on every
  request, including redirects and reused connections. Forward only the
  checked target.
- Allow bodyless GET and HEAD under GET rules. Require a matching POST
  filter (`json`, `form-data`, `git-upload-pack` or `git-lfs-download`).
  Validate the entire body before forwarding. Apply a configurable size
  limit (default 1 MiB) before and after decompression.
  Support anonymous `GITCLONE` and Git LFS downloads. Never allow pushes
  or LFS uploads through these rules.
- Allowlist request headers. Strip cookies and Alt-Svc. Reject ambiguous
  framing, CONNECT and upgrades. Stream downloads. No credential management,
  AI, SSH, authenticated Git or general HTTP API proxy.

## Logging

- Start a record on entry. Record direction, protocol, peer name or IP,
  port, route, decision, outcome and failure or denial reason. Keep first and
  last attempt times, attempt and packet counts and bytes in each direction.
- Log FETCH per request in place of transport records. Include method and
  canonical path without query, e.g.
  `FETCH cf.install.determinate.systems:443 POST /check-in`.
- Merge metadata by direction, protocol, peer,
  port, route, decision, outcome, reason and FETCH method and path.
  Flush after five minutes of inactivity, at the memory limit and on
  shutdown. Start a new record after each flush.
- When packet capture is enabled, store raw Ethernet traffic in rotating
  pcapng segments for storage and live streaming. Embed available TLS
  session keys in Decryption Secrets Blocks. Restrict access to both outputs.
- Before accepting a record into memory, preallocate enough disk space
  for its worst-case encoded size and all flush overhead. Flushing must
  succeed even if the disk fills afterward. Crashes may lose unflushed
  records. Compress logs and captures with Zstandard at low CPU cost.
  Provide CLI reading, filtering and export.
- Apply separate budgets to logs and captures. Within each, reclaim the
  oldest files first. Protect each file for the configured minimum
  retention age from its last event. Stop forwarding, including on open flows, whenever
  space cannot be reserved. Resume when space becomes available.

## Documentation, review and testing

- Implement Relai in Rust. Forbid unsafe code in every Relai target.
  Prefer dependencies without unsafe code wherever practical.
- Keep documentation alongside the code it describes. Briefly summarize
  the purpose and design constraints of each component or module.
  Document further details only when the code does not make them clear.
- Make each component independently reviewable from its code, tests and
  dependency contracts. Keep dependencies explicit and acyclic.
- Run the parallel core functional suite in **under one minute** including
  setup and cleanup. Use local upstreams and real Ethernet ingress. Exercise
  both IP families, inbound reply matching and expiry, provider claim
  selection and failure, flow termination on token changes, DNS
  rotation and expiry, resource limits, retention and full-disk flushes.
- Test rootless `runsc` startup, allowed and denied IPv4 traffic and
  shutdown without privileged networking helpers.
- Run longer reliability tests separately. Vary timing, concurrency and
  load. Exercise races, refused and timed-out connections, failed handshakes,
  midstream resets, stalled, truncated and malformed responses and recovery.
- Benchmark TCP, UDP, TLS passthrough, intercepted TLS and FETCH against
  direct transfers per ingress. Measure throughput, latency, CPU and memory
  under concurrent load with and without packet capture.
