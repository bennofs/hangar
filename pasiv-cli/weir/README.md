# Pasiv Weir namespace access

Set `configuration` on the Weirwall weir registration. The upstream alias is
`pasiv`.

- Omit `configuration`, set it to `null`, or use `"configuration": "oidc"`
  to use the verified OIDC subject. Requests without a user are denied.
  Subjects containing `::` are rejected to keep accounts separate.
- Use `"configuration": {"static": "org::team"}` to give every caller of
  this registration access under the same literal prefix, even when Weirwall
  supplies no user. Grant access to this registration accordingly.

Prefixes must be nonblank, fit in 252 UTF-8 bytes and have no trailing
colon. Invalid configuration denies access. Each namespace must start with
the prefix followed by `::`, have a nonblank suffix and fit in 255 UTF-8
bytes overall. Both ends of a copy must qualify. For example, `org::team`
allows `org::team::dev::east` and excludes `org::team2::dev`.

Send the CBOR map `{"version":1,"op":"list_namespaces"}` to list populated
namespaces. Weir replaces any supplied `prefix` with the registration's
resolved prefix. Pasiv returns a sorted array of fully qualified names.

The CLI prepends the Weirwall session subject to each namespace. For a static
credential named `org` and the static prefix above, use
`pasiv --namespace team::dev::east ls`. The same convention applies to
`cp --to-namespace`. A CLI session with a different first component cannot
address this prefix.

For workload sessions, send a `vsock` request with the VM ID and port 1025.
On the same stream, send a CBOR `Run`, `Main` or `Attach` request and exchange
frames as defined in [the guest protocol](../init/src/protocol.rs). The tools
initrd and the installed Linux init use this protocol, including temporary
boots. Port 1024 is reserved for private VM control.
