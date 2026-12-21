package pasivnix

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
)

func (c Config) authorizedKeys() []string {
	keys := c.Clients
	if len(keys) == 0 {
		keys = c.AppendOnlyClients
	} else {
		require(len(c.AppendOnlyClients) == 0, "cannot mix GC and append-only clients")
	}
	require(len(keys) > 0, "no authorized WireGuard clients")
	for i, key := range keys {
		checkKey(key)
		require(!slices.Contains(keys[:i], key), "duplicate client key")
	}
	return keys
}

func (c Config) Coordinator(args []string) {
	keys := c.authorizedKeys()
	if len(c.Clients) > 0 {
		check(os.MkdirAll(c.State+"/builders", 0700))
	}
	s := openStore(c)
	defer s.f.Close()
	if len(args) > 0 && args[0] == "gc" {
		s.collect(args[1:])
		return
	}
	require(len(args) == 1 && args[0] == "serve", "usage: pasiv-nix-coordinator serve|gc [keep-path ...]")
	listener := c.listen()
	defer listener.Close()
	c.acceptClients(listener, keys)
}

func (c Config) acceptClients(l net.Listener, keys []string) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			check(err)
		}
		go c.session(conn, keys)
	}
}

// Each connection owns its own catalog snapshot, volume descriptor,
// identity and event sink. Only durable state and file locks are shared.
func (c Config) session(conn net.Conn, keys []string) {
	defer conn.Close()
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, "coordinator session:", err)
		}
	}()
	c.peer = c.wireGuardPeer(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap())
	require(slices.Contains(keys, c.peer), "unauthorized WireGuard peer")
	s := openStore(c)
	defer s.f.Close()
	s.serve(conn, conn)
}
