package pasivnix

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestIPv6Identity(t *testing.T) {
	for _, bad := range []string{"", "10.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "::", "::1", "ff02::1", "fd42::/64", "fd42:0::1"} {
		rejected(t, func() { ipv6(bad) })
	}
	for _, bad := range []Config{{}, {Clients: []string{"fd42::2", "fd42::2"}}, {Clients: []string{"fd42::2"}, AppendOnlyClients: []string{"fd42::3"}}} {
		rejected(t, func() { bad.authorizedAddresses() })
	}
}

// Run in a private network namespace with fd42::1 and fd42::2 on lo.
func TestIPv6RPC(t *testing.T) {
	if os.Getenv("PN_IPV6") == "" {
		t.Skip("requires private IPv6 addresses")
	}
	c := Config{Address: "[fd42::1]:9600", ClientIP: "fd42::2"}
	if mode := os.Getenv("PN_RPC_CLIENT"); mode != "" {
		if mode == "denied" {
			rejected(t, func() { c.rpc(Request{Op: "view"}, nil) })
			return
		}
		// Leave an upload in flight while another connection records a pin.
		conn := c.dialCoordinator()
		defer conn.Close()
		path := prefix + strings.Repeat("a", 32) + "-file"
		check(json.NewEncoder(conn).Encode(Request{Format: volumeFormat, Op: "sync", Paths: []string{path}}))
		if len(receive(bufio.NewReader(conn), printStatus).Missing) != 1 {
			t.Fatal("missing upload negotiation")
		}
		rejected(t, func() { c.rpc(Request{Op: "invalid"}, nil) })
		c.rpc(Request{Op: "pins", Round: 1, Since: 1}, nil)
		return
	}
	s := fixture(t)
	s.Generation, s.Round = 1, 1
	s.Members = []string{"fd42::3", "fd42::2"}
	s.Clients = s.Members
	s.commitCatalog(nil, false)
	s.Address = c.Address
	for _, mode := range []string{"denied", "authorized"} {
		keys := s.authorizedAddresses()
		if mode == "denied" {
			keys = keys[:1]
		}
		l := s.listen()
		go s.Config.acceptClients(l, keys)
		cmd := exec.Command(must(os.Executable()), "-test.run=^TestIPv6RPC$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "PN_RPC_CLIENT="+mode)
		out, err := cmd.CombinedOutput()
		l.Close()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if _, ok := s.pool().Reports["fd42::2"]; !ok || len(s.pool().Reports) != 1 {
		t.Fatal("report was not attributed to the IPv6 address")
	}
}
