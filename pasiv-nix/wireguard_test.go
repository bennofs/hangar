package pasivnix

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWireGuardIdentity(t *testing.T) {
	a := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	b := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	addr := netip.MustParseAddr("10.0.0.2")
	table := a + "\t10.0.0.1/32 fd00::1/128\n" + b + "\t10.0.0.2/32"
	if peerKey(table, addr) != b || peerKey(table, netip.MustParseAddr("fd00::1")) != a {
		t.Fatal("wrong peer")
	}
	for _, bad := range []string{"", a + " 10.0.0.1/32", a + " 10.0.0.0/24", table + "\n" + a + " 10.0.0.2/32", "broken 10.0.0.2/32"} {
		rejected(t, func() { peerKey(bad, addr) })
	}
	for _, bad := range []Config{{}, {Clients: []string{a, a}}, {Clients: []string{a}, AppendOnlyClients: []string{b}}, {Clients: []string{"name"}}} {
		rejected(t, func() { bad.authorizedKeys() })
	}
}

// test-wireguard.sh provides independent network namespaces for this test.
func TestWireGuardRPC(t *testing.T) {
	pid := os.Getenv("PN_CLIENT_PID")
	if pid == "" {
		t.Skip("requires test-wireguard.sh")
	}
	c := Config{Address: "10.77.0.1:9600", WireGuard: "wg-client", CoordinatorKey: os.Getenv("PN_SERVER")}
	if mode := os.Getenv("PN_RPC_CLIENT"); mode != "" {
		if mode == "denied" {
			rejected(t, func() { c.rpc(Request{Op: "view"}, nil) })
			return
		}
		wrong := c
		wrong.CoordinatorKey = os.Getenv("PN_READER")
		rejected(t, func() { wrong.dialCoordinator() })
		// Leave an upload in flight while another connection records a pin.
		conn := c.dialCoordinator()
		defer conn.Close()
		path := prefix + strings.Repeat("a", 32) + "-file"
		check(json.NewEncoder(conn).Encode(Request{Op: "sync", Paths: []string{path}}))
		if len(receive(bufio.NewReader(conn), printStatus).Missing) != 1 {
			t.Fatal("missing upload negotiation")
		}
		rejected(t, func() { c.rpc(Request{Op: "invalid"}, nil) })
		c.rpc(Request{Op: "pins", Round: 1, Since: 1}, nil)
		return
	}
	s := fixture(t)
	s.Generation, s.Round = 1, 1
	s.Members = []string{os.Getenv("PN_READER"), os.Getenv("PN_WRITER")}
	s.Clients = s.Members
	save(s.State+"/catalog", s.Catalog)
	s.Address, s.WireGuard = c.Address, "wg-server"
	for _, mode := range []string{"denied", "authorized"} {
		keys := s.authorizedKeys()
		if mode == "denied" {
			keys = keys[:1]
		}
		l := s.listen()
		go s.Config.acceptClients(l, keys)
		cmd := exec.Command("nsenter", "-t", pid, "-n", must(os.Executable()), "-test.run=^TestWireGuardRPC$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "PN_RPC_CLIENT="+mode)
		out, err := cmd.CombinedOutput()
		l.Close()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if _, ok := s.pool().Reports[os.Getenv("PN_WRITER")]; !ok || len(s.pool().Reports) != 1 {
		t.Fatal("report was not attributed to the WireGuard key")
	}
}
