package pasivnix

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func checkKey(key string) {
	b, err := base64.StdEncoding.DecodeString(key)
	require(err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == key && [32]byte(b) != [32]byte{}, "invalid WireGuard public key")
}

// WireGuard enforces the source of each decrypted packet. Only accept
// one exact AllowedIPs host route, never infer identity from a subnet.
func peerKey(table string, addr netip.Addr) string {
	var key string
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		require(len(fields) >= 2, "invalid WireGuard peer table")
		checkKey(fields[0])
		for _, route := range fields[1:] {
			if route == "(none)" {
				continue
			}
			p := must(netip.ParsePrefix(route))
			if p.Contains(addr) {
				require(p.IsSingleIP() && key == "", "ambiguous WireGuard peer route")
				key = fields[0]
			}
		}
	}
	require(key != "", "missing WireGuard peer route")
	return key
}

func (c Config) wireGuardPeer(addr netip.Addr) string {
	require(c.WireGuard != "" && !strings.ContainsRune(c.WireGuard, 0), "missing WireGuard interface")
	return peerKey(run(nil, "wg", "show", c.WireGuard, "allowed-ips"), addr)
}

func (c Config) bindDevice(_, _ string, raw syscall.RawConn) error {
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = unix.BindToDevice(int(fd), c.WireGuard)
	}); err != nil {
		return err
	}
	return bindErr
}

func (c Config) endpoint() netip.AddrPort {
	a := must(netip.ParseAddrPort(c.Address))
	require(a.Port() != 0 && a.Addr().IsGlobalUnicast() && !a.Addr().Is4In6() && a.Addr().Zone() == "", "expected a WireGuard unicast IP and port")
	return a
}

func (c Config) dialCoordinator() net.Conn {
	addr := c.endpoint()
	require(c.wireGuardPeer(addr.Addr()) == c.CoordinatorKey, "unexpected coordinator public key")
	d := net.Dialer{Control: c.bindDevice, Timeout: 15 * time.Second}
	return must(d.Dial("tcp", addr.String()))
}

func (c Config) listen() net.Listener {
	addr := c.endpoint()
	iface := must(net.InterfaceByName(c.WireGuard))
	for _, a := range must(iface.Addrs()) {
		if must(netip.ParsePrefix(a.String())).Addr() == addr.Addr() {
			lc := net.ListenConfig{Control: c.bindDevice}
			return must(lc.Listen(context.Background(), "tcp", addr.String()))
		}
	}
	panic("coordinator address is not on WireGuard interface")
}
