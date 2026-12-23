package pasivnix

import (
	"net"
	"net/netip"
	"time"
)

func ipv6(ip string) netip.Addr {
	a := must(netip.ParseAddr(ip))
	require(a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && a.Zone() == "" && a.String() == ip, "expected a canonical unicast IPv6 address")
	return a
}

func endpoint(address string) netip.AddrPort {
	a := must(netip.ParseAddrPort(address))
	require(a.Port() != 0, "missing coordinator port")
	ipv6(a.Addr().String())
	return a
}

func (c Config) dialCoordinator() net.Conn {
	d := net.Dialer{Timeout: 15 * time.Second}
	if c.ClientIP != "" {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ipv6(c.ClientIP), 0))
	}
	return must(d.Dial("tcp6", endpoint(c.Address).String()))
}

func (c Config) listen() net.Listener {
	return must(net.Listen("tcp6", endpoint(c.Address).String()))
}
