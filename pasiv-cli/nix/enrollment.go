package pasivnix

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

const clientState = "/var/lib/pasiv-nix"

var vmID = regexp.MustCompile("^[0-9a-f]{1,24}$")

type member struct{ VM, Key, IP string }
type welcome struct {
	Owner, Key, Address, IP, Error string
	Port                           uint16
}

func (c Config) dynamic() bool { return c.EnrollmentAddress != "" }
func (c Config) managed() bool { return c.dynamic() || len(c.Clients) > 0 }

type vmReply struct {
	State string `cbor:"state"`
	Owner string `cbor:"owner"`
	Error string `cbor:"error"`
}

func (c Config) clientVM(action, vm string) vmReply {
	return c.clientRequest(action, vm, "")
}

func (c Config) clientRequest(action, vm, incarnation string) vmReply {
	conn := c.weirStream()
	defer conn.Close()
	timer := time.AfterFunc(30*time.Second, func() { conn.Close() })
	defer timer.Stop()
	req := map[string]string{"action": action, "vm": vm}
	if incarnation != "" {
		req["incarnation"] = incarnation
	}
	check(cbor.NewEncoder(conn).Encode(req))
	var reply vmReply
	check(cbor.NewDecoder(io.LimitReader(conn, 65536)).Decode(&reply))
	require(reply.Error == "", "client weir: "+reply.Error)
	require(vmID.MatchString(reply.Owner) && reply.State != "", "invalid client weir reply")
	return reply
}

func (s *Store) allocateMember(vm, key string) member {
	require(vmID.MatchString(vm), "invalid VM ID")
	checkKey(key)
	used := map[string]bool{}
	for _, peer := range s.Peers {
		require(peer.VM != vm, "VM already enrolled")
		require(peer.Key != key, "WireGuard key already enrolled")
		used[peer.IP] = true
	}
	server := s.endpoint().Addr()
	require(server.Is4(), "enrollment requires an IPv4 tunnel")
	network := netip.PrefixFrom(server, 24).Masked()
	for ip := network.Addr().Next(); network.Contains(ip.Next()); ip = ip.Next() {
		if ip != server && !used[ip.String()] {
			return member{vm, key, ip.String()}
		}
	}
	panic("WireGuard subnet full")
}

func (c Config) configurePeer(p member) {
	run(nil, "wg", "set", c.WireGuard, "peer", p.Key, "allowed-ips", p.IP+"/32")
	run(nil, "ip", "route", "replace", p.IP+"/32", "dev", c.WireGuard)
}

// Serialize address assignment with other enrollments and catalog writers.
// Never hold the publication lock across Weirwall or WireGuard calls.
func (s *Store) journalMember(vm, key string) member {
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	p := s.allocateMember(vm, key)
	s.Peers = append(s.Peers, p)
	s.Members = append(s.Members, key)
	// Pin reclamation must see either the old membership before this commit
	// or the new one, even when its RPC began before enrollment.
	defer lock(s.State + "/allocation.lock")()
	save(s.State+"/catalog", s.Catalog)
	return p
}

func (s *Store) addMember(vm, key string) welcome {
	return s.enrollMember(vm, key, false)
}

// The CLI supplies the VM ID to the coordinator via authenticated exec while
// the VM boots. The peer address is fixed by the VLAN and strict rp_filter.
// Never let the connecting guest nominate a different VM on a bound link.
func (c Config) boundLink(addr netip.Addr, vm string) bool {
	addr = addr.Unmap()
	if !addr.Is4() || !netip.MustParsePrefix("10.78.0.0/24").Contains(addr) {
		return false
	}
	vid := int(addr.As4()[3]) - 1
	if vid < 1 || vid > 253 {
		return false
	}
	data, err := os.ReadFile(c.State + "/links/" + strconv.Itoa(vid))
	if os.IsNotExist(err) {
		return false
	}
	check(err)
	expected := strings.TrimSpace(string(data))
	if expected == "" {
		return false
	}
	require(expected == vm, "unexpected VM on enrollment VLAN")
	return true
}

func (s *Store) enrollMember(vm, key string, bound bool) welcome {
	require(vmID.MatchString(vm), "invalid VM ID")
	checkKey(key)
	public := run(nil, "wg", "show", s.WireGuard, "public-key")
	checkKey(public)
	require(key != public, "coordinator WireGuard key")
	// Fence collection and deletion through grant and route installation.
	// Syncs and builds hold compatible shared leases for their entire RPC.
	defer shared(s.State + "/gc.lock")()
	// The grant operation also validates VM existence. An unbound
	// enrollment still needs a preflight before journaling the claimed ID.
	if !bound {
		state := s.clientVM("state", vm)
		require(state.State == "active" || state.State == "stopped", "unknown client VM")
	}
	// Journal the identity before external changes. An interrupted add remains
	// fenced in the GC set and startup can repeat both idempotent operations.
	p := s.journalMember(vm, key)
	grant := s.clientVM("grant", vm)
	require(grant.State == "active" || grant.State == "stopped", "unknown client VM")
	s.configurePeer(p)
	return welcome{Owner: grant.Owner, Key: public, IP: p.IP, Address: s.Address, Port: s.wgPort()}
}

func (c Config) wgPort() uint16 {
	if c.WireGuardPort == 0 {
		return 51820
	}
	return c.WireGuardPort
}

func (s *Store) deleteMember(vm string, prune bool) {
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	for i, p := range s.Peers {
		if p.VM != vm {
			continue
		}
		if prune && s.clientVM("state", vm).State != "deleted" {
			return
		}
		// Pasiv refuses revocation while a consumer requests or maps the volume.
		s.clientVM("revoke", vm)
		run(nil, "wg", "set", s.WireGuard, "peer", p.Key, "remove")
		if s.Round > 0 {
			pool := s.pool()
			delete(pool.Reports, p.Key)
			save(s.State+"/pool", pool)
		}
		if err := os.Remove(s.reportPath(p.Key)); !os.IsNotExist(err) {
			check(err)
		}
		s.Peers = append(s.Peers[:i], s.Peers[i+1:]...)
		s.Members = append(s.Members[:i], s.Members[i+1:]...)
		save(s.State+"/catalog", s.Catalog)
		return
	}
	require(prune, "unknown client")
}

func (s *Store) restorePeers() {
	run(nil, "wg", "set", s.WireGuard, "listen-port", strconv.Itoa(int(s.wgPort())))
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	for _, p := range s.Peers {
		if s.clientVM("state", p.VM).State != "deleted" {
			s.clientVM("grant", p.VM)
			s.configurePeer(p)
		}
	}
}

func (c Config) enrollments(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			defer func() {
				if e := recover(); e != nil {
					fmt.Fprintln(os.Stderr, "enrollment:", e)
					_ = json.NewEncoder(conn).Encode(welcome{Error: fmt.Sprint(e)})
				}
			}()
			check(conn.SetDeadline(time.Now().Add(2 * time.Minute)))
			var p member
			message(bufio.NewReader(io.LimitReader(conn, 4096)), &p)
			s := openStore(c)
			defer s.f.Close()
			bound := c.boundLink(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(), p.VM)
			check(json.NewEncoder(conn).Encode(s.enrollMember(p.VM, p.Key, bound)))
		}()
	}
}

func writeFile(path string, data []byte) {
	tmp := must(os.CreateTemp(filepath.Dir(path), ".enroll-"))
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	must(tmp.Write(data))
	check(tmp.Sync())
	check(tmp.Close())
	check(os.Rename(tmp.Name(), path))
	dir := must(os.Open(filepath.Dir(path)))
	defer dir.Close()
	check(dir.Sync())
}

func enroll(args []string) {
	require(len(args) == 2 && vmID.MatchString(args[1]), "usage: pasiv-nix-client enroll HOST:PORT VM_ID")
	check(os.MkdirAll(clientState, 0700))
	defer lock(clientState + "/enroll.lock")()
	// A fresh disk has only the local bootstrap. Mount it while the
	// coordinator authorizes the peer. No PMEM or shared data is read
	// before online. The daemon verifies the mount ID and retries on failure.
	if os.Getenv("PASIV_NIX_FRESH") == "1" && os.Getenv("PASIV_RUNTIME") == "" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			safe(func() {
				c := Config{State: clientState, Role: "client"}
				defer lock(clientState + "/client.lock")()
				require(c.mounted().Boot == "", "expected a fresh client")
				busy, _ := c.activeImages()
				unix.Close(c.openRoot(false, busy))
			})
		}()
		defer func() { <-done }()
	}
	key := clientState + "/wg.key"
	if _, err := os.Stat(key); os.IsNotExist(err) {
		writeFile(key, []byte(run(nil, "wg", "genkey")+"\n"))
	}
	public := run(must(os.ReadFile(key)), "wg", "pubkey")
	conn := must(net.DialTimeout("tcp", args[0], 15*time.Second))
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(2 * time.Minute)))
	check(json.NewEncoder(conn).Encode(member{VM: args[1], Key: public}))
	var w welcome
	message(bufio.NewReader(io.LimitReader(conn, 4096)), &w)
	require(w.Error == "", w.Error)
	checkKey(w.Key)
	require(vmID.MatchString(w.Owner) && w.Port != 0, "invalid coordinator")
	host := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
	c := Config{Role: "client", State: clientState, Volume: "/dev/pasiv-nix-store", WireGuard: "wg-pasiv", CoordinatorKey: w.Key, Address: w.Address, ClientIP: w.IP, VM: args[1], Endpoint: netip.AddrPortFrom(host, w.Port).String()}
	c.validateTunnel()
	writeFile(clientState+"/client.json", jsonBytes(c))
	writeFile("/etc/pasiv-nix.json", jsonBytes(c))
	c.connect()
	fmt.Println(w.Owner)
}

func (c Config) validateTunnel() {
	checkKey(c.CoordinatorKey)
	ip := must(netip.ParseAddr(c.ClientIP))
	server := c.endpoint().Addr()
	require(ip.Is4() && ip != server && netip.PrefixFrom(server, 24).Contains(ip), "invalid client IP")
	require(must(netip.ParseAddrPort(c.Endpoint)).Port() != 0, "invalid WireGuard endpoint")
}

func (c Config) connect() {
	c.validateTunnel()
	if _, err := net.InterfaceByName(c.WireGuard); err != nil {
		run(nil, "ip", "link", "add", c.WireGuard, "type", "wireguard")
	}
	server := c.endpoint().Addr().String() + "/32"
	run(nil, "wg", "set", c.WireGuard, "private-key", c.State+"/wg.key", "peer", c.CoordinatorKey, "endpoint", c.Endpoint, "allowed-ips", server, "persistent-keepalive", "25")
	run(nil, "ip", "address", "replace", c.ClientIP+"/32", "dev", c.WireGuard)
	run(nil, "ip", "link", "set", c.WireGuard, "up")
	run(nil, "ip", "route", "replace", server, "dev", c.WireGuard)
}
