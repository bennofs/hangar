package pasivnix

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

const clientState = "/var/lib/pasiv-nix"

var vmID = regexp.MustCompile("^[0-9a-f]{1,24}$")

type member struct{ VM, Incarnation, IP string }
type enrollRequest struct {
	VM, Incarnation string
	Boot            string `json:",omitempty"`
	Format          int
}
type welcome struct {
	Owner, Address, Error string
	View                  *View  `json:",omitempty"`
	FetcherPath           string `json:",omitempty"`
}
type onlineSeed struct {
	Boot        string
	View        View
	FetcherPath string
}

func (c Config) dynamic() bool { return c.EnrollmentAddress != "" }
func (c Config) managed() bool { return c.dynamic() || len(c.Clients) > 0 }

type vmReply struct {
	IP          string `cbor:"ip"`
	Incarnation string `cbor:"incarnation"`
	State       string `cbor:"state"`
	Owner       string `cbor:"owner"`
	Error       string `cbor:"error"`
}

func (c Config) clientVM(action, vm string) vmReply {
	return c.clientRequest(action, vm, "")
}

func (c Config) clientRequest(action, vm, incarnation string) vmReply {
	conn := c.weirStream()
	defer conn.Close()
	if action == "grant" || action == "revoke" {
		defer lock(c.State + "/builder-grants.lock")()
	}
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

// Only Pasiv supplies the address. Bind the exact incarnation returned by
// the lookup before making it visible to RPCs or granting volume access.
func (s *Store) enrollMember(vm, incarnation, source string) welcome {
	return s.enrollMemberWithBoot(vm, incarnation, source, "")
}

func (s *Store) enrollMemberWithBoot(vm, incarnation, source, boot string) welcome {
	require(vmID.MatchString(vm) && incarnation != "", "invalid client identity")
	defer shared(s.State + "/gc.lock")()
	identity := s.clientVM("identity", vm)
	require(identity.Incarnation == incarnation, "client incarnation changed")
	ip := ipv6(identity.IP).String()
	require(source == "" || source == ip, "unexpected client IPv6 address")
	var b bootLease
	hasLease := load(s.leasePath(vm), &b) && b.Incarnation == incarnation
	if source != "" && s.Current.ID != "" {
		require(hasLease, "client not prepared for boot")
	}
	if !hasLease {
		s.bindBoot(vm, incarnation)
	}
	s.journalMember(member{VM: vm, Incarnation: incarnation, IP: ip})
	owner := identity.Owner
	if !hasLease || !b.Granted {
		grant := s.clientVM("grant", vm)
		require(grant.State == "active" || grant.State == "stopped", "unknown client VM")
		owner = grant.Owner
	} else {
		require(identity.State == "active" || identity.State == "stopped", "unknown client VM")
	}
	w := welcome{Owner: owner, Address: s.Address}
	if boot != "" {
		s.peer = incarnation
		if s.managed() {
			s.recordClient(Request{Op: "online", Boot: boot})
		}
		v := s.view()
		w.View = &v
		if s.FetcherCache {
			if p := s.fetcher().Image; s.Objects[p] != nil {
				w.FetcherPath = p
			}
		}
	}
	return w
}

// Serialize membership with publication and pin reclamation. An interrupted
// grant can be retried without creating a second reader.
func (s *Store) journalMember(p member) {
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	for _, other := range s.Peers {
		if other == p {
			return
		}
		require(other.VM != p.VM && other.IP != p.IP && other.Incarnation != p.Incarnation, "conflicting client identity")
	}
	s.Peers = append(s.Peers, p)
	s.Members = append(s.Members, p.Incarnation)
	defer lock(s.State + "/allocation.lock")()
	s.commitCatalog(nil, false)
}

// Resolve the source before reading the request. The caller rechecks the
// incarnation under the GC lease after the possibly idle connection sends it.
func (s *Store) clientIncarnation(ip string) string {
	for _, p := range s.Peers {
		if p.IP == ip && p.Incarnation != "" {
			return p.Incarnation
		}
	}
	panic("unknown client IPv6 address")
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
		if s.Round > 0 {
			pool := s.pool()
			delete(pool.Reports, p.Incarnation)
			s.catalog.save("pool", pool)
		}
		must(s.catalog.db.Exec("DELETE FROM journal WHERE name=?", s.reportPath(p.Incarnation)))
		s.Peers = append(s.Peers[:i], s.Peers[i+1:]...)
		s.Members = append(s.Members[:i], s.Members[i+1:]...)
		s.commitCatalog(nil, false)
		return
	}
	require(prune, "unknown client")
}

func (s *Store) restoreMembers() {
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	for _, p := range s.Peers {
		if s.clientVM("state", p.VM).State != "deleted" {
			s.bindBoot(p.VM, p.Incarnation)
			s.clientVM("grant", p.VM)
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
			var p enrollRequest
			message(bufio.NewReader(io.LimitReader(conn, 4096)), &p)
			require(p.Format == volumeFormat, formatError)
			s := openStore(c)
			defer s.f.Close()
			source := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String()
			check(json.NewEncoder(conn).Encode(s.enrollMemberWithBoot(p.VM, p.Incarnation, source, p.Boot)))
		}()
	}
}

func writeFile(path string, data []byte) { replaceFile(path, data, true) }

func replaceFile(path string, data []byte, sync bool) {
	tmp := must(os.CreateTemp(filepath.Dir(path), ".enroll-"))
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	must(tmp.Write(data))
	if sync {
		check(tmp.Sync())
	}
	check(tmp.Close())
	check(os.Rename(tmp.Name(), path))
	if sync {
		syncDir(filepath.Dir(path))
	}
}

func enroll(args []string) {
	require(len(args) == 3 && vmID.MatchString(args[1]) && args[2] != "", "usage: pasiv-nix-client enroll [IPv6]:PORT VM_ID INCARNATION")
	check(os.MkdirAll(clientState, 0700))
	defer lock(clientState + "/enroll.lock")()
	// A fresh disk has only the local or prebooted runtime bootstrap. Mount
	// StoreFS while the coordinator authorizes the peer. No shared PMEM data
	// is read before online. The daemon verifies the mount ID and retries on failure.
	if os.Getenv("PASIV_NIX_FRESH") == "1" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			safe(func() {
				c := Config{State: clientState, Role: "client"}
				defer lock(clientState + "/client.lock")()
				require(c.mounted().Boot == "", "expected a fresh client")
				unix.Close(c.openRoot(false))
			})
		}()
		defer func() { <-done }()
	}
	server := endpoint(args[0])
	conn := must(net.DialTimeout("tcp6", server.String(), 15*time.Second))
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(2 * time.Minute)))
	boot := bootID()
	check(json.NewEncoder(conn).Encode(enrollRequest{VM: args[1], Incarnation: args[2], Boot: boot, Format: volumeFormat}))
	var w welcome
	message(bufio.NewReader(io.LimitReader(conn, 4<<20)), &w)
	require(w.Error == "", w.Error)
	require(vmID.MatchString(w.Owner) && endpoint(w.Address).Addr() == server.Addr(), "invalid coordinator")
	ip := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr()
	c := Config{Role: "client", State: clientState, Volume: "/dev/pasiv-nix-store", Address: w.Address, VM: args[1], Incarnation: args[2], ClientIP: ip.String()}
	writeFile(clientState+"/client.json", jsonBytes(c))
	writeFile("/etc/pasiv-nix.json", jsonBytes(c))
	if w.View != nil {
		save(clientState+"/online-seed", onlineSeed{Boot: boot, View: *w.View, FetcherPath: w.FetcherPath})
	}
	fmt.Println(w.Owner)
}
