package pasivnix

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
)

func (c Config) authorizedKeys() []string {
	if c.dynamic() {
		require(len(c.Clients) == 0 && len(c.AppendOnlyClients) == 0, "dynamic clients cannot be mixed with static clients")
		return nil
	}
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
	if len(args) == 2 && args[0] == "install-policy" {
		c.installPolicy(args[1], must(io.ReadAll(io.LimitReader(os.Stdin, 65536))))
		return
	}
	keys := c.authorizedKeys()
	if c.managed() {
		c.thresholds()
		check(os.MkdirAll(c.State+"/reports", 0700))
		check(os.MkdirAll(c.State+"/builders", 0700))
	}
	s := openStore(c)
	defer s.f.Close()
	if len(args) == 2 && args[0] == "build-release" {
		fmt.Println(s.buildRelease(args[1]))
		return
	}
	if len(args) == 2 && args[0] == "activate" {
		s.activate(args[1])
		return
	}
	if len(args) == 3 && args[0] == "preboot" {
		defer shared(c.State + "/gc.lock")()
		s.refresh()
		vm := args[1]
		require(vmID.MatchString(vm), "invalid VM")
		s.bindBoot(vm, args[2])
		grant := s.clientVM("grant", vm)
		require(grant.State == "active" || grant.State == "stopped", "unknown boot VM")
		fmt.Println(s.offerBoot(vm, "", "").descriptor())
		return
	}
	if len(args) > 0 && args[0] == "store-size" {
		require(len(args) <= 2, "usage: pasiv-nix-coordinator store-size [BYTES]")
		if len(args) == 2 {
			size := int64(must(strconv.ParseUint(args[1], 10, 63)))
			require(size > 0 && size <= s.capacity, "store size must be positive and within arena capacity")
			save(s.State+"/store-size", size)
			fmt.Println(size)
		} else {
			fmt.Println(s.gcCapacity())
		}
		return
	}
	if c.dynamic() && len(args) > 0 {
		switch args[0] {
		case "list":
			check(json.NewEncoder(os.Stdout).Encode(append([]member{}, s.Peers...)))
			return
		case "add":
			require(len(args) == 3, "add VM_ID PUBLIC_KEY")
			check(json.NewEncoder(os.Stdout).Encode(s.addMember(args[1], args[2])))
			return
		case "delete":
			require(len(args) == 2, "delete VM_ID")
			s.deleteMember(args[1], false)
			return
		}
	}
	if len(args) > 0 && args[0] == "gc" {
		s.collect(args[1:])
		return
	}
	require(len(args) == 1 && args[0] == "serve", "usage: pasiv-nix-coordinator serve|gc [keep-path ...]|store-size [BYTES]|list|add VM_ID PUBLIC_KEY|delete VM_ID")
	c.arena = &cloneArena{}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	defer signal.Stop(stop)
	var enrollment net.Listener
	if c.dynamic() {
		s.restorePeers()
		l := must(net.Listen("tcp", c.EnrollmentAddress))
		enrollment = l
		defer l.Close()
		go c.enrollments(l)
	}
	c.poolSlots = c.workerPool()
	if c.managed() {
		go c.maintenance()
		if c.FetcherCache {
			c.hints = make(chan fetchBatch, 64)
			go c.refreshFetchers()
			go c.refreshDatabases()
		}
	}
	listener := c.listen()
	defer listener.Close()
	go func() {
		<-stop
		if enrollment != nil {
			enrollment.Close()
		}
		listener.Close()
	}()
	c.acceptClients(listener, keys)
	// Systemd sends SIGTERM only to the coordinator. All in-flight RPCs,
	// including workers, retain shared GC leases until publication finishes.
	lock(c.State + "/gc.lock")()
}

func (c Config) acceptClients(l net.Listener, keys []string) {
	if c.poolSlots == nil {
		c.poolSlots = c.workerPool()
	}
	c.claims = &cacheClaims{}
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
	require(c.dynamic() || slices.Contains(keys, c.peer), "unauthorized WireGuard peer")
	s := openStore(c)
	defer s.f.Close()
	s.serve(conn, conn)
}
