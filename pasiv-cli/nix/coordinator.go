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

func (c Config) authorizedAddresses() []string {
	if c.dynamic() {
		require(len(c.Clients) == 0 && len(c.AppendOnlyClients) == 0, "dynamic clients cannot be mixed with static clients")
		return nil
	}
	addresses := c.Clients
	if len(addresses) == 0 {
		addresses = c.AppendOnlyClients
	} else {
		require(len(c.AppendOnlyClients) == 0, "cannot mix GC and append-only clients")
	}
	require(len(addresses) > 0, "no authorized IPv6 clients")
	for i, ip := range addresses {
		ipv6(ip)
		require(!slices.Contains(addresses[:i], ip), "duplicate client address")
	}
	return addresses
}

func (c Config) Coordinator(args []string) {
	if len(args) == 2 && args[0] == "install-policy" {
		c.installPolicy(args[1], must(io.ReadAll(io.LimitReader(os.Stdin, 65536))))
		return
	}
	addresses := c.authorizedAddresses()
	if c.managed() {
		c.thresholds()
		check(os.MkdirAll(c.State+"/reports", 0700))
	}
	check(os.MkdirAll(c.State+"/builders", 0700))
	c.catalog = openCatalog(c.State)
	defer c.catalog.db.Close()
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
		s.markBootGranted(vm, args[2])
		fmt.Println(s.offerBoot(vm, "", "").descriptor())
		return
	}
	if len(args) > 0 && args[0] == "store-size" {
		require(len(args) <= 2, "usage: pasiv-nix-coordinator store-size [BYTES]")
		if len(args) == 2 {
			size := int64(must(strconv.ParseUint(args[1], 10, 63)))
			require(size > 0 && size <= s.capacity, "store size must be positive and within arena capacity")
			s.catalog.save("store-size", size)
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
			require(len(args) == 3, "add VM_ID INCARNATION")
			check(json.NewEncoder(os.Stdout).Encode(s.enrollMember(args[1], args[2], "")))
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
	require(len(args) == 1 && args[0] == "serve", "usage: pasiv-nix-coordinator serve|gc [keep-path ...]|store-size [BYTES]|list|add VM_ID INCARNATION|delete VM_ID")
	c.arena = &cloneArena{}
	c.publisher = &publisher{}
	s.publisher = c.publisher
	c.registrar = &registrar{}
	defer c.registrar.close()
	s.registrar = c.registrar
	s.recoverPublication()
	c.compact = make(chan struct{}, 1)
	s.compact = c.compact
	go c.compactLayers()
	s.requestCompaction()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	defer signal.Stop(stop)
	var enrollment net.Listener
	if c.dynamic() {
		s.restoreMembers()
		addr := endpoint(c.EnrollmentAddress)
		require(addr.Addr() == endpoint(c.Address).Addr(), "enrollment and RPC addresses differ")
		l := must(net.Listen("tcp6", addr.String()))
		enrollment = l
		defer l.Close()
		go c.enrollments(l)
	}
	c.poolSlots = c.workerPool()
	c.fetchSlots = c.fetchPool()
	if c.WeirwallURL != "" {
		go c.watchWorkers()
	}
	if c.managed() {
		go c.maintenance()
		if c.FetcherCache {
			c.hints = make(chan fetchBatch, 64)
			go c.refreshFetchers()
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
	c.acceptClients(listener, addresses)
	// Systemd sends SIGTERM only to the coordinator. All in-flight RPCs,
	// including workers, retain shared GC leases until publication finishes.
	lock(c.State + "/gc.lock")()
}

func (c Config) acceptClients(l net.Listener, addresses []string) {
	if c.poolSlots == nil {
		c.poolSlots = c.workerPool()
	}
	if c.fetchSlots == nil {
		c.fetchSlots = c.fetchPool()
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
		go c.session(conn, addresses)
	}
}

// Each connection owns its own catalog snapshot, volume descriptor,
// identity and event sink. Only durable state and file locks are shared.
func (c Config) session(conn net.Conn, addresses []string) {
	defer conn.Close()
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, "coordinator session:", err)
		}
	}()
	ip := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String()
	require(c.dynamic() || slices.Contains(addresses, ip), "unauthorized IPv6 client")
	s := openStore(c)
	defer s.f.Close()
	if c.dynamic() {
		s.peer = s.clientIncarnation(ip)
	} else {
		s.peer = ip
	}
	s.serve(conn, conn)
}
