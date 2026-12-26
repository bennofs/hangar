package pasivnix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func testPath(letter, name string) string { return prefix + strings.Repeat(letter, 32) + "-" + name }

func TestWorkerGraph(t *testing.T) {
	s := fixture(t)
	if cap(s.poolSlots.slots) != 8 {
		t.Fatal("wrong default")
	}
	s.poolSlots = Config{Workers: 2}.workerPool()
	objects := map[string]*Object{}
	makeDrv := func(letter string, deps ...string) string {
		drv := testPath(letter, "test.drv")
		plan := &Plan{Outputs: map[string]Output{"out": {Path: testPath(letter, "test")}}}
		plan.Inputs.Drvs = map[string]Input{}
		for _, dep := range deps {
			plan.Inputs.Drvs[filepath.Base(dep)] = Input{Outputs: []string{"out"}}
		}
		objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: deps}
		return drv
	}
	common := makeDrv("a")
	left, right, third := makeDrv("b", common), makeDrv("c", common), makeDrv("d", common)
	root := makeDrv("f", left, right, third)
	s.reserve(block) // Empty test directories have no payload blocks.
	s.publish(objects)
	var events bytes.Buffer
	s.events = &events
	// An unsuccessful job must leave the running count before another
	// worker can reuse its slot. Blocked parents never started.
	rejected(t, func() {
		s.build(root, func(Job) Extent { panic("builder disconnected") })
	})
	failureEvents := json.NewDecoder(&events)
	var planned, started, failed frame
	check(failureEvents.Decode(&planned))
	check(failureEvents.Decode(&started))
	check(failureEvents.Decode(&failed))
	if started.Build != common || !failed.Failed || failed.Finished != common || !strings.Contains(failed.Status, "builder disconnected") {
		t.Fatalf("missing failure for shared dependency: %+v", failed)
	}
	events.Reset()
	var active, count atomic.Int32
	gate := make(chan struct{})
	file := s.State + "/result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	s.build(root, func(j Job) Extent {
		count.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		require(n <= 2, "exceeded global worker bound")
		if j.Drv != common && j.Drv != root {
			if n == 2 {
				select {
				case <-gate:
				default:
					close(gate)
				}
			}
			select {
			case <-gate:
			case <-time.After(5 * time.Second):
				panic("serialized siblings")
			}
		}
		return result(t, s, file)
	})
	if count.Load() != 5 {
		t.Fatal("shared dependency was built twice")
	}
	dec := json.NewDecoder(&events)
	var initial frame
	check(dec.Decode(&initial))
	if initial.ExpectedBuilds != 5 {
		t.Fatalf("expected all five builds before the first worker, got %+v", initial)
	}
	starts := map[string]bool{}
	for {
		var f frame
		if err := dec.Decode(&f); err == io.EOF {
			break
		} else {
			check(err)
		}
		if f.Build != "" {
			starts[f.Build] = true
		}
		if f.Built {
			if !starts[f.Finished] {
				t.Fatal("unmatched build")
			}
			delete(starts, f.Finished)
		}
	}
	if len(starts) != 0 {
		t.Fatal("unclosed build activities")
	}
}

func TestDynamicMembers(t *testing.T) {
	s := fixture(t)
	s.EnrollmentAddress = ":9601"
	s.refresh()
	p := member{"a", "first", "fd42::2"}
	s.journalMember(p)
	s.journalMember(p)
	s.refresh()
	if !slices.Equal(s.Clients, []string{"first"}) {
		t.Fatal("lost membership before first publication")
	}
	for _, bad := range []member{{"b", "second", p.IP}, {"b", p.Incarnation, "fd42::3"}, {p.VM, "second", "fd42::3"}} {
		rejected(t, func() { s.journalMember(bad) })
	}
	s.peer = s.clientIncarnation(p.IP)
	if s.peer != p.Incarnation {
		t.Fatal("incorrect reader")
	}
	rejected(t, func() { s.clientIncarnation("fd42::3") })
	s.serve(strings.NewReader(`{"Format":2,"Op":"view","Incarnation":"first"}`+"\n"), io.Discard)
	rejected(t, func() {
		s.serve(strings.NewReader(`{"Format":2,"Op":"view","Incarnation":"previous"}`+"\n"), io.Discard)
	})
	// The address is reassigned while an accepted socket is still idle.
	s.Peers[0].Incarnation = "replacement"
	s.Members[0] = "replacement"
	s.commitCatalog(nil, false)
	rejected(t, func() { s.serve(strings.NewReader(`{"Format":2,"Op":"view","Incarnation":"first"}`+"\n"), io.Discard) })
}

func TestStoreSize(t *testing.T) {
	s := fixture(t)
	s.EnrollmentAddress = ":9601"
	command := func(args ...string) string {
		t.Helper()
		out := must(os.CreateTemp(t.TempDir(), "stdout"))
		defer out.Close()
		defer func(stdout *os.File) { os.Stdout = stdout }(os.Stdout)
		os.Stdout = out
		s.Coordinator(append([]string{"store-size"}, args...))
		return string(must(os.ReadFile(out.Name())))
	}
	physical := fmt.Sprint(s.capacity)
	if command() != physical+"\n" || command("1") != "1\n" || command() != "1\n" {
		t.Fatal("wrong default or persisted size")
	}
	for _, arg := range []string{"0", "-1", "1K", "1.5", fmt.Sprint(s.capacity + 1), "18446744073709551616"} {
		rejected(t, func() { command(arg) })
	}
	rejected(t, func() { command("2", "3") })
	if command() != "1\n" || s.reserve(block) != 2*block || must(s.f.Stat()).Size() != s.capacity {
		t.Fatal("invalid update changed size or logical capacity affected allocation")
	}
	if command(physical) != physical+"\n" {
		t.Fatal("cannot restore physical capacity")
	}
}

func TestAutoGCAndReboot(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/reports", 0700))
	check(os.Mkdir(s.State+"/builders", 0700))
	s.EnrollmentAddress = ":9601"
	s.refresh()
	key := "peer"
	s.peer = key
	s.Peers = []member{{VM: strings.Repeat("a", 24), Incarnation: key}}
	s.Members = []string{key}
	s.commitCatalog(nil, false)
	s.refresh()
	a, b, c, d := testPath("a", "old"), testPath("b", "recent"), testPath("c", "root"), testPath("d", "dep")
	objects := map[string]*Object{}
	for _, p := range []string{a, b, c, d} {
		objects[p] = &Object{Tree: &Node{Kind: 'f', Offset: s.reserve(64 * block), Size: 64 * block}}
	}
	objects[c].Refs = []string{d}
	s.publish(objects)
	s.recordClient(Request{Op: "online", Boot: "first"})
	s.recordClient(Request{Op: "shutdown", Since: 1, Boot: "first", Roots: []string{c}})
	s.touch([]string{b})
	if keep := s.lru(s.reportedRoots(), 3*65*block); len(keep) != 3 || slices.Contains(keep, a) {
		t.Fatal(keep)
	}
	s.GCHigh = 80
	s.GCLow = 70
	s.autoCollect()
	if s.Round != 0 {
		t.Fatal("unexpected collection at physical capacity")
	}
	admin := s.Config
	admin.Clients = nil
	admin.Coordinator([]string{"store-size", fmt.Sprint(320 * block)})
	// A failed state lookup may never stand in for a stopped VM.
	s.autoCollect()
	s.autoCollect()
	if !slices.Equal(s.proposal().Paths, []string{a}) || len(s.Objects) != 4 {
		t.Fatal("evicted a path without an answer")
	}
	var stopped atomic.Bool
	testClientWeir(t, s, func(map[string]string) string {
		if stopped.Load() {
			return "stopped"
		}
		return "active"
	})
	s.autoCollect()
	if len(s.Objects) != 4 {
		t.Fatal("answered for a running VM")
	}
	stopped.Store(true)
	s.autoCollect()
	if s.Objects[a] != nil || len(s.Objects) != 3 {
		t.Fatal("waited for a stopped VM")
	}
	s.recordClient(Request{Op: "online", Boot: "second"})
	rejected(t, func() { s.recordClient(Request{Op: "shutdown", Since: s.Generation, Round: s.Round, Boot: "first"}) })
	var current clientReport
	if !s.catalog.load(s.reportPath(key), &current) || current.Shutdown || !slices.Contains(current.Roots, c) {
		t.Fatal("lost reboot fence or roots")
	}
	v := shutdownView{Boot: "first", Generation: 1, Names: []string{a, b}}
	save(s.State+"/shutdown", v)
	m := Mounted{Generation: 1, Boot: "first", Private: placements{d: {NID: 9}}}
	// A nil file makes any attempt to read recycled PMEM metadata fail.
	names := s.previousPaths(m, nil)
	if _, ok := names[a]; !ok || len(names) != 2 {
		t.Fatal("unsafe reboot candidates", names)
	}
}

func TestDelegatedWeirShutdown(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/reports", 0700))
	s.EnrollmentAddress = ":9601"
	s.Clients = []string{"key"}
	s.Peers = []member{{VM: strings.Repeat("b", 24), Incarnation: "key"}}
	s.Round, s.Generation = 2, 2
	s.Retired = []Extent{{2 * block, 3 * block}}
	s.Dynamic = true
	s.Members = s.Clients
	s.commitCatalog(nil, false)
	held := []Extent{{3 * block, block}}
	s.catalog.save(s.reportPath("key"), clientReport{Boot: "one", Shutdown: true, Private: held})
	var stopped atomic.Bool
	testClientWeir(t, s, func(req map[string]string) string {
		if req["action"] != "state" {
			t.Error(req)
		}
		if stopped.Load() {
			return "stopped"
		}
		return "active"
	})
	s.releaseStopped()
	if len(s.pool().Free) != 0 {
		t.Fatal("active VM released")
	}
	stopped.Store(true)
	s.releaseStopped()
	if !slices.Equal(s.pool().Retired, held) {
		t.Fatal("failed to protect private data")
	}
	s.Weir = "named"
	rejected(t, func() { s.weirStream() })
}

func testClientWeir(t *testing.T, s *Store, reply func(map[string]string) string) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" || r.Header.Get("Authorization") != "Bearer delegated" {
			http.Error(w, "invalid auth", 403)
			return
		}
		conn, b, err := w.(http.Hijacker).Hijack()
		check(err)
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: weirwall/1\r\n\r\n")
		var req map[string]string
		check(cbor.NewDecoder(b).Decode(&req))
		state := reply(req)
		check(cbor.NewEncoder(conn).Encode(vmReply{Owner: strings.Repeat("c", 24), State: state, IP: "fd42::3", Incarnation: "second"}))
	}))
	t.Cleanup(server.Close)
	s.WeirwallURL = server.URL
	s.WeirTokenFile = s.State + "/token"
	check(os.WriteFile(s.WeirTokenFile, []byte("delegated\n"), 0600))
}

func TestEnrollmentDuringSync(t *testing.T) {
	s := fixture(t)
	s.EnrollmentAddress = ":9601"
	s.Address = "[fd42::1]:9600"
	s.refresh()
	s.Round, s.Generation = 1, 1
	s.Retired = []Extent{{2 * block, block}}
	s.Peers = []member{{VM: strings.Repeat("a", 24), Incarnation: "first", IP: "fd42::2"}}
	s.Members = []string{"first"}
	s.commitCatalog(nil, false)
	s.refresh()
	testClientWeir(t, s, func(req map[string]string) string {
		if req["action"] == "bind" {
			return "bind"
		}
		if req["action"] != "identity" && req["action"] != "grant" {
			t.Error(req)
		}
		return "active"
	})
	key := "second"
	vm := strings.Repeat("b", 24)
	enrolling := openStore(s.Config)
	defer enrolling.f.Close()

	// A stalled upload holds a shared lease. Maintenance is already
	// waiting for an exclusive lease when another client connects.
	release := shared(s.State + "/gc.lock")
	waiting, collected := make(chan struct{}), make(chan struct{})
	go func() {
		close(waiting)
		defer close(collected)
		defer lock(s.State + "/gc.lock")()
	}()
	defer func() { release(); <-collected }()
	<-waiting
	done := make(chan welcome, 1)
	go func() { done <- enrolling.enrollMember(vm, key, "fd42::3") }()
	select {
	case w := <-done:
		if w.Address != s.Address {
			t.Fatal(w)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("enrollment waited for the upload")
	}
	// The reporting RPC captured its membership before the new client joined.
	s.report("first", 1, 1, nil)
	if len(s.pool().Free) != 0 {
		t.Fatal("reclaimed blocks without the new client")
	}
	s.refresh()
	s.report(key, 1, 1, nil)
	if !slices.Equal(s.pool().Free, s.Retired) {
		t.Fatal("blocks still fenced after both clients reported")
	}
}

func TestEnrollmentBinding(t *testing.T) {
	s := fixture(t)
	s.EnrollmentAddress = "[fd42::1]:9601"
	s.refresh()
	var bound, deleted atomic.Bool
	testClientWeir(t, s, func(req map[string]string) string {
		switch req["action"] {
		case "identity":
			return "active"
		case "bind":
			if req["incarnation"] != "second" {
				t.Error(req)
			}
			bound.Store(true)
			return "bind"
		case "grant":
			if !bound.Load() {
				t.Error("grant before bind")
			}
			return "active"
		case "state":
			if deleted.Load() {
				return "deleted"
			}
			return "active"
		case "revoke":
			return "revoked"
		case "unbind":
			if req["incarnation"] != "second" || len(s.catalog.readHead().Peers) != 0 {
				t.Error("released before membership removal")
			}
			bound.Store(false)
			return "unbind"
		}
		t.Error(req)
		return "unknown"
	})
	rejected(t, func() { s.enrollMember("b", "second", "fd42::4") })
	rejected(t, func() { s.enrollMember("b", "previous", "fd42::3") })
	if bound.Load() {
		t.Fatal("bound a mismatched client")
	}
	s.enrollMember("b", "second", "fd42::3")
	s.deleteMember("b", true)
	s.reapBoots()
	if !bound.Load() {
		t.Fatal("released living client")
	}
	deleted.Store(true)
	s.deleteMember("b", true)
	s.reapBoots()
	if bound.Load() {
		t.Fatal("leaked binding")
	}
}

func TestEnrollmentPrebootFastPath(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/reports", 0700))
	s.EnrollmentAddress = "[fd42::1]:9601"
	s.refresh()
	var binds, grants atomic.Int32
	testClientWeir(t, s, func(req map[string]string) string {
		switch req["action"] {
		case "identity":
			return "active"
		case "bind":
			binds.Add(1)
			return "bind"
		case "grant":
			grants.Add(1)
			return "active"
		}
		t.Error(req)
		return "unknown"
	})
	// Simulate coordinator preboot before enrollment.
	s.bindBoot("b", "second")
	require(s.clientVM("grant", "b").State == "active", "grant failed")
	s.markBootGranted("b", "second")
	if binds.Load() != 1 || grants.Load() != 1 {
		t.Fatalf("unexpected preboot calls: binds=%d grants=%d", binds.Load(), grants.Load())
	}
	w := s.enrollMemberWithBoot("b", "second", "fd42::3", "boot-123")
	if binds.Load() != 1 || grants.Load() != 1 {
		t.Fatalf("enrollment repeated preboot weir calls: binds=%d grants=%d", binds.Load(), grants.Load())
	}
	if w.View == nil {
		t.Fatal("expected inline initial view from enrollment")
	}
	var rep clientReport
	if !s.catalog.load(s.reportPath("second"), &rep) || rep.Boot != "boot-123" || rep.Shutdown {
		t.Fatalf("enrollment did not record online boot session: %+v", rep)
	}
}

func TestImmediateBuildPublication(t *testing.T) {
	for _, fail := range []bool{false, true} {
		s := fixture(t)
		objects := map[string]*Object{}
		var leaves, outputs []string
		for _, letter := range strings.Split("abcdfghj", "") {
			drv, out := testPath(letter, "leaf.drv"), testPath(letter, "leaf")
			leaves = append(leaves, drv)
			outputs = append(outputs, out)
			objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: &Plan{Outputs: map[string]Output{"out": {Path: out}}}}
		}
		root, out := testPath("k", "root.drv"), testPath("k", "root")
		plan := &Plan{Outputs: map[string]Output{"out": {Path: out}}}
		plan.Inputs.Drvs = map[string]Input{}
		for _, drv := range leaves {
			plan.Inputs.Drvs[filepath.Base(drv)] = Input{Outputs: []string{"out"}}
		}
		if fail {
			plan.Env = map[string]string{"disallowedReferences": outputs[0]}
		}
		objects[root] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: leaves}
		s.reserve(block)
		s.publish(objects)
		file := s.State + "/out"
		check(os.WriteFile(file, []byte("leaf"), 0600))
		var calls atomic.Int32
		var rootView int
		build := func() {
			s.build(root, func(j Job) Extent {
				calls.Add(1)
				require(len(j.Outputs) == 1, "unexpected assignment")
				if j.Drv == root {
					// Leaves finishing together can share a generation.
					rootView = j.View.Generation
					// A different session must see every dependency before this root finishes.
					other := openStore(s.Config)
					defer other.f.Close()
					for _, p := range outputs {
						require(other.Objects[p] != nil, "missing dependency")
					}
					require(other.manifest().Generation == rootView, "dependencies not announced")
					check(os.WriteFile(file, []byte(outputs[0]), 0600))
				}
				return result(t, s, file)
			})
		}
		if fail {
			rejected(t, build)
		} else {
			build()
		}
		s.refresh()
		want := rootView + 1
		if fail {
			want = rootView
		}
		if calls.Load() != 9 || s.Generation != want || (s.Objects[out] != nil) == fail {
			t.Fatal("wrong publication", calls.Load(), s.Generation)
		}
		for _, p := range outputs {
			if s.Objects[p] == nil {
				t.Fatal("lost verified dependency", p)
			}
		}
		if !fail {
			s.build(root, func(Job) Extent { panic("rebuilt cached graph") })
		}
	}
}

func TestSelectedDependencyOutputs(t *testing.T) {
	s := fixture(t)
	dep := testPath("a", "tools.drv")
	bin, dev, debug := testPath("b", "bin"), testPath("c", "dev"), testPath("d", "debug")
	s.Objects[dep] = &Object{Plan: &Plan{Outputs: map[string]Output{"bin": {Path: bin}, "dev": {Path: dev}, "debug": {Path: debug}}}}
	parent := func(name string) *Plan {
		plan := &Plan{}
		plan.Inputs.Drvs = map[string]Input{filepath.Base(dep): {Outputs: []string{name}}}
		return plan
	}
	g := buildGraph{base: *s, planning: true}
	g.dependencies(parent("bin"))
	g.dependencies(parent("dev"))
	for _, p := range []string{bin, dev, debug} {
		if _, ok := g.wanted.Load(p); ok != (p != debug) {
			t.Fatal("incorrect cache selection", p)
		}
	}
	s.Objects[bin] = &Object{}
	s.Objects[dev] = &Object{}
	execute := buildGraph{base: *s, launch: func(Job) Extent { panic("unrequested debug output forced a rebuild") }}
	execute.dependencies(parent("bin"))
	execute.dependencies(parent("dev"))
}

func TestCriticalPathScheduling(t *testing.T) {
	s := fixture(t)
	if cap(s.fetchSlots.slots) != 4 {
		t.Fatalf("expected default Fetchers=4, got %d", cap(s.fetchSlots.slots))
	}
	s.poolSlots = Config{Workers: 1}.workerPool()
	objects := map[string]*Object{}
	makeDrv := func(letter string, fixed bool, deps ...string) string {
		drv := testPath(letter, "cp.drv")
		out := Output{Path: testPath(letter, "cp")}
		if fixed {
			out.Hash = "sha256-0000000000000000000000000000000000000000000="
			out.Method = "flat"
		}
		plan := &Plan{Outputs: map[string]Output{"out": out}}
		plan.Inputs.Drvs = map[string]Input{}
		for _, dep := range deps {
			plan.Inputs.Drvs[filepath.Base(dep)] = Input{Outputs: []string{"out"}}
		}
		objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: deps}
		return drv
	}
	// Long critical chain: c1 -> c2 -> c3 -> root (heights 4, 3, 2, 1)
	c1 := makeDrv("a", false)
	c2 := makeDrv("b", false, c1)
	c3 := makeDrv("c", false, c2)
	// Medium chain: m1 -> m2 -> root (heights 3, 2, 1)
	m1 := makeDrv("d", false)
	m2 := makeDrv("h", false, m1)
	// Short leaf: s1 -> root (height 2)
	s1 := makeDrv("f", false)
	root := makeDrv("g", false, c3, m2, s1)
	s.reserve(block)
	s.publish(objects)

	file := s.State + "/cp-result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	var order []string
	s.build(root, func(j Job) Extent {
		order = append(order, j.Drv)
		return result(t, s, file)
	})
	if len(order) != 7 {
		t.Fatalf("expected 7 builds, got %d", len(order))
	}
	// A slot goes to the most critical build that is ready when it frees up.
	// It does not wait for the commit that would unblock c2.
	if order[0] != c1 || order[1] != m1 {
		t.Fatalf("expected critical-path leaves %s and %s first, got %v", c1, m1, order)
	}
	if order[len(order)-1] != root {
		t.Fatalf("expected root last, got %s", order[len(order)-1])
	}
}

func TestPublicationHoldsNoSlot(t *testing.T) {
	s := fixture(t)
	s.poolSlots = Config{Workers: 1}.workerPool()
	objects := map[string]*Object{}
	root := &Plan{Outputs: map[string]Output{"out": {Path: testPath("c", "slot")}}}
	root.Inputs.Drvs = map[string]Input{}
	for _, letter := range []string{"a", "b"} {
		drv := testPath(letter, "slot.drv")
		objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: &Plan{Outputs: map[string]Output{"out": {Path: testPath(letter, "slot")}}}}
		root.Inputs.Drvs[filepath.Base(drv)] = Input{Outputs: []string{"out"}}
	}
	drv := testPath("c", "slot.drv")
	objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: root, Refs: []string{testPath("a", "slot.drv"), testPath("b", "slot.drv")}}
	s.reserve(block)
	s.publish(objects)

	file := s.State + "/slot-result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	launched := make(chan struct{}, 3)
	done := make(chan any, 1)
	// Stall every commit. The only slot must still reach the second leaf.
	resume := sync.OnceFunc(s.publisher.turn.Unlock)
	s.publisher.turn.Lock()
	go func() {
		defer func() { done <- recover() }()
		s.build(drv, func(Job) Extent {
			launched <- struct{}{}
			return result(t, s, file)
		})
	}()
	for range 2 {
		select {
		case <-launched:
		case <-time.After(10 * time.Second):
			resume()
			<-done
			t.Fatal("a build kept its slot while waiting to publish")
		}
	}
	if len(launched) != 0 {
		t.Fatal("a build started before its inputs were published")
	}
	resume()
	if failure := <-done; failure != nil {
		t.Fatal(failure)
	}
}

func TestCriticalPathTieBreaking(t *testing.T) {
	s := fixture(t)
	s.poolSlots = Config{Workers: 1}.workerPool()
	objects := map[string]*Object{}
	makeDrv := func(letter string, deps ...string) string {
		drv := testPath(letter, "tie.drv")
		plan := &Plan{Outputs: map[string]Output{"out": {Path: testPath(letter, "tie")}}}
		plan.Inputs.Drvs = map[string]Input{}
		for _, dep := range deps {
			plan.Inputs.Drvs[filepath.Base(dep)] = Input{Outputs: []string{"out"}}
		}
		objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: deps}
		return drv
	}
	// Both wide and narrow have height 3, but wide unblocks 3 children (4 transitive dependents)
	// while narrow unblocks 1 child (2 transitive dependents).
	wide := makeDrv("a")
	w1, w2, w3 := makeDrv("b", wide), makeDrv("c", wide), makeDrv("d", wide)
	narrow := makeDrv("h")
	n1 := makeDrv("f", narrow)
	root := makeDrv("g", w1, w2, w3, n1)
	s.reserve(block)
	s.publish(objects)

	file := s.State + "/tie-result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	var order []string
	s.build(root, func(j Job) Extent {
		order = append(order, j.Drv)
		return result(t, s, file)
	})
	if order[0] != wide {
		t.Fatalf("expected higher fan-out node %s before %s, got %v", wide, narrow, order)
	}
}

func TestConcurrentFetchAndBuildAndSeparateLimits(t *testing.T) {
	s := fixture(t)
	s.poolSlots = Config{Workers: 2}.workerPool()
	s.fetchSlots = Config{Fetchers: 1}.fetchPool()
	objects := map[string]*Object{}
	makeDrv := func(letter string, deps ...string) (string, string) {
		drv := testPath(letter, "cfb.drv")
		out := testPath(letter, "cfb")
		plan := &Plan{Outputs: map[string]Output{"out": {Path: out}}}
		plan.Inputs.Drvs = map[string]Input{}
		for _, dep := range deps {
			plan.Inputs.Drvs[filepath.Base(dep)] = Input{Outputs: []string{"out"}}
		}
		objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: deps}
		return drv, out
	}
	localLeaf, _ := makeDrv("a")
	localMid, _ := makeDrv("b", localLeaf)
	cachedDep, cachedOut := makeDrv("c")
	afterCache, _ := makeDrv("d", cachedDep)
	root, _ := makeDrv("f", localMid, afterCache)
	s.reserve(block)
	s.publish(objects)

	// Verify fetcher and builder limits are independent: occupying all fetcher
	// slots must not block a builder slot.
	releaseFetchSlot := s.fetchSlots.acquire()
	builderAcquired := make(chan struct{})
	go func() {
		defer s.poolSlots.acquire()()
		close(builderAcquired)
	}()
	select {
	case <-builderAcquired:
	case <-time.After(2 * time.Second):
		t.Fatal("builder slot blocked by occupied fetcher pool")
	}
	releaseFetchSlot()

	// Construct a buildPlan where cachedDep is fetched from cache while
	// localLeaf -> localMid have no cache dependencies.
	plan := &buildPlan{
		base: *s,
		root: root,
		localBuilds: map[string]bool{
			localLeaf:  true,
			localMid:   true,
			afterCache: true,
			root:       true,
		},
		localParents: map[string][]string{
			localLeaf:  {localMid},
			localMid:   {root},
			afterCache: {root},
		},
		remaining: map[string]int{
			localLeaf:  0,
			localMid:   1,
			afterCache: 1, // waiting on cachedOut
			root:       2,
		},
		batches: []*fetchBatchJob{
			{
				cache:   "https://cache.example",
				drvs:    []string{cachedDep},
				paths:   []string{cachedOut},
				waiting: map[string][]string{cachedOut: {afterCache}},
			},
		},
	}
	plan.priorities = computePriorities(s, plan.localBuilds, plan.localParents)

	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})
	localMidDone := make(chan struct{})
	var afterCacheStartedEarly atomic.Bool
	var fetchFinished atomic.Bool

	plan.substitute = func(bs *Store, batch *fetchBatchJob, published func([]string)) {
		defer bs.fetchers().acquirePriority(batch.prio, nil)()
		close(fetchStarted)
		<-releaseFetch
		bs.refresh()
		bs.publish(map[string]*Object{
			cachedOut: {Tree: &Node{Kind: 'd'}, Hash: strings.Repeat("0", 64), Drv: cachedDep},
		})
		fetchFinished.Store(true)
	}

	file := s.State + "/cfb-result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	done := make(chan struct{})
	go func() {
		defer close(done)
		plan.execute(func(j Job) Extent {
			if j.Drv == afterCache && !fetchFinished.Load() {
				afterCacheStartedEarly.Store(true)
			}
			ext := result(t, s, file)
			if j.Drv == localMid {
				close(localMidDone)
			}
			return ext
		})
	}()

	// Wait for fetch to be in-flight and verify localLeaf -> localMid finish
	// while the fetch is still blocked!
	<-fetchStarted
	select {
	case <-localMidDone:
	case <-time.After(5 * time.Second):
		t.Fatal("independent local builds did not run concurrently with active fetch")
	}
	close(releaseFetch)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("build did not complete after fetch finished")
	}
	if afterCacheStartedEarly.Load() {
		t.Fatal("dependent build started before its cached dependency finished fetching")
	}
	s.refresh()
	for _, p := range []string{testPath("a", "cfb"), testPath("b", "cfb"), cachedOut, testPath("d", "cfb"), testPath("f", "cfb")} {
		if s.Objects[p] == nil {
			t.Fatalf("missing output %s", p)
		}
	}
}
