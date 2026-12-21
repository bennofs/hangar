package pasivnix

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func testPath(letter, name string) string { return prefix + strings.Repeat(letter, 32) + "-" + name }

func TestWorkerGraph(t *testing.T) {
	s := fixture(t)
	if cap(s.poolSlots) != 8 {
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
	s.Address = "10.77.0.1:9600"
	s.refresh()
	id := strings.Repeat("a", 24)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	m := s.allocateMember(id, key)
	if m.IP != "10.77.0.2" {
		t.Fatal(m)
	}
	s.Peers = []member{m}
	s.Members = []string{key}
	save(s.State+"/catalog", s.Catalog)
	s.refresh()
	if !slices.Equal(s.Clients, []string{key}) {
		t.Fatal("lost membership before first publication")
	}
	rejected(t, func() { s.allocateMember(id, other) })
	rejected(t, func() { s.allocateMember(strings.Repeat("b", 24), key) })
	rejected(t, func() { s.allocateMember(id, "invalid") })
	if s.allocateMember(strings.Repeat("b", 24), other).IP != "10.77.0.3" {
		t.Fatal("reused address")
	}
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
	s.Peers = []member{{VM: strings.Repeat("a", 24), Key: key}}
	s.Members = []string{key}
	save(s.State+"/catalog", s.Catalog)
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
	if keep := s.lru(s.reportedRoots(), 192*block); len(keep) != 3 || slices.Contains(keep, a) {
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
	if s.Objects[a] != nil || len(s.Objects) != 3 || len(s.pool().Free) != 0 {
		t.Fatal("unsafe collection")
	}
	s.recordClient(Request{Op: "online", Boot: "second"})
	rejected(t, func() { s.recordClient(Request{Op: "shutdown", Since: 2, Round: 2, Boot: "first"}) })
	var current clientReport
	if !load(s.reportPath(key), &current) || current.Shutdown || !slices.Contains(current.Roots, c) {
		t.Fatal("lost reboot fence or roots")
	}
	v := shutdownView{Boot: "first", Generation: 1, Names: []string{a, b}}
	save(s.State+"/shutdown", v)
	m := Mounted{Generation: 1, Boot: "first", Layers: []Layer{{}}, Private: Trees{d: objects[d].Tree}}
	// A nil file makes any attempt to read recycled PMEM metadata fail.
	got := s.bootCandidates(m, nil, true)
	if len(got) != 3 || got[a] != nil || got[d] != objects[d].Tree {
		t.Fatal("unsafe reboot candidates")
	}
}

func TestDelegatedWeirShutdown(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/reports", 0700))
	s.EnrollmentAddress = ":9601"
	s.Clients = []string{"key"}
	s.Peers = []member{{VM: strings.Repeat("b", 24), Key: "key"}}
	s.Round, s.Generation = 2, 2
	s.Retired = []Extent{{2 * block, 3 * block}}
	held := []Extent{{3 * block, block}}
	save(s.reportPath("key"), clientReport{Boot: "one", Shutdown: true, Private: held})
	var stopped atomic.Bool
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
		if req["action"] != "state" {
			t.Error(req)
		}
		state := "active"
		if stopped.Load() {
			state = "stopped"
		}
		check(cbor.NewEncoder(conn).Encode(vmReply{Owner: strings.Repeat("c", 24), State: state}))
	}))
	defer server.Close()
	s.WeirwallURL = server.URL
	s.WeirTokenFile = s.State + "/token"
	check(os.WriteFile(s.WeirTokenFile, []byte("delegated\n"), 0600))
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
