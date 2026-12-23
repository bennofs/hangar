package pasivnix

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFetcherPublication(t *testing.T) {
	s := fixture(t)
	isolateNix(t, t.TempDir())
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	check(os.Mkdir(s.State+"/reports", 0700))
	s.peer = "a"
	s.FetcherCache = true
	online := func() string {
		var out bytes.Buffer
		s.serve(strings.NewReader(`{"Op":"online","Boot":"test","FetcherPath":"untrusted"}`+"\n"), &out)
		return receive(bufio.NewReader(&out), nil).Result.FetcherPath
	}
	if online() != "" {
		t.Fatal("client supplied a cache")
	}
	image := s.State + "/" + fetcherName
	publish := func(data []byte) {
		check(os.WriteFile(image, data, 0600))
		s.publishSources(image, sourceList{})
	}
	data := bytes.Repeat([]byte{1}, block)
	publish(data)
	first := online()
	if first != run(nil, "nix-store", "--store", s.State+"/nix", "--print-fixed-path", "--recursive", "sha256", s.Objects[first].Hash, fetcherName) {
		t.Fatal("incorrect Nix source path")
	}
	if got := s.Objects[first].Tree; got.Kind != 'f' || !bytes.Equal(readAt(s.f, got.Offset, got.Size), data) {
		t.Fatal("wrong image")
	}
	rejected(t, func() { publish(nil) })
	if online() != first {
		t.Fatal("failed refresh lost image")
	}
	publish(data)
	if s.Generation != 1 {
		t.Fatal("duplicate generation")
	}
	data[0]++
	publish(data)
	second := online()
	if second == first || len(s.reportedRoots()) != 1 || s.reportedRoots()[0] != second {
		t.Fatal("incorrect image rotation")
	}
	s.collect(nil)
	if s.Objects[first] != nil || s.Objects[second] == nil {
		t.Fatal("wrong image collected")
	}
}

func TestLegacyFetcherPins(t *testing.T) {
	s := fixture(t)
	s.EnrollmentAddress = ":9601"
	vm := strings.Repeat("b", 24)
	s.peer = "trusted-wireguard-key"
	s.Peers = []member{{VM: vm, Key: s.peer}}
	var stopped atomic.Bool
	testClientWeir(t, s, func(req map[string]string) string {
		if req["action"] != "state" || req["vm"] != vm {
			t.Error(req)
		}
		if stopped.Load() {
			return "stopped"
		}
		return "active"
	})
	e := Extent{2 * block, block}
	save(s.State+"/fetcher-slots", map[string]any{"Active": e, "Readers": map[int64][]string{e.Offset: {vm}}})
	save(s.State+"/fetcher", fetcherManifest{Image: "new"})
	if got := s.legacyFetcherPins(); len(got) != 1 || got[0] != e {
		t.Fatal("lost pre-upgrade reader")
	}
	stopped.Store(true)
	if len(s.legacyFetcherPins()) != 0 {
		t.Fatal("retained stopped reader")
	}
	if _, err := os.Stat(s.State + "/fetcher-slots"); !os.IsNotExist(err) {
		t.Fatal("legacy leases remain")
	}
}

func TestPrivateDatabaseSeed(t *testing.T) {
	s := fixture(t)
	isolateNix(t, t.TempDir())
	bootstrap := []byte(prefix + strings.Repeat("a", 32) + "-bootstrap\n" + strings.Repeat("0", 64) + "\n1\n\n0\n")
	s.Generation = 4
	s.announce()
	s.publishDatabase(bootstrap)
	seed := s.databaseSeed()
	if seed.Generation != 4 || seed.Data.Length == 0 {
		t.Fatal("no database snapshot")
	}
	state := t.TempDir()
	db := state + "/nix-state/db"
	check(os.MkdirAll(db, 0755))
	check(os.WriteFile(db+"/schema", []byte(seed.Schema), 0644))
	check(os.WriteFile(db+"/db.sqlite-wal", []byte("stale"), 0600))
	rejected(t, func() { seed.install(s.f, state, []byte("incompatible")) })
	seed.install(s.f, state, bootstrap)
	if _, err := os.Stat(db + "/db.sqlite-wal"); !os.IsNotExist(err) {
		t.Fatal("old WAL survived")
	}
	if !bytes.HasPrefix(must(os.ReadFile(db+"/db.sqlite")), []byte("SQLite format 3")) {
		t.Fatal("not SQLite")
	}
	graph := new(stagedBuild)
	private := graph.database(s)
	if private == nil || private.Data.Offset == seed.Data.Offset {
		t.Fatal("builder snapshot was not isolated")
	}
	put(s.f, seed.Data.Offset, []byte("torn"))
	if graph.database(s) != private {
		t.Fatal("builder snapshot changed during the graph")
	}
	private.install(s.f, state, bootstrap)
	rejected(t, func() { seed.install(s.f, state, bootstrap) })
	if !bytes.HasPrefix(must(os.ReadFile(db+"/db.sqlite")), []byte("SQLite format 3")) {
		t.Fatal("invalid seed replaced private database")
	}
}
