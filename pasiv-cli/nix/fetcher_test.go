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
		s.serve(strings.NewReader(`{"Format":2,"Op":"online","Boot":"test","FetcherPath":"untrusted"}`+"\n"), &out)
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
	s.peer = "client-incarnation"
	s.Peers = []member{{VM: vm, Incarnation: s.peer}}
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
