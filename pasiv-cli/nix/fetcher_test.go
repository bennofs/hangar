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
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	check(os.Mkdir(s.State+"/reports", 0700))
	s.FetcherCache = true
	s.peer = "a"
	online := func() *fetcherImage {
		var out bytes.Buffer
		s.serve(strings.NewReader(`{"Op":"online","Boot":"test","Fetcher":{"Data":{"Length":4096}}}`+"\n"), &out)
		return receive(bufio.NewReader(&out), nil).Result.Fetcher
	}
	if online() != nil {
		t.Fatal("client supplied a cache")
	}
	image := bytes.Repeat([]byte{1}, block)
	s.publishFetcher(image)
	first := *online()
	dst := s.State + "/copy"
	s.copyFetcher(first, dst)
	if !bytes.Equal(must(os.ReadFile(dst)), image) {
		t.Fatal("wrong image")
	}
	rejected(t, func() { s.publishFetcher(nil) })
	if *online() != first {
		t.Fatal("failed refresh lost current image")
	}
	image[0]++
	s.publishFetcher(image)
	second := *online()
	if first.Data == second.Data {
		t.Fatal("overwrote current slot")
	}
	s.copyFetcher(first, dst)
	s.publish(map[string]*Object{prefix + strings.Repeat("a", 32) + "-file": {Tree: &Node{Kind: 'f', Offset: s.reserve(block), Size: 12}}})
	s.collect(nil)
	slots := s.fetcherSlots()
	held := []Extent{slots.Active, slots.Spare}
	if bytesIn(subtract(held, s.Retired)) != bytesIn(held) {
		t.Fatal("GC retired cache slots")
	}
	image[0]++
	s.publishFetcher(image)
	third := *online()
	if third.Data != first.Data {
		t.Fatal("did not reuse spare slot")
	}
	rejected(t, func() { s.copyFetcher(first, dst) })
	s.copyFetcher(third, dst)
	if !bytes.Equal(must(os.ReadFile(dst)), image) {
		t.Fatal("wrong refreshed image")
	}
}

func TestDirectFetcherPinsAcrossRotation(t *testing.T) {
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
	publish := func(b byte) { s.publishFetcher(bytes.Repeat([]byte{b}, block)) }
	publish(1)
	first := s.offerFetcher(true)
	if first == nil || !first.Direct || s.offerFetcher(false).Direct {
		t.Fatal("missing or unsolicited lease")
	}
	s.offerFetcher(true)
	if len(s.fetcherSlots().Readers[first.Data.Offset]) != 1 {
		t.Fatal("duplicate lease")
	}
	publish(2)
	publish(3)
	if got := readAt(s.f, first.Data.Offset, 1)[0]; got != 1 {
		t.Fatal("active image overwritten")
	}
	if len(s.fetcherSlots().Extra) != 1 {
		t.Fatal("lost pinned image")
	}
	stopped.Store(true)
	publish(4)
	if len(s.fetcherSlots().Extra) != 0 || len(s.fetcherSlots().Readers) != 0 {
		t.Fatal("stopped reader retained")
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
	put(s.f, seed.Data.Offset, []byte("torn"))
	rejected(t, func() { seed.install(s.f, state, bootstrap) })
	if !bytes.HasPrefix(must(os.ReadFile(db+"/db.sqlite")), []byte("SQLite format 3")) {
		t.Fatal("invalid seed replaced private database")
	}
}
