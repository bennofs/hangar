package pasivnix

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Collect as if no client used any of the proposed paths.
func collectAll(s *Store, roots ...string) {
	s.collect(roots)
	if s.Proposal != 0 {
		for _, c := range s.Clients {
			s.answer(c, s.Proposal, nil)
		}
		s.collect(nil)
	}
	require(s.Proposal == 0, "unfinished collection")
}

func TestProposal(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a", "b"}
	check(os.Mkdir(s.State+"/builders", 0700))
	used, dep, late, base, dead := testPath("a", "used"), testPath("b", "dep"), testPath("c", "late"), testPath("d", "base"), testPath("f", "dead")
	s.publish(map[string]*Object{used: testObject(s, dep), dep: testObject(s), late: testObject(s), base: testObject(s), dead: testObject(s)})
	all := publishedPaths(s)
	s.collect(nil)
	id := s.Proposal
	if id == 0 || s.manifest().Proposal != id || s.Round != 0 || len(s.proposal().Paths) != len(all) {
		t.Fatal("not proposed")
	}
	rejected(t, func() { s.answer("x", id, nil) })
	rejected(t, func() { s.answer("a", id-1, nil) })
	rejected(t, func() { s.answer("a", id, []string{testPath("g", "other")}) })
	s.answer("a", id, []string{used})
	s.collect(nil)
	if s.Proposal != id || !maps.Equal(publishedPaths(s), all) {
		t.Fatal("evicted paths before all clients answered")
	}
	// A client that boots again has to be asked again.
	s.answer("b", id, nil)
	s.withdrawAnswer("a")
	s.collect(nil)
	if s.Proposal != id {
		t.Fatal("used a withdrawn answer")
	}
	// Requests and new references keep proposed paths too.
	s.keepProposed([]string{late, testPath("g", "other")})
	fresh := testPath("h", "fresh")
	s.publish(map[string]*Object{fresh: testObject(s, base)})
	if s.Proposal != id {
		t.Fatal("publication dropped the proposal")
	}
	restarted := openStore(s.Config)
	defer restarted.f.Close()
	restarted.answer("a", id, nil)
	restarted.collect(nil)
	want := all
	delete(want, dead)
	got := publishedPaths(s)
	if got[fresh] == 0 || restarted.Round == 0 || restarted.Proposal != 0 {
		t.Fatal("not decided")
	}
	delete(got, fresh)
	if !maps.Equal(got, want) {
		t.Fatal("wrong or moved survivors", got)
	}
	// Answers that evict nothing must not repeat the round every 30 seconds.
	restarted.collect([]string{fresh, late})
	restarted.answer("a", restarted.Proposal, []string{used})
	restarted.answer("b", restarted.Proposal, nil)
	restarted.collect(nil)
	var last Proposal
	if !restarted.catalog.load("proposal", &last) || last.Futile == 0 {
		t.Fatal("missing delay")
	}
}

func TestGC(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a", "b"}
	check(os.Mkdir(s.State+"/builders", 0700))
	name := func(c string) string { return prefix + strings.Repeat(c, 32) + "-file" }
	a, b, c := name("a"), name("b"), name("c")
	makeObject := func() *Object {
		return &Object{Tree: &Node{Kind: 'f', Offset: s.reserve(block), Size: 12}}
	}
	left, right, live := makeObject(), makeObject(), makeObject()
	live.Refs = []string{b}
	s.publish(map[string]*Object{a: left, b: right, c: live})
	old, root := left.Meta, s.Root
	check(os.WriteFile(s.State+"/builders/unknown", nil, 0600))
	rejected(t, func() { s.collect([]string{c}) })
	check(os.Remove(s.State + "/builders/unknown"))
	collectAll(s, c)
	round := s.Round
	if s.Objects[a] != nil || s.Objects[b] == nil || s.manifest().Round != round || round != s.Generation {
		t.Fatal("incorrect cut")
	}
	pin := Extent{left.Tree.Offset, block}
	s.report("a", round, round, []Extent{pin})
	if len(s.pool().Free) > 0 {
		t.Fatal("missing peer")
	}
	rejected(t, func() { s.report("b", 1, 1, nil) })
	rejected(t, func() { s.report("b", round, round, []Extent{{0, block}}) })
	rejected(t, func() { s.report("x", round, round, nil) })
	s.report("b", round, round, nil)
	// Metadata is reclaimed per path. Survivors keep theirs, but the
	// root directory moved.
	free := s.pool().Free
	for _, e := range []Extent{old, {root.Offset, block}} {
		if len(subtract([]Extent{e}, free)) != 0 {
			t.Fatal("unused metadata not returned to allocator")
		}
	}
	for _, e := range append(s.root().extents(), right.Meta, live.Meta) {
		if !slices.Equal(subtract([]Extent{e}, free), []Extent{e}) {
			t.Fatal("live metadata returned to allocator")
		}
	}
	if !slices.Equal(s.pool().Retired, []Extent{pin}) {
		t.Fatal("unexpected retirement ledger")
	}
	if got := s.reserve(block); got != old.Offset {
		t.Fatalf("expected old metadata, got %d", got)
	}
	s.report("a", round, round, nil)
	s.report("a", round, round, []Extent{pin}) // already released, ignored
	if s.reserve(block) != pin.Offset {
		t.Fatal("no extent reuse")
	}
	s.report("a", round, round, nil)
	if s.reserve(block) == pin.Offset {
		t.Fatal("double free")
	}
	collectAll(s)
	s.report("a", s.Round, s.Round, nil)
	collectAll(s)
	s.report("a", s.Round, s.Round, nil)
	s.report("b", s.Round, s.Round, nil)
	if s.reserve(block) != pin.Offset || s.reserve(block) != right.Tree.Offset {
		t.Fatal("lost prior retirement")
	}
}

func TestSubtract(t *testing.T) {
	xs := []Extent{{4, 10}, {20, 10}}
	keep := []Extent{{2, 3}, {7, 2}, {10, 11}, {25, 7}}
	if !slices.Equal(subtract(xs, keep), []Extent{{5, 2}, {9, 1}, {21, 4}}) {
		t.Fatal("split failed")
	}
}

// Compare the actual allocation journal against a page-by-page model. The
// three clients can overlap pins, report out of order and release subsets.
func FuzzPinReports(f *testing.F) {
	f.Add([]byte{0, 0, 255, 1, 1, 3, 2, 2, 7, 0, 1, 1, 1, 0, 0, 2, 0, 0})
	f.Add([]byte{2, 0, 0, 0, 5, 0, 1, 4, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 3 || len(data) > 96 {
			return
		}
		s := fixture(t)
		s.Clients = []string{"a", "b", "c"}
		s.Round, s.Generation = 1, 1
		const pages = 16
		s.Retired = []Extent{{2 * block, pages * block}}
		var seen [3]bool
		var pinned [3][pages]bool
		for step := 0; step+2 < len(data); step += 3 {
			id := int(data[step] % 3)
			mask := uint16(data[step+1]) | uint16(data[step+2])<<8
			var pins []Extent
			for page := range pages {
				keep := mask&(1<<page) != 0 && (!seen[id] || pinned[id][page])
				pinned[id][page] = keep
				if keep {
					pins = append(pins, Extent{int64(page+2) * block, block})
				}
			}
			seen[id] = true
			s.report(s.Clients[id], 1, 1, pins)
			pool := s.pool()
			var got [pages]int
			for kind, ranges := range [][]Extent{pool.Free, pool.Retired} {
				for _, x := range ranges {
					if x.Offset%block != 0 || x.Length%block != 0 || x.Length <= 0 {
						t.Fatalf("invalid extent %v", x)
					}
					for p := x.Offset; p < x.Offset+x.Length; p += block {
						page := p/block - 2
						if page < 0 || page >= pages || got[page] != 0 {
							t.Fatalf("overlapping or unknown page %d", page)
						}
						got[page] = kind + 1
					}
				}
			}
			for page := range pages {
				want := 1
				for i, reported := range seen {
					if !reported || pinned[i][page] {
						want = 2
					}
				}
				if got[page] != want {
					t.Fatalf("step %d, page %d: got %d want %d", step/3, page, got[page], want)
				}
			}
		}
	})
}

func TestPinSnapshotRecovery(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a", "b"}
	s.Round, s.Generation = 2, 3
	s.Members = s.Clients
	s.Retired = []Extent{{3 * block, 2 * block}, {6 * block, block}}
	s.commitCatalog(nil, false)
	s.report("a", 2, 3, []Extent{{2 * block, 2 * block}, {5 * block, 4 * block}})
	s.report("b", 2, 3, []Extent{{4 * block, block}})
	restarted := openStore(s.Config)
	defer restarted.f.Close()
	rejected(t, func() { restarted.report("a", 2, 3, []Extent{{3 * block, 2 * block}}) })
	restarted.report("a", 2, 3, []Extent{{5 * block, 4 * block}})
	restarted.report("a", 2, 3, []Extent{{2 * block, 2 * block}, {5 * block, 4 * block}})
	if !slices.Equal(s.pool().Reports["a"], []Extent{{6 * block, block}}) {
		t.Fatal("live or recycled blocks entered report")
	}
}

func TestScanPins(t *testing.T) {
	var first int
	got := scanPins([]Extent{{3 * block, block}}, func(buf []Extent) (uint32, unix.Errno) {
		if first == 0 {
			first = len(buf)
			buf[0] = Extent{8 * block, block}
			return 0, unix.ENOSPC
		}
		if len(buf) != 2*first {
			t.Fatal("expected doubled capacity")
		}
		buf[0], buf[1] = Extent{4 * block, block}, Extent{2 * block, block}
		return 2, 0
	})
	if !slices.Equal(got, []Extent{{2 * block, 3 * block}}) {
		t.Fatalf("combined pins %v", got)
	}
	rejected(t, func() { scanPins(nil, func([]Extent) (uint32, unix.Errno) { return 0, unix.EIO }) })
	rejected(t, func() { scanPins(nil, func(b []Extent) (uint32, unix.Errno) { return uint32(len(b) + 1), 0 }) })
	rejected(t, func() { scanPins(nil, func(b []Extent) (uint32, unix.Errno) { return 1, 0 }) })
}
