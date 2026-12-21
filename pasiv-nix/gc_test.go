package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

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
	old := s.Merged
	check(os.WriteFile(s.State+"/builders/unknown", nil, 0600))
	rejected(t, func() { s.collect([]string{c}) })
	check(os.Remove(s.State + "/builders/unknown"))
	s.collect([]string{c})
	if s.Objects[a] != nil || s.Objects[b] == nil || !s.view(1).Reset || s.latest(1).Round != 2 {
		t.Fatal("incorrect cut")
	}
	pin := Extent{left.Tree.Offset, block}
	s.report("a", 2, 2, []Extent{pin})
	if len(s.pool().Free) > 0 {
		t.Fatal("missing peer")
	}
	rejected(t, func() { s.report("b", 1, 1, nil) })
	rejected(t, func() { s.report("b", 2, 2, []Extent{{0, block}}) })
	rejected(t, func() { s.report("x", 2, 2, nil) })
	s.report("b", 2, 2, nil)
	if !slices.Equal(s.pool().Retired, []Extent{pin}) {
		t.Fatal("unexpected retirement ledger")
	}
	if got := s.reserve(block); got != old.Meta.Offset {
		t.Fatalf("expected old metadata, got %d", got)
	}
	s.report("a", 2, 2, nil)
	rejected(t, func() { s.report("a", 2, 2, []Extent{pin}) })
	if s.reserve(block) != pin.Offset {
		t.Fatal("no extent reuse")
	}
	s.report("a", 2, 2, nil)
	if s.reserve(block) == pin.Offset {
		t.Fatal("double free")
	}
	s.collect(nil)
	s.report("a", 3, 3, nil)
	s.collect(nil)
	s.report("a", 4, 4, nil)
	s.report("b", 4, 4, nil)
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

func TestRetiredCandidates(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a", "b"}
	s.Round, s.Generation = 2, 3
	s.Retired = []Extent{{2 * block, 5 * block}}
	rejected(t, func() { s.candidates("x", 2, 3) })
	rejected(t, func() { s.candidates("a", 1, 3) })
	if !slices.Equal(s.candidates("a", 2, 3), s.Retired) {
		t.Fatal("missing initial candidates")
	}
	held := []Extent{{3 * block, block}}
	s.report("a", 2, 3, held)
	if !slices.Equal(s.candidates("a", 2, 3), held) || !slices.Equal(s.candidates("b", 2, 3), s.Retired) {
		t.Fatal("recovery must honor each client's last accepted report")
	}
	s.report("a", 2, 3, nil)
	if len(s.candidates("a", 2, 3)) != 0 {
		t.Fatal("reacquired released pages")
	}
}

func TestScanPins(t *testing.T) {
	candidates := []Extent{{2 * block, 4100 * block}}
	var queried []Extent
	got := scanPins(candidates, nil, func(q *daxQuery) {
		queried = append(queried, Extent{int64(q.Offset), int64(q.Count) * block})
		if len(queried) == 1 {
			q.Busy[0] = 1 | 1<<63
			q.Busy[1] = 1
			q.Busy[63] = 1 << 63
		} else {
			q.Busy[0] = 7
		}
	})
	if !slices.Equal(queried, []Extent{{2 * block, 4096 * block}, {4098 * block, 4 * block}}) {
		t.Fatalf("queries %v", queried)
	}
	if !slices.Equal(got, []Extent{{2 * block, block}, {65 * block, 2 * block}, {4097 * block, 4 * block}}) {
		t.Fatalf("pins %v", got)
	}
	// Recheck every remaining pin. Nothing else can be acquired this round.
	queried = nil
	next := scanPins(got, nil, func(q *daxQuery) {
		queried = append(queried, Extent{int64(q.Offset), int64(q.Count) * block})
		if q.Offset == 2*block {
			q.Busy[0] = 1
		}
	})
	if !slices.Equal(queried, got) || !slices.Equal(next, []Extent{{2 * block, block}}) {
		t.Fatalf("recheck %v -> %v", queried, next)
	}
	rejected(t, func() { scanPins(got, nil, func(q *daxQuery) { panic("query failed") }) })
}

func TestScanPublishedPins(t *testing.T) {
	candidates := []Extent{{3 * block, 5 * block}}
	held := []Extent{{2 * block, 2 * block}, {6 * block, 3 * block}}
	got := scanPins(candidates, held, func(q *daxQuery) {
		if q.Offset != 4*block || q.Count != 2 {
			t.Fatalf("unexpected scan %d + %d pages", q.Offset, q.Count)
		}
		q.Busy[0] = 2
	})
	if !slices.Equal(got, []Extent{{3 * block, block}, {5 * block, 3 * block}}) {
		t.Fatalf("combined pins %v", got)
	}
	if next := scanPins(got, []Extent{{2 * block, 10 * block}}, func(*daxQuery) { t.Fatal("queried held range") }); !slices.Equal(next, got) {
		t.Fatalf("reacquired released blocks %v", next)
	}
}
