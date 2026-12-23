package pasivnix

import (
	"fmt"
	"os"
	"slices"
	"sort"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Arena ranges are half-open. All arithmetic on peer supplied pins is
// checked before normalization. Coalescing across files is intentional.
func ranges(xs []Extent) []Extent {
	sort.Slice(xs, func(i, j int) bool { return xs[i].Offset < xs[j].Offset })
	out := xs[:0]
	for _, x := range xs {
		if x.Length == 0 {
			continue
		}
		if n := len(out); n > 0 {
			p := &out[n-1]
			if p.Offset+p.Length >= x.Offset {
				p.Length = max(p.Length, x.Offset+x.Length-p.Offset)
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

func subtract(xs, exclude []Extent) (out []Extent) {
	for _, x := range xs {
		a, b := x.Offset, x.Offset+x.Length
		for len(exclude) > 0 && exclude[0].Offset+exclude[0].Length <= a {
			exclude = exclude[1:]
		}
		for _, e := range exclude {
			if e.Offset >= b {
				break
			}
			if e.Offset > a {
				out = append(out, Extent{a, e.Offset - a})
			}
			a = max(a, e.Offset+e.Length)
			if a >= b {
				break
			}
		}
		if a < b {
			out = append(out, Extent{a, b - a})
		}
	}
	return
}

type Trees map[string]*Node

func (t Trees) blocks() []Extent {
	var xs []Extent
	var visit func(*Node)
	visit = func(n *Node) {
		if (n.Kind == 'f' || n.Kind == 'x') && n.Size > 0 {
			xs = append(xs, Extent{n.Offset, align(n.Size)})
		}
		for _, child := range n.Children {
			visit(child)
		}
	}
	for _, n := range t {
		visit(n)
	}
	return ranges(xs)
}
func (l Layer) metadata() []Extent {
	var xs []Extent
	for _, e := range []Extent{l.Meta, l.DB, l.Index} {
		if e.Length > 0 {
			xs = append(xs, Extent{e.Offset, align(e.Length)})
		}
	}
	return xs
}

func (s *Store) layer(objects map[string]*Object, end int64) Layer {
	l := Layer{Meta: s.append(image(objects, end)), Data: end}
	if len(objects) > 0 {
		l.DB = s.append(registration(objects))
	}
	// Clients use the index to reconstruct retained paths at collection.
	trees := Trees{}
	for p, o := range objects {
		trees[p] = o.Tree
	}
	l.Index = s.append(must(cbor.Marshal(trees)))
	return l
}

// After the first report of a round, the allocator and retirement
// ledger always change in one durable transaction.
type Pool struct {
	Round         int
	Retired, Free []Extent
	Reports       map[string][]Extent
}

func (s *Store) pool() Pool {
	var p Pool
	load(s.State+"/pool", &p)
	if p.Round != s.Round {
		require(p.Round < s.Round, "GC journal ahead of catalog")
		p.Round = s.Round
		p.Reports = map[string][]Extent{}
		p.Retired = s.Retired
	}
	return p
}
func (s *Store) checkClient(id string, round, gen int) {
	require(id != "" && slices.Contains(s.Clients, id), "unknown GC client")
	require(round > 0 && round == s.Round && gen >= round && gen <= s.Generation, "stale GC report")
}

func (s *Store) report(id string, round, gen int, pins []Extent) {
	s.checkClient(id, round, gen)
	s.validatePins(pins)
	s.acceptPins(id, pins)
}
func (s *Store) validatePins(pins []Extent) {
	for _, e := range pins {
		require(e.Offset >= 2*block && e.Length > 0 && e.Offset%block == 0 && e.Length%block == 0 && e.Offset <= s.capacity-e.Length, "invalid pin")
	}
}
func (s *Store) acceptPins(id string, pins []Extent) {
	defer lock(s.State + "/allocation.lock")()
	p := s.pool()
	// Local snapshots include live metadata and blocks already recycled.
	// Only still-retired ranges belong to this round's monotone report.
	pins = subtract(p.Retired, subtract(p.Retired, ranges(pins)))
	if prev, ok := p.Reports[id]; ok {
		require(len(subtract(pins, prev)) == 0, "cannot acquire new retired blocks")
	}
	if id != "" {
		p.Reports[id] = pins
	}
	clients := s.Clients
	if s.dynamic() {
		// Enrollment can commit after the RPC captured its catalog snapshot.
		// Read just the current membership under the same allocation lock.
		var current struct {
			Dynamic bool
			Round   int
			Members []string
		}
		require(load(s.State+"/catalog", &current) && current.Dynamic && current.Round == s.Round, "invalid membership catalog")
		clients = current.Members
	}
	var held []Extent
	for _, client := range clients {
		xs, ok := p.Reports[client]
		if !ok {
			save(s.State+"/pool", p)
			return
		}
		held = append(held, xs...)
	}
	available := subtract(p.Retired, ranges(held))
	p.Retired = subtract(p.Retired, available)
	p.Free = ranges(append(p.Free, available...))
	save(s.State+"/pool", p)
}

// Manual and automatic collections take the exclusive lease. All RPCs hold
// shared leases, including the complete lifetime of a builder and its clone.
func (s *Store) collect(roots []string) {
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	s.collectLocked(append(roots, s.reportedRoots()...))
}
func (s *Store) collectLocked(roots []string) {
	require(s.managed() && s.Merged.Index.Length > 0, "GC requires a managed store")
	require(len(must(os.ReadDir(s.State+"/builders"))) == 0, "unresolved builder lease")
	live := s.closure(roots)
	if s.Evicted == nil {
		s.Evicted = map[string]Tombstone{}
	}
	kept := Trees{}
	dead := 0
	for path, o := range s.Objects {
		if live[path] {
			kept[path] = o.Tree
			continue
		}
		s.Evicted[path] = Tombstone{o.Hash, o.Source}
		delete(s.Objects, path)
		dead++
	}
	var end int64
	require(load(s.State+"/tail", &end), "missing allocation journal")
	merged := s.layer(s.Objects, end)
	if dead > 0 {
		s.Database = nil
	}
	s.nextGeneration(nil)
	// All writers are fenced, including uncertain remote clones. Subtract
	// live files, new metadata and already-free space from the allocated
	// prefix. This also retires partial imports, unused slab tails and old
	// indexes. Even previously pinned extents wait for fresh reports.
	require(load(s.State+"/tail", &end), "missing allocation journal")
	used := append(kept.blocks(), merged.metadata()...)
	for _, r := range s.releases() {
		if r.Meta.Length > 0 {
			used = append(used, r.Meta)
		}
	}
	used = append(used, s.legacyFetcherPins()...)
	used = append(used, s.arenaMetadata())
	used = append(used, s.Database.extent())
	used = append(used, s.pool().Free...)
	s.Retired = subtract([]Extent{{2 * block, end - 2*block}}, ranges(used))
	s.Deltas = nil
	s.Merged = merged
	s.Round = s.Generation
	check(s.f.Sync())
	save(s.State+"/catalog", s.Catalog)
	s.announce()
	s.releaseStopped()
	fmt.Printf("generation %d: retired %d paths, kept %d; awaiting client pins\n", s.Generation, dead, len(live))
}

func shared(path string) func() {
	f := must(os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600))
	check(unix.Flock(int(f.Fd()), unix.LOCK_SH))
	return func() { f.Close() }
}
