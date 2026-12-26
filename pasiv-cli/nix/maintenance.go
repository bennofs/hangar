package pasivnix

import (
	"fmt"
	"os"
	"sort"
	"time"
)

func safe(task func()) {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, "pasiv-nix:", err)
		}
	}()
	task()
}

func (c Config) thresholds() (int64, int64) {
	high, low := c.GCHigh, c.GCLow
	if high == 0 {
		high = 85
	}
	if low == 0 {
		low = 70
	}
	require(low > 0 && low < high && high < 100, "expected 0 < GCLow < GCHigh < 100")
	return int64(high), int64(low)
}

func (s *Store) touch(paths []string) {
	if len(paths) == 0 {
		return
	}
	tx := must(s.catalog.db.Begin())
	defer tx.Rollback()
	stmt := must(tx.Prepare("INSERT OR REPLACE INTO access VALUES(?,?)"))
	defer stmt.Close()
	now := time.Now().UnixNano()
	for _, p := range paths {
		if s.Objects[p] != nil {
			must(stmt.Exec(p, now))
		}
	}
	check(tx.Commit())
}

func (s *Store) reportedRoots() []string {
	var roots []string
	if s.FetcherCache {
		manifest := s.fetcher()
		if s.Objects[manifest.Image] != nil {
			roots = append(roots, manifest.Image)
		}
		sources := manifest.Sources
		for _, item := range append(sources.LRU, sources.Latest) {
			if s.Objects[item.Path] != nil {
				roots = append(roots, item.Path)
			}
		}
	}
	for _, release := range []Release{s.Current, s.Previous} {
		if release.ID != "" {
			roots = append(roots, release.ID)
		}
	}
	for _, r := range s.releases() {
		if r.Runtime != "" {
			roots = append(roots, r.Runtime)
		}
		if r.Image != "" {
			roots = append(roots, r.Image)
		}
	}
	for _, id := range s.Clients {
		var r clientReport
		if s.catalog.load(s.reportPath(id), &r) {
			for _, p := range r.Roots {
				if s.Objects[p] != nil {
					roots = append(roots, p)
				}
			}
		}
	}
	return roots
}

// Run only under the exclusive GC lease. The next boot must check in
// under the shared lease before it can read any newly published paths.
func (s *Store) releaseStopped() {
	if s.Round == 0 || !s.dynamic() {
		return
	}
	for _, p := range s.Peers {
		if r, ok := s.stoppedReport(p); ok {
			safe(func() { s.report(p.Incarnation, s.Round, s.Generation, r.Private) })
		}
	}
	// Reconsider reports after removals, even when no members remain.
	s.acceptPins("", nil)
}

// Published paths never share blocks.
func (o *Object) stored() int64 { return o.Meta.Length + bytesIn(Trees{"": o.Tree}.blocks()) }

func bytesIn(xs []Extent) int64 {
	var total int64
	for _, e := range xs {
		total += e.Length
	}
	return total
}

// Keep the most recently used reference closures within the low watermark.
// A root and all its references always win over the budget.
func (s *Store) lru(roots []string, budget int64) []string {
	times := map[string]int64{}
	rows := must(s.catalog.db.Query("SELECT path,touched FROM access"))
	defer rows.Close()
	for rows.Next() {
		var p string
		var t int64
		check(rows.Scan(&p, &t))
		times[p] = t
	}
	check(rows.Err())
	var paths []string
	for p, o := range s.Objects {
		paths = append(paths, p)
		times[p] = max(times[p], o.Created)
	}
	sort.Slice(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		if times[a] != times[b] {
			return times[a] > times[b]
		}
		if s.Objects[a].Published != s.Objects[b].Published {
			return s.Objects[a].Published > s.Objects[b].Published
		}
		return a < b
	})
	live := s.closure(roots)
	size := func(p string) int64 { return s.Objects[p].stored() }
	for p := range live {
		budget -= size(p)
	}
	for _, p := range paths {
		if budget <= 0 {
			break
		}
		if live[p] {
			continue
		}
		var extra int64
		pending := map[string]bool{}
		queue := []string{p}
		for len(queue) > 0 && extra <= budget {
			q := queue[0]
			queue = queue[1:]
			if live[q] || pending[q] {
				continue
			}
			pending[q] = true
			extra += size(q)
			queue = append(queue, s.Objects[q].Refs...)
		}
		if extra > budget {
			continue
		}
		budget -= extra
		for q := range pending {
			live[q] = true
		}
	}
	var keep []string
	for p := range live {
		keep = append(keep, p)
	}
	return keep
}

func (s *Store) gcCapacity() int64 {
	var size int64
	if !s.catalog.load("store-size", &size) {
		return s.capacity
	}
	require(size > 0 && size <= s.capacity, "invalid stored GC capacity")
	return size
}

func (s *Store) autoCollect() {
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	s.releaseStopped()
	if s.Generation == 0 {
		return
	}
	if s.Proposal != 0 {
		s.advanceCollection(nil)
		return
	}
	var last Proposal
	if s.catalog.load("proposal", &last) && time.Since(time.Unix(last.Futile, 0)) < futileDelay {
		return
	}
	pool := s.pool()
	if s.Round > 0 {
		for _, id := range s.Clients {
			if _, ok := pool.Reports[id]; !ok {
				return
			}
		}
	}
	var end int64
	require(s.catalog.load("tail", &end), "missing allocation journal")
	high, low := s.thresholds()
	capacity := s.gcCapacity()
	used := end - bytesIn(pool.Free)
	if used*100 < capacity*high {
		return
	}
	meta := bytesIn(s.root().extents()) + bytesIn(s.legacyFetcherPins()) + s.Database.extent().Length
	budget := capacity*low/100 - 2*block - meta - bytesIn(pool.Retired)
	keep := s.lru(s.reportedRoots(), budget)
	if len(keep) == len(s.Objects) {
		var live int64
		for _, o := range s.Objects {
			live += o.stored()
		}
		// Avoid endless rounds when the irreducible live set exceeds high.
		if used <= 2*block+meta+bytesIn(pool.Retired)+live {
			return
		}
	}
	s.advanceCollection(keep)
}

func (c Config) maintenance() {
	for {
		safe(func() {
			s := openStore(c)
			defer s.f.Close()
			for _, p := range s.Peers {
				safe(func() {
					if c.clientVM("state", p.VM).State == "deleted" {
						s.deleteMember(p.VM, true)
					}
				})
			}
			if s.dynamic() {
				safe(s.reapBoots)
			}
			s.autoCollect()
		})
		select {
		case <-c.wake:
		case <-time.After(30 * time.Second):
		}
	}
}
