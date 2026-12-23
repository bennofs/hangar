package pasivnix

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
)

// All sessions share slots. Never hold one across dependency waits.
// A cache batch may borrow idle slots without blocking.
type workers chan struct{}

func (c Config) workerPool() workers {
	n := c.Workers
	if n == 0 {
		n = 8
	}
	require(n > 0 && n <= 1024, "invalid worker count")
	return make(workers, n)
}
func (w workers) acquire() func() {
	w <- struct{}{}
	return func() { <-w }
}
func (w workers) borrow(limit int) (int, func()) {
	n := min(1, limit)
	release := func() {
		for range n - 1 {
			<-w
		}
	}
	for n < limit {
		select {
		case w <- struct{}{}:
			n++
		default:
			return n, release
		}
	}
	return n, release
}

type eventWriter struct {
	sync.Mutex
	out io.Writer
}

func (w *eventWriter) Write(p []byte) (int, error) {
	w.Lock()
	defer w.Unlock()
	return w.out.Write(p)
}

type buildResult struct {
	cache   string
	done    chan struct{}
	paths   []string
	failure any
}
type buildGraph struct {
	staged   *stagedBuild
	planning bool
	checked  atomic.Int64
	base     Store
	launch   func(Job) Extent
	jobs     sync.Map
	wanted   sync.Map // union of selected dependency outputs across all parents
}

// Walk the same DAG as execution, stopping at present outputs and cache
// hits. Probe siblings concurrently without holding slots across waits.
func (g *buildGraph) plan(drv string, r *buildResult) {
	s := &g.base
	plan, outputs := s.derivation(drv)
	for _, p := range outputs {
		if s.Objects[p] == nil {
			r.paths = append(r.paths, p)
		}
	}
	if len(r.paths) == 0 {
		return
	}
	if len(s.TrustedCaches) > 0 && plan.allowSubstitutes() {
		func() {
			defer s.poolSlots.acquire()()
			r.cache = s.findCache(r.paths)
		}()
		if n := g.checked.Add(1); n%100 == 0 {
			status(s.events, fmt.Sprintf("Pasiv: checked %d derivations against trusted caches", n))
		}
		if r.cache != "" {
			return
		}
	}
	g.dependencies(plan)
}

func (s *Store) prepare(drv string) []string {
	g := buildGraph{base: *s, planning: true}
	if s.events != nil {
		g.base.events = &eventWriter{out: s.events}
	}
	if len(s.TrustedCaches) > 0 {
		status(s.events, "Pasiv: checking trusted caches for "+drv+" and its dependencies")
	}
	g.run(drv)
	var builds int
	var locks []string
	type batch struct{ drvs, paths []string }
	batches := map[string]batch{}
	g.jobs.Range(func(key, value any) bool {
		r := value.(*buildResult)
		if r.cache != "" {
			b := batches[r.cache]
			b.drvs = append(b.drvs, key.(string))
			// Parent edges select outputs independently. Only the root
			// requests every output. A cache miss still builds all of them.
			for _, p := range r.paths {
				if _, wanted := g.wanted.Load(p); wanted || key == drv {
					b.paths = append(b.paths, p)
				}
			}
			batches[r.cache] = b
		} else if len(r.paths) > 0 {
			builds++
			_, outputs := s.derivation(key.(string))
			locks = append(locks, outputs...)
		}
		return true
	})
	if builds > 0 && s.events != nil {
		send(s.events, frame{ExpectedBuilds: builds, Status: fmt.Sprintf("Pasiv: planning %d builds", builds)})
	}
	// A single signed closure per cache deduplicates shared references
	// and lets libnix announce path and byte totals before streaming.
	for cache, b := range batches {
		slices.Sort(b.drvs)
		slices.Sort(b.paths)
		s.substitute(cache, slices.Compact(b.paths), b.drvs)
	}
	// Bound the file descriptors held across the graph. Small requests
	// retain per-derivation publication and lock lifetimes.
	if builds < 8 || len(locks) > 512 {
		return nil
	}
	slices.Sort(locks)
	// Distinct fixed-output derivations can name the same output. Let
	// the ordinary per-output locks serialize those inside the graph.
	if len(slices.Compact(locks)) != len(locks) {
		return nil
	}
	return locks
}

// The initial catalog is immutable. Workers refresh their own snapshot
// after dependencies finish and before writing any objects.
func (s *Store) build(drv string, launch func(Job) Extent) []string {
	locks := s.prepare(drv)
	g := buildGraph{launch: launch}
	if len(locks) > 0 {
		// Global path order matches substitutions and multi-output jobs.
		// Never wait for a claim with a worker slot held.
		for _, p := range locks {
			defer s.lockOutput(p)()
		}
		s.refresh()
		g.staged = &stagedBuild{records: map[string]*Object{}}
		// run drains all siblings even on failure. Preserve successful,
		// independently verified dependencies before releasing the locks.
		defer func() {
			if len(g.staged.records) > 0 {
				s.publish(g.staged.records)
			}
		}()
	}
	g.base = *s
	if s.events != nil {
		g.base.events = &eventWriter{out: s.events}
	}
	paths := g.run(drv)
	if g.staged == nil {
		s.refresh()
	}
	return paths
}

func (g *buildGraph) run(drv string) []string {
	r := g.start(drv)
	<-r.done
	if r.failure != nil {
		panic(r.failure)
	}
	return r.paths
}
func (g *buildGraph) start(drv string) *buildResult {
	r := &buildResult{done: make(chan struct{})}
	if existing, ok := g.jobs.LoadOrStore(drv, r); ok {
		return existing.(*buildResult)
	}
	go func() {
		defer close(r.done)
		defer func() { r.failure = recover() }()
		if g.planning {
			g.plan(drv, r)
			return
		}
		s := g.base
		r.paths = s.realise(drv, g)
	}()
	return r
}
func (g *buildGraph) dependencies(plan *Plan) {
	var jobs []*buildResult
	for input, spec := range plan.Inputs.Drvs {
		dep := prefix + input
		outputs := g.base.Objects[dep].Plan.Outputs
		missing := false
		for _, name := range spec.Outputs {
			path := outputs[name].Path
			if g.base.Objects[path] == nil {
				missing = true
				if g.planning {
					g.wanted.Store(path, true)
				}
			}
		}
		if missing {
			jobs = append(jobs, g.start(dep))
		}
	}
	// Drain every sibling before the RPC drops its GC lease and volume FD.
	var failure any
	for _, j := range jobs {
		<-j.done
		if failure == nil {
			failure = j.failure
		}
	}
	if failure != nil {
		panic(failure)
	}
}

// Distinct requested outputs can share signed cache dependencies. Claim
// each batch atomically, so overlapping batches never wait on each other
// while holding a partial set of claims. Release only after publication.
type cacheClaims struct {
	mu    sync.Mutex
	paths map[string]chan struct{}
}

func (c *cacheClaims) claim(paths []string) func() {
	for {
		c.mu.Lock()
		var wait chan struct{}
		for _, p := range paths {
			if wait = c.paths[p]; wait != nil {
				break
			}
		}
		if wait == nil {
			if c.paths == nil {
				c.paths = map[string]chan struct{}{}
			}
			done := make(chan struct{})
			for _, p := range paths {
				c.paths[p] = done
			}
			c.mu.Unlock()
			return func() {
				c.mu.Lock()
				for _, p := range paths {
					delete(c.paths, p)
				}
				close(done)
				c.mu.Unlock()
			}
		}
		c.mu.Unlock()
		<-wait
	}
}

func (w workers) verify(count int, task func(int)) {
	lanes, release := w.borrow(count)
	defer release()
	failures := make(chan any, lanes)
	for i := range lanes {
		go func() {
			defer func() { failures <- recover() }()
			for j := i; j < count; j += lanes {
				task(j)
			}
		}()
	}
	var failure any
	for range lanes {
		err := <-failures
		if failure == nil {
			failure = err
		}
	}
	if failure != nil {
		panic(failure)
	}
}

// A build RPC holds the GC lease through the last worker and publication.
// Keep its immutable starting image and verified results separate. Disposable
// workers only need an extra layer for new objects in their input closure.
type stagedBuild struct {
	seedMu  sync.Mutex
	seed    *databaseSeed
	mu      sync.Mutex
	records map[string]*Object
}

func (b *stagedBuild) snapshot(s *Store) {
	catalog := *s.Catalog
	catalog.Objects = maps.Clone(s.Objects)
	b.mu.Lock()
	defer b.mu.Unlock()
	maps.Copy(catalog.Objects, b.records)
	s.Catalog = &catalog
}

func (b *stagedBuild) add(records map[string]*Object) {
	b.mu.Lock()
	defer b.mu.Unlock()
	maps.Copy(b.records, records)
}
