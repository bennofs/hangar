package pasivnix

import (
	"container/heap"
	"fmt"
	"io"
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type buildPriority struct {
	height     int
	dependents int
	fixed      bool
	seq        uint64
}

func betterPriority(a, b buildPriority) bool {
	if a.height != b.height {
		return a.height > b.height
	}
	if a.dependents != b.dependents {
		return a.dependents > b.dependents
	}
	if a.fixed != b.fixed {
		return a.fixed
	}
	return a.seq < b.seq
}

type slotWaiter struct {
	prio  buildPriority
	ready chan struct{}
}

type waiterHeap []*slotWaiter

func (h waiterHeap) Len() int           { return len(h) }
func (h waiterHeap) Less(i, j int) bool { return betterPriority(h[i].prio, h[j].prio) }
func (h waiterHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *waiterHeap) Push(x any)        { *h = append(*h, x.(*slotWaiter)) }
func (h *waiterHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

// All sessions share slots. Never hold one across dependency waits.
// A cache batch or verifier may borrow idle slots without blocking.
type workers struct {
	mu       sync.Mutex
	drained  *sync.Cond
	resizing bool
	active   int
	holders  int
	seq      uint64
	waiters  waiterHeap
	slots    chan struct{}
	poolMu   sync.Mutex
	pool     string
	vms      []string
	devMu    sync.Mutex
	devices  map[int]string
}

func (w *workers) cachedDevice(slot int) string {
	w.devMu.Lock()
	defer w.devMu.Unlock()
	return w.devices[slot]
}

func (w *workers) cacheDevice(slot int, path string) {
	w.devMu.Lock()
	defer w.devMu.Unlock()
	if w.devices == nil {
		w.devices = map[int]string{}
	}
	w.devices[slot] = path
}

func (w *workers) clearDevices() {
	w.devMu.Lock()
	defer w.devMu.Unlock()
	w.devices = nil
}

func (c Config) parallelism() int {
	n := c.Workers
	if n == 0 {
		n = 8
	}
	require(n > 0 && n <= maxResultSlots, "invalid worker count")
	return n
}

func (c Config) fetchParallelism() int {
	n := c.Fetchers
	if n == 0 {
		n = 4
	}
	require(n > 0 && n <= maxResultSlots, "invalid fetcher count")
	return n
}

func (c Config) workerPool() *workers {
	n := c.parallelism()
	w := &workers{slots: make(chan struct{}, n)}
	w.drained = sync.NewCond(&w.mu)
	return w
}

func (c Config) fetchPool() *workers {
	n := c.fetchParallelism()
	w := &workers{slots: make(chan struct{}, n)}
	w.drained = sync.NewCond(&w.mu)
	return w
}

func (s *Store) fetchers() *workers {
	if s.fetchSlots != nil {
		return s.fetchSlots
	}
	return s.poolSlots
}

func (w *workers) condLocked() *sync.Cond {
	if w.drained == nil {
		w.drained = sync.NewCond(&w.mu)
	}
	return w.drained
}

func (w *workers) wakeLocked() {
	limit := cap(w.slots)
	for !w.resizing && w.active < limit && len(w.waiters) > 0 {
		w.active++
		next := heap.Pop(&w.waiters).(*slotWaiter)
		close(next.ready)
	}
}

func (w *workers) hold() func() {
	w.mu.Lock()
	cond := w.condLocked()
	for w.resizing {
		cond.Wait()
	}
	w.holders++
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		w.holders--
		if w.resizing && w.active == 0 && w.holders == 0 && w.drained != nil {
			w.drained.Broadcast()
		}
		w.mu.Unlock()
	}
}

func (w *workers) resize(n int, configure func() builderPoolState) {
	w.mu.Lock()
	cond := w.condLocked()
	for w.resizing {
		cond.Wait()
	}
	w.resizing = true
	for w.active > 0 || w.holders > 0 {
		cond.Wait()
	}
	w.mu.Unlock()
	done := false
	defer func() {
		if !done {
			w.mu.Lock()
			w.resizing = false
			w.wakeLocked()
			w.condLocked().Broadcast()
			w.mu.Unlock()
		}
	}()
	state := configure()
	w.mu.Lock()
	w.slots = make(chan struct{}, n)
	w.pool = state.Pool
	w.vms = state.VMs
	w.clearDevices()
	w.resizing = false
	done = true
	w.wakeLocked()
	w.condLocked().Broadcast()
	w.mu.Unlock()
}

func (w *workers) acquire() func() {
	return w.acquirePriority(buildPriority{}, nil)
}

func (w *workers) acquirePriority(prio buildPriority, onEnqueued func()) func() {
	w.mu.Lock()
	limit := cap(w.slots)
	if !w.resizing && w.active < limit && len(w.waiters) == 0 {
		w.active++
		w.mu.Unlock()
		if onEnqueued != nil {
			onEnqueued()
		}
		return w.release
	}
	w.seq++
	prio.seq = w.seq
	waiter := &slotWaiter{prio: prio, ready: make(chan struct{})}
	heap.Push(&w.waiters, waiter)
	w.mu.Unlock()
	if onEnqueued != nil {
		onEnqueued()
	}
	<-waiter.ready
	return w.release
}

func (w *workers) release() {
	w.mu.Lock()
	if !w.resizing && len(w.waiters) > 0 && w.active <= cap(w.slots) {
		next := heap.Pop(&w.waiters).(*slotWaiter)
		close(next.ready)
	} else {
		w.active--
		if w.resizing && w.active == 0 && w.holders == 0 && w.drained != nil {
			w.drained.Broadcast()
		}
	}
	w.mu.Unlock()
}

func (w *workers) borrow(limit int) (int, func()) {
	w.mu.Lock()
	extra := 0
	if limit > 1 && len(w.waiters) == 0 {
		if avail := cap(w.slots) - w.active; avail > 0 {
			extra = min(limit-1, avail)
			w.active += extra
		}
	}
	w.mu.Unlock()
	return min(1, limit) + extra, func() {
		if extra == 0 {
			return
		}
		w.mu.Lock()
		for range extra {
			if !w.resizing && len(w.waiters) > 0 && w.active <= cap(w.slots) {
				next := heap.Pop(&w.waiters).(*slotWaiter)
				close(next.ready)
			} else {
				w.active--
			}
		}
		if w.resizing && w.active == 0 && w.holders == 0 && w.drained != nil {
			w.drained.Broadcast()
		}
		w.mu.Unlock()
	}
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
	planning  bool
	scheduled bool
	checked   atomic.Int64
	base      Store
	launch    func(Job) Extent
	jobs      sync.Map
	wanted    sync.Map // union of selected dependency outputs across all parents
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
			defer s.fetchers().acquire()()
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

type fetchBatchJob struct {
	cache   string
	drvs    []string
	paths   []string
	prio    buildPriority
	waiting map[string][]string      // local builds that need each path
	urgency map[string]buildPriority // the best of those builds
}

type buildPlan struct {
	base         Store
	root         string
	localBuilds  map[string]bool
	localParents map[string][]string
	remaining    map[string]int // unpublished cache paths and local builds
	priorities   map[string]buildPriority
	batches      []*fetchBatchJob
	substitute   func(s *Store, batch *fetchBatchJob, published func([]string))
}

func (s *Store) planBuild(drv string) *buildPlan {
	started := time.Now()
	g := buildGraph{base: *s, planning: true}
	if len(s.TrustedCaches) > 0 {
		status(s.events, "Pasiv: checking trusted caches for "+drv+" and its dependencies")
	}
	g.run(drv)
	localBuilds := map[string]bool{}
	cacheHits := map[string]string{}
	cachePaths := map[string][]string{}
	g.jobs.Range(func(key, value any) bool {
		d := key.(string)
		r := value.(*buildResult)
		if r.cache != "" {
			cacheHits[d] = r.cache
			// Parent edges select outputs independently. Only the root
			// requests every output. A cache miss still builds all of them.
			for _, p := range r.paths {
				if _, wanted := g.wanted.Load(p); wanted || d == drv {
					cachePaths[d] = append(cachePaths[d], p)
				}
			}
		} else if len(r.paths) > 0 {
			localBuilds[d] = true
		}
		return true
	})
	if s.timings {
		var paths int
		for _, p := range cachePaths {
			paths += len(p)
		}
		status(s.events, fmt.Sprintf("Pasiv timing: outer phase=cache_probe duration=%s cached_drvs=%d cached_paths=%d planned_builds=%d",
			time.Since(started).Round(10*time.Microsecond), len(cacheHits), paths, len(localBuilds)))
	}
	if len(localBuilds) > 0 && s.events != nil {
		send(s.events, frame{ExpectedBuilds: len(localBuilds), Status: fmt.Sprintf("Pasiv: planning %d builds", len(localBuilds))})
	}
	localParents := map[string][]string{}
	remaining := map[string]int{}
	cachePathBuilders := map[string]map[string][]string{} // by derivation and path
	for u := range localBuilds {
		p := s.plan(u)
		seenLocal := map[string]bool{}
		for input, spec := range p.Inputs.Drvs {
			dep := prefix + input
			outputs := s.plan(dep).Outputs
			var missing []string
			for _, name := range spec.Outputs {
				if p := outputs[name].Path; s.Objects[p] == nil {
					missing = append(missing, p)
				}
			}
			if len(missing) == 0 {
				continue
			}
			if localBuilds[dep] {
				if !seenLocal[dep] {
					seenLocal[dep] = true
					localParents[dep] = append(localParents[dep], u)
					remaining[u]++
				}
			} else if cacheHits[dep] != "" {
				if cachePathBuilders[dep] == nil {
					cachePathBuilders[dep] = map[string][]string{}
				}
				for _, p := range missing {
					cachePathBuilders[dep][p] = append(cachePathBuilders[dep][p], u)
					remaining[u]++
				}
			}
		}
	}
	priorities := computePriorities(s, localBuilds, localParents)

	// Group cache hits per cache URL, splitting build-blocking dependencies
	// ahead of trailing hits so local builds unblock sooner.
	type cacheKey struct {
		cache    string
		blocking bool
	}
	batchMap := map[cacheKey]*fetchBatchJob{}
	for d, cache := range cacheHits {
		blocking := len(cachePathBuilders[d]) > 0
		k := cacheKey{cache: cache, blocking: blocking}
		b := batchMap[k]
		if b == nil {
			b = &fetchBatchJob{cache: cache, waiting: map[string][]string{}, urgency: map[string]buildPriority{}}
			batchMap[k] = b
		}
		b.drvs = append(b.drvs, d)
		b.paths = append(b.paths, cachePaths[d]...)
		for p, builds := range cachePathBuilders[d] {
			// Distinct fixed-output derivations can share an output path.
			b.waiting[p] = append(b.waiting[p], builds...)
			for _, u := range builds {
				if betterPriority(priorities[u], b.urgency[p]) {
					b.urgency[p] = priorities[u]
				}
			}
			if betterPriority(b.urgency[p], b.prio) {
				b.prio = b.urgency[p]
			}
		}
	}
	var batches []*fetchBatchJob
	for _, b := range batchMap {
		slices.Sort(b.drvs)
		slices.Sort(b.paths)
		b.paths = slices.Compact(b.paths)
		if len(b.paths) == 0 {
			continue
		}
		batches = append(batches, b)
	}
	slices.SortFunc(batches, func(a, b *fetchBatchJob) int {
		if betterPriority(a.prio, b.prio) {
			return -1
		}
		if betterPriority(b.prio, a.prio) {
			return 1
		}
		if a.cache < b.cache {
			return -1
		}
		if a.cache > b.cache {
			return 1
		}
		return 0
	})
	return &buildPlan{
		base:         *s,
		root:         drv,
		localBuilds:  localBuilds,
		localParents: localParents,
		remaining:    remaining,
		priorities:   priorities,
		batches:      batches,
	}
}

func computePriorities(s *Store, localBuilds map[string]bool, localParents map[string][]string) map[string]buildPriority {
	n := len(localBuilds)
	priorities := make(map[string]buildPriority, n)
	if n == 0 {
		return priorities
	}
	index := make(map[string]int, n)
	order := make([]string, 0, n)
	for u := range localBuilds {
		order = append(order, u)
	}
	slices.Sort(order)
	for i, u := range order {
		index[u] = i
	}
	words := (n + 63) / 64
	heights := make(map[string]int, n)
	reach := make(map[string][]uint64, n)
	var visit func(string) (int, []uint64)
	visit = func(u string) (int, []uint64) {
		if h, ok := heights[u]; ok {
			return h, reach[u]
		}
		maxParent := 0
		bitsVec := make([]uint64, words)
		for _, p := range localParents[u] {
			ph, pr := visit(p)
			if ph > maxParent {
				maxParent = ph
			}
			pi := index[p]
			bitsVec[pi/64] |= 1 << (pi % 64)
			for w := range words {
				bitsVec[w] |= pr[w]
			}
		}
		h := 1 + maxParent
		heights[u] = h
		reach[u] = bitsVec
		return h, bitsVec
	}
	for _, u := range order {
		h, bitsVec := visit(u)
		deps := 0
		for _, w := range bitsVec {
			deps += bits.OnesCount64(w)
		}
		priorities[u] = buildPriority{
			height:     h,
			dependents: deps,
			fixed:      s.plan(u).fixed(),
		}
	}
	return priorities
}

func (p *buildPlan) execute(launch func(Job) Extent) []string {
	_, rootOutputs := p.base.derivation(p.root)
	if len(p.localBuilds) == 0 && len(p.batches) == 0 {
		return rootOutputs
	}
	g := &buildGraph{base: p.base, launch: launch, scheduled: true}
	var (
		mu       sync.Mutex
		inFlight sync.WaitGroup
		failed   atomic.Bool
		failMu   sync.Mutex
		failure  any
	)
	recordFailure := func(err any) {
		failed.Store(true)
		failMu.Lock()
		if failure == nil {
			failure = err
		}
		failMu.Unlock()
	}
	var enqueueReady func(ready []string)
	onBuildDone := func(u string) {
		if failed.Load() {
			return
		}
		mu.Lock()
		var ready []string
		for _, parent := range p.localParents[u] {
			p.remaining[parent]--
			if p.remaining[parent] == 0 {
				ready = append(ready, parent)
			}
		}
		mu.Unlock()
		if len(ready) > 0 {
			enqueueReady(ready)
		}
	}
	enqueueReady = func(ready []string) {
		slices.SortFunc(ready, func(a, b string) int {
			pa, pb := p.priorities[a], p.priorities[b]
			if betterPriority(pa, pb) {
				return -1
			}
			if betterPriority(pb, pa) {
				return 1
			}
			if a < b {
				return -1
			}
			if a > b {
				return 1
			}
			return 0
		})
		for _, u := range ready {
			if failed.Load() {
				return
			}
			entered := make(chan struct{})
			inFlight.Add(1)
			go func(drv string, prio buildPriority) {
				defer inFlight.Done()
				var once sync.Once
				markEntered := func() { once.Do(func() { close(entered) }) }
				defer markEntered()
				defer func() {
					if err := recover(); err != nil {
						recordFailure(err)
					}
				}()
				s := p.base
				s.realiseScheduled(drv, g, prio, markEntered, func() {
					onBuildDone(drv)
				})
			}(u, p.priorities[u])
			<-entered
		}
	}

	// Immediately schedule all local builds whose dependencies are already
	// present. Select them before a fetch can make others ready.
	var initial []string
	for u := range p.localBuilds {
		if p.remaining[u] == 0 {
			initial = append(initial, u)
		}
	}

	// Start cache substitutions concurrently on the fetcher pool.
	subFn := p.substitute
	if subFn == nil {
		subFn = func(s *Store, batch *fetchBatchJob, published func([]string)) {
			s.substituteBatch(batch, published)
		}
	}
	// Fetching and building overlap. Each phase ends with its last member.
	started := time.Now()
	var fetching atomic.Int64
	fetching.Store(int64(len(p.batches)))
	inFlight.Add(len(p.batches))
	for _, b := range p.batches {
		go func(batch *fetchBatchJob) {
			defer inFlight.Done()
			defer func() {
				if err := recover(); err != nil {
					recordFailure(err)
				}
			}()
			// Start builds as their last input is published, while the rest
			// of the batch is still downloading.
			published := func(paths []string) {
				mu.Lock()
				var ready []string
				for _, path := range paths {
					for _, u := range batch.waiting[path] {
						p.remaining[u]--
						if p.remaining[u] == 0 {
							ready = append(ready, u)
						}
					}
					delete(batch.waiting, path)
				}
				mu.Unlock()
				if len(ready) > 0 && !failed.Load() {
					enqueueReady(ready)
				}
			}
			bs := p.base
			subFn(&bs, batch, published)
			published(batch.paths)
			if fetching.Add(-1) == 0 && p.base.timings {
				status(p.base.events, fmt.Sprintf("Pasiv timing: outer phase=binary_cache_fetch duration=%s", time.Since(started).Round(10*time.Microsecond)))
			}
		}(b)
	}

	if len(initial) > 0 {
		enqueueReady(initial)
	}

	// Drain every active build and fetch before returning or dropping GC leases.
	inFlight.Wait()
	if failure != nil {
		panic(failure)
	}
	if p.base.timings {
		status(p.base.events, fmt.Sprintf("Pasiv timing: outer phase=builder_phase duration=%s", time.Since(started).Round(10*time.Microsecond)))
	}
	return rootOutputs
}

func (s *Store) build(drv string, launch func(Job) Extent) []string {
	base := *s
	if s.events != nil {
		base.events = &eventWriter{out: s.events}
	}
	plan := base.planBuild(drv)
	paths := plan.execute(launch)
	s.refresh()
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
		outputs := g.base.plan(dep).Outputs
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
// while holding a partial set of claims. The returned function releases the
// given members, each once it is published, and ignores released ones.
type cacheClaims struct {
	mu    sync.Mutex
	paths map[string]chan struct{}
}

func (c *cacheClaims) claim(paths []string) func([]string) {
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
			held := map[string]chan struct{}{}
			for _, p := range paths {
				held[p] = make(chan struct{})
				c.paths[p] = held[p]
			}
			c.mu.Unlock()
			return func(released []string) {
				c.mu.Lock()
				defer c.mu.Unlock()
				for _, p := range released {
					if done := held[p]; done != nil {
						delete(held, p)
						delete(c.paths, p)
						close(done)
					}
				}
			}
		}
		c.mu.Unlock()
		<-wait
	}
}

func (w *workers) verify(count int, task func(int)) {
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
