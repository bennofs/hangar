package pasivnix

import (
	"io"
	"sync"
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
	done    chan struct{}
	paths   []string
	failure any
}
type buildGraph struct {
	base   Store
	launch func(Job) Extent
	jobs   sync.Map
}

// The initial catalog is immutable. Workers refresh their own snapshot
// after dependencies finish and before writing any objects.
func (s *Store) build(drv string, launch func(Job) Extent) []string {
	g := buildGraph{base: *s, launch: launch}
	if s.events != nil {
		g.base.events = &eventWriter{out: s.events}
	}
	r := g.start(drv)
	<-r.done
	if r.failure != nil {
		panic(r.failure)
	}
	s.refresh()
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
		s := g.base
		r.paths = s.realise(drv, g)
	}()
	return r
}
func (g *buildGraph) dependencies(plan *Plan) {
	var jobs []*buildResult
	for input := range plan.Inputs.Drvs {
		jobs = append(jobs, g.start(prefix+input))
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
