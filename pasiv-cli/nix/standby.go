package pasivnix

import (
	"fmt"
	"os"
	"sync"
)

// A standby belongs to one planned graph, but has no dependency snapshot
// or derivation yet. Dispatch the first VM to finish booting to whichever
// derivation reaches its output locks and execution slot first.
type standby struct {
	assign  chan Job
	done    chan struct{}
	result  Extent
	failure any
}

type standbys struct {
	base      Store
	ready     chan *standby
	mu        sync.Mutex
	remaining int // planned builds without a VM
	pending   int // boots and ready VMs not yet claimed by a worker
}

func newStandbys(base Store, builds int) *standbys {
	w := base.poolSlots
	w.graphs.RLock()
	q := &standbys{base: base, remaining: builds, ready: make(chan *standby, cap(w.warming))}
	q.fill()
	return q
}

// All graphs share the same speculative limit. Never wait for another
// graph's standby budget or consume an execution slot while prebooting.
func (q *standbys) fill() {
	w := q.base.poolSlots
	// Weirwall currently admits 16 direct streams per policy. Leave room
	// for enrollment and management when refilling during a busy build.
	const refillLimit = 16 - 2
	for q.remaining > 0 && len(w.slots)+len(w.warming) < refillLimit {
		select {
		case w.warming <- struct{}{}:
			q.pending++
			q.remaining--
			go q.boot()
		default:
			return
		}
	}
}

func (q *standbys) boot() {
	vm := &standby{done: make(chan struct{})}
	defer func() {
		vm.failure = recover()
		close(vm.done)
		if vm.assign == nil {
			q.ready <- vm
		}
	}()
	vm.result = q.base.runBuilder(Job{}, func() (Job, bool) {
		vm.assign = make(chan Job)
		q.ready <- vm
		job, ok := <-vm.assign
		return job, ok
	})
}

func (q *standbys) launch(job Job) Extent {
	q.mu.Lock()
	if q.pending == 0 {
		q.remaining--
		q.mu.Unlock()
		return q.base.launch(job)
	}
	q.pending--
	q.mu.Unlock()
	vm := <-q.ready
	<-q.base.poolSlots.warming
	if vm.assign != nil {
		vm.assign <- job
		q.mu.Lock()
		q.fill()
		q.mu.Unlock()
	}
	<-vm.done
	if vm.failure != nil {
		panic(vm.failure)
	}
	return vm.result
}

// All claimed jobs have finished. Destroy unused VMs on dependency failure,
// coalesced builds or cache races before releasing the graph's GC lease.
func (q *standbys) close() {
	w := q.base.poolSlots
	defer w.graphs.RUnlock()
	var unused []*standby
	for range q.pending {
		vm := <-q.ready
		if vm.assign != nil {
			close(vm.assign)
		}
		unused = append(unused, vm)
	}
	for _, vm := range unused {
		<-vm.done
		<-w.warming
		if vm.failure != nil {
			fmt.Fprintln(os.Stderr, "pasiv-nix: unused standby:", vm.failure)
		}
	}
}
