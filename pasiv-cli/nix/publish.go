package pasivnix

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Publications that arrive while a commit is in progress share the next one:
// one generation, delta, database snapshot and durable catalog transaction.
// There is no publishing goroutine. Whoever gets the turn commits the queue.
type publisher struct {
	turn   sync.Mutex
	mu     sync.Mutex
	queued []*publishRequest
	// Guarded by the publication lock or the exclusive GC lease.
	database workingCopy
}

type publishRequest struct {
	records map[string]*Object
	done    bool // guarded by turn
	failure any
}

func (s *Store) publish(records map[string]*Object) {
	_, _ = s.publishTimed(records)
}

func (s *Store) publishTimed(records map[string]*Object) (wait, total time.Duration) {
	start := time.Now()
	q := s.publisher
	own := &publishRequest{records: records}
	q.mu.Lock()
	q.queued = append(q.queued, own)
	q.mu.Unlock()
	leader := func() bool {
		q.turn.Lock()
		defer q.turn.Unlock()
		wait = time.Since(start)
		if own.done {
			return false
		}
		q.mu.Lock()
		batch := q.queued
		q.queued = nil
		q.mu.Unlock()
		s.commitBatch(batch)
		return true
	}()
	if own.failure != nil {
		panic(own.failure)
	}
	if !leader {
		// The leader committed through its own catalog snapshot.
		s.refresh()
	}
	return wait, time.Since(start)
}

// Add one request to the batch. A rejected request leaves no trace, so it
// cannot fail the unrelated publications sharing its commit.
func (s *Store) admit(records, fresh map[string]*Object) (failure any) {
	defer func() { failure = recover() }()
	for p, obj := range records {
		pathName(p)
		if old := s.Objects[p]; old != nil {
			require(old.Hash == obj.Hash, "conflicting store object")
			continue
		}
		if old, ok := s.Evicted[p]; ok {
			require(old.Hash == obj.Hash, "conflicting retained store object")
		}
		for _, ref := range obj.Refs {
			require(s.Objects[ref] != nil || records[ref] != nil, "missing reference")
		}
	}
	for p, obj := range records {
		if s.Objects[p] != nil {
			continue
		}
		delete(s.Evicted, p)
		obj.Published = s.Generation + 1
		obj.Created = time.Now().UnixNano()
		fresh[p] = obj
		s.Objects[p] = obj
	}
	return
}

func (s *Store) commitBatch(batch []*publishRequest) {
	defer func() {
		failure := recover()
		for _, p := range batch {
			p.done = true
			if p.failure == nil {
				p.failure = failure
			}
		}
	}()
	last := time.Now()
	lap := func() time.Duration {
		d := time.Since(last)
		last = last.Add(d)
		return d.Round(10 * time.Microsecond)
	}
	defer lock(s.State + "/publish.lock")()
	locked := lap()
	s.refresh()
	fresh := map[string]*Object{}
	for _, p := range batch {
		p.failure = s.admit(p.records, fresh)
	}
	if len(fresh) == 0 {
		return
	}
	var end int64
	require(s.catalog.load("tail", &end), "missing allocation journal")
	refreshed := lap()
	// A full ring is the backstop for an offline or lagging compactor.
	if s.Generation == 0 || len(s.pendingLayers()) == maxDeltas {
		s.mergeBase(end)
	}
	delta := s.Merged
	if s.Generation != 0 {
		delta = s.layer(fresh, end)
	}
	layered := lap()
	s.nextGeneration(fresh)
	s.Deltas = append(s.Deltas, delta)
	if len(s.Deltas) > maxDeltas {
		s.Deltas = s.Deltas[1:]
	}
	snapshot := lap()
	check(s.f.Sync())
	synced := lap()
	s.commitCatalog(fresh, false)
	committed := lap()
	s.announce()
	announced := lap()
	s.requestCompaction()
	if s.timings {
		line := fmt.Sprintf("Pasiv timing: publish generation=%d batch=%d records=%d lock=%s refresh=%s layer=%s database=%s sync=%s catalog=%s announce=%s",
			s.Generation, len(batch), len(fresh), locked, refreshed, layered, snapshot, synced, committed, announced)
		// Status is for the client, the journal for the operator.
		fmt.Fprintln(os.Stderr, line)
		status(s.events, line)
	}
}
