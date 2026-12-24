package pasivnix

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Only Workers is live. Keep the existing credentials, devices and paths
// until restart. A policy upgrade can land after the coordinator starts.
func (c Config) watchWorkers() {
	configured := 0
	for {
		safe(func() {
			next := c
			if c.configPath != "" {
				next = Config{}
				check(json.Unmarshal(must(os.ReadFile(c.configPath)), &next))
			}
			if n := next.parallelism(); configured != n {
				configured = 0
				c.resizeWorkers(n)
				configured = n
			}
		})
		time.Sleep(2 * time.Second)
	}
}

func (c Config) resizeWorkers(n int) {
	w := c.poolSlots
	defer shared(c.State + "/gc.lock")()
	if cap(w.slots) == n {
		// Initial provisioning can overlap cache hits and client startup.
		w.gate.RLock()
		defer w.gate.RUnlock()
		c.ensureResults()
		return
	}
	// Drain before changing volume files. A worker holds the read side
	// across borrowed cache/verification lanes and the final clone.
	// A queued VM holds a volume but no execution token. Let its graph
	// finish dispatching before closing the gate to new execution.
	w.graphs.Lock()
	defer w.graphs.Unlock()
	w.gate.Lock()
	defer w.gate.Unlock()
	pool := c.configureResults(n)
	w.slots = make(chan struct{}, n)
	w.warming = make(chan struct{}, n)
	w.pool = pool
}

// Called with the worker gate held. A first job can arrive before the
// background reconciliation or immediately after a policy rotation.
func (c Config) ensureResults() string {
	w := c.poolSlots
	w.poolMu.Lock()
	defer w.poolMu.Unlock()
	if w.pool == "" {
		w.pool = c.configureResults(cap(w.slots))
	}
	return w.pool
}

func (c Config) configureResults(n int) string {
	defer lock(c.State + "/builder-grants.lock")()
	for _, entry := range must(os.ReadDir(c.State + "/builders")) {
		require(!strings.HasPrefix(entry.Name(), "slot-"), "unresolved result lease: "+entry.Name())
	}
	var pool string
	path := c.State + "/result-pool"
	if !load(path, &pool) {
		pool = rand.Text()
		save(path, pool)
	}
	conn := c.weirStream()
	defer conn.Close()
	timer := time.AfterFunc(time.Minute, func() { conn.Close() })
	defer timer.Stop()
	// A lost acknowledgement can mean the host has already resized.
	// Reconcile before issuing any new grant in that case.
	c.poolSlots.pool = ""
	// Older policies reject "slots" before any VM can be leased to a
	// policy that does not understand deferred assignments.
	check(cbor.NewEncoder(conn).Encode(map[string]any{"pool": pool, "slots": 2 * n}))
	var reply buildEvent
	check(cbor.NewDecoder(conn).Decode(&reply))
	require(reply.Done && reply.Error == "", "configuring result pool: "+reply.Error)
	return pool
}

// Persist exclusivity before sending any request. A lost connection can
// leave a VM or clone running, so only a weir acknowledgement frees the slot.
func (s *Store) leaseResult(view View) (int, string) {
	w := s.poolSlots
	for i := range 2 * cap(w.slots) {
		path := fmt.Sprintf("%s/builders/slot-%d", s.State, i)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if os.IsExist(err) {
			continue
		}
		check(err)
		check(f.Close())
		save(path, view)
		return i, path
	}
	panic("no free result volume, check unresolved builder leases")
}
