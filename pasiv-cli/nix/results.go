package pasivnix

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

type builderPoolState struct {
	Pool string
	VMs  []string
	// Not saved, since a cold boot can assign new PCI addresses.
	devices []string
	// The VM with the store. Unknown under a policy that cannot attach.
	owner string
}

// Only Workers is live. Keep the existing credentials, devices and paths
// until restart. A policy upgrade can land after the coordinator starts.
func (c Config) watchWorkers() {
	configured := 0
	var policy []byte
	for {
		safe(func() {
			next := c
			if c.configPath != "" {
				next = Config{}
				check(json.Unmarshal(must(os.ReadFile(c.configPath)), &next))
			}
			token := []byte{}
			if c.WeirTokenFile != "" {
				token = must(os.ReadFile(c.WeirTokenFile))
			}
			if n := next.parallelism(); configured != n || !bytes.Equal(policy, token) {
				configured = 0
				c.resizeWorkers(n)
				configured, policy = n, token
			}
		})
		time.Sleep(2 * time.Second)
	}
}

func (c Config) resizeWorkers(n int) {
	w := c.poolSlots
	defer shared(c.State + "/gc.lock")()
	// Under a new policy, builders can need changes to become resettable.
	if cap(w.slots) == n && !w.outdated() {
		// Initial provisioning can overlap cache hits and client startup.
		defer w.hold()()
		c.ensureResults()
		return
	}
	// Drain before changing volume files or builder checkpoints.
	w.resize(n, func() builderPoolState {
		return c.configureResults(n)
	})
}

// Called with the worker gate held. A first job can arrive before the
// background reconciliation completes.
func (c Config) ensureResults() builderPoolState {
	w := c.poolSlots
	w.poolMu.Lock()
	defer w.poolMu.Unlock()
	if w.pool.Pool == "" || len(w.pool.VMs) != cap(w.slots) {
		w.pool = c.configureResults(cap(w.slots))
	}
	return w.pool
}

func (c Config) configureResults(n int) builderPoolState {
	defer lock(c.State + "/builder-grants.lock")()
	for _, entry := range must(os.ReadDir(c.State + "/builders")) {
		require(!strings.HasPrefix(entry.Name(), "slot-"), "unresolved result lease: "+entry.Name())
	}
	var state builderPoolState
	statePath := c.State + "/builder-pool"
	if !load(statePath, &state) {
		state.Pool = rand.Text()
		save(statePath, state)
	}
	// A lost acknowledgement can mean the host has already resized.
	// Reconcile before issuing any new grant in that case.
	c.poolSlots.pool = builderPoolState{}
	deadline := time.Now().Add(10 * time.Minute)
	for range maxResultSlots*2 + 4 {
		reply := c.configurePoolStep(state.Pool, n, deadline)
		if !reply.Done {
			continue
		}
		require(len(reply.VMs) == n, "unexpected builder VM count")
		require(len(reply.Devices) == n, "unexpected result PMEM count")
		state.VMs = reply.VMs
		state.devices = reply.Devices
		state.owner = reply.Owner
		save(statePath, state)
		return state
	}
	panic("configuring builder pool: exceeded maximum reconciliation steps")
}

func (c Config) configurePoolStep(pool string, n int, deadline time.Time) buildEvent {
	conn := c.weirStream()
	defer conn.Close()
	remaining := time.Until(deadline)
	require(remaining > 0, "configuring builder pool: timed out")
	timer := time.AfterFunc(remaining, func() { conn.Close() })
	defer timer.Stop()
	check(cbor.NewEncoder(conn).Encode(map[string]any{
		"pool":  pool,
		"slots": n,
	}))
	var reply buildEvent
	check(cbor.NewDecoder(conn).Decode(&reply))
	require(reply.Error == "", "configuring builder pool: "+reply.Error)
	return reply
}

// Persist exclusivity before restoring any builder VM.
func (s *Store) leaseResult(view View) (int, string) {
	w := s.poolSlots
	for i := range cap(w.slots) {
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
