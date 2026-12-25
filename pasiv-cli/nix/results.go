package pasivnix

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

type builderPoolState struct {
	Pool    string
	Preboot string
	VMs     []string
}

func (c Config) currentPreboot() string {
	if c.catalog == nil {
		return ""
	}
	cat := c.catalog.snapshot()
	if cat.Current.ID == "" {
		return ""
	}
	return cat.Current.descriptor()
}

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
	preboot := c.currentPreboot()
	if cap(w.slots) == n {
		// Initial provisioning can overlap cache hits and client startup.
		w.gate.RLock()
		defer w.gate.RUnlock()
		c.ensureResults(preboot)
		return
	}
	// Drain before changing volume files or builder checkpoints.
	w.gate.Lock()
	defer w.gate.Unlock()
	state := c.configureResults(n, preboot)
	w.slots = make(chan struct{}, n)
	w.pool = state.Pool
	w.preboot = state.Preboot
	w.vms = state.VMs
}

// Called with the worker gate held. A first job can arrive before the
// background reconciliation or immediately after a release upgrade.
func (c Config) ensureResults(preboot string) (string, []string) {
	w := c.poolSlots
	w.poolMu.Lock()
	defer w.poolMu.Unlock()
	if w.pool == "" || (preboot != "" && w.preboot != preboot) || len(w.vms) != cap(w.slots) {
		state := c.configureResults(cap(w.slots), preboot)
		w.pool = state.Pool
		w.preboot = state.Preboot
		w.vms = state.VMs
	}
	return w.pool, slices.Clone(w.vms)
}

func (c Config) configureResults(n int, preboot string) builderPoolState {
	defer lock(c.State + "/builder-grants.lock")()
	for _, entry := range must(os.ReadDir(c.State + "/builders")) {
		require(!strings.HasPrefix(entry.Name(), "slot-"), "unresolved result lease: "+entry.Name())
	}
	var state builderPoolState
	statePath := c.State + "/builder-pool"
	if !load(statePath, &state) {
		var legacy string
		if load(c.State+"/result-pool", &legacy) && legacy != "" {
			state.Pool = legacy
		} else {
			state.Pool = rand.Text()
		}
		save(statePath, state)
	}
	var vms, retire []string
	if preboot != state.Preboot {
		retire = state.VMs
	} else {
		vms = state.VMs
	}
	conn := c.weirStream()
	defer conn.Close()
	timer := time.AfterFunc(10*time.Minute, func() { conn.Close() })
	defer timer.Stop()
	// A lost acknowledgement can mean the host has already resized.
	// Reconcile before issuing any new grant in that case.
	c.poolSlots.pool = ""
	req := map[string]any{
		"pool":  state.Pool,
		"slots": n,
	}
	if len(vms) > 0 {
		req["vms"] = vms
	}
	if len(retire) > 0 {
		req["retire"] = retire
	}
	if preboot != "" {
		req["preboot"] = preboot
	}
	check(cbor.NewEncoder(conn).Encode(req))
	dec := cbor.NewDecoder(conn)
	for {
		var reply buildEvent
		check(dec.Decode(&reply))
		if reply.Log != nil {
			continue
		}
		require(reply.Done && reply.Error == "", "configuring builder pool: "+reply.Error)
		require(len(reply.VMs) == n, "unexpected builder VM count")
		state.Preboot = preboot
		state.VMs = reply.VMs
		save(statePath, state)
		return state
	}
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
