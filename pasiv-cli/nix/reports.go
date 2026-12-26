package pasivnix

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// A fresh boot must invalidate the previous clean shutdown before reading
// the arena. Only the matching boot can close that session.
type clientReport struct {
	Boot     string
	Roots    []string
	Shutdown bool
}

func (s *Store) reportPath(key string) string {
	return "reports/" + strings.ReplaceAll(key, "/", "_")
}

func (s *Store) recordClient(req Request) {
	require(s.managed() && req.Boot != "" && len(req.Boot) <= 64, "invalid client session")
	path := s.reportPath(s.peer)
	defer lock(s.State + "/" + path + ".lock")()
	var prev clientReport
	s.catalog.load(path, &prev)
	if req.Op == "online" {
		prev.Boot = req.Boot
		prev.Shutdown = false
		s.catalog.save(path, prev)
		return
	}
	require(!s.dynamic() || prev.Boot == req.Boot, "stale client session")
	require(req.Since >= req.Round && req.Since <= s.Generation && req.Round == s.Round, "stale root report")
	for _, p := range req.Roots {
		pathName(p)
	}
	s.catalog.save(path, clientReport{req.Boot, req.Roots, req.Op == "shutdown"})
	s.touch(req.Roots)
}

// The local checkpoint carries names for invalidation, never offsets into
// a recyclable catalog.
type shutdownView struct {
	Boot       string
	Generation int
	Names      []string
}

func (c Config) frozen() bool {
	var v shutdownView
	return load(c.State+"/shutdown", &v) && v.Boot == bootID()
}

// Even --print-live deletes and prints non-store entries. Never send the
// one that mkfs creates as a root. Other entries still go through the
// coordinator's strict store path validation.
func liveRoots(output string) []string {
	return slices.DeleteFunc(strings.Fields(output), func(p string) bool {
		return p == prefix+"lost+found"
	})
}

func (c Config) reportRoots(final bool) {
	if final && !c.frozen() {
		// The coordinator can't ask this client again.
		safe(func() {
			c.refresh()
			c.acknowledge()
		})
	}
	defer lock(c.State + "/client.lock")()
	if !final && c.frozen() {
		return
	}
	if !c.frozen() {
		c.advance()
	}
	m := c.mounted()
	require(m.active(), "incomplete publication")
	roots := liveRoots(run(nil, "nix-store", "--store", "local", "--gc", "--print-live"))
	req := Request{Op: "roots", Boot: m.Boot, Since: m.Generation, Round: m.Round, Roots: roots}
	if final {
		v := shutdownView{Boot: m.Boot, Generation: m.Generation}
		volume := c.openMetadata()
		defer volume.Close()
		names, _ := rootChanges(volume, Extent{}, m.Root)
		v.Names = slices.Collect(maps.Keys(names))
		save(c.State+"/shutdown", v)
		req.Op = "shutdown"
	}
	c.rpc(req, nil)
}

func (c Config) periodicReports() {
	for {
		safe(func() { c.reportRoots(false) })
		time.Sleep(30 * time.Second)
	}
}
