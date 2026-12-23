package pasivnix

import (
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// A fresh boot must invalidate the previous clean shutdown before reading
// the arena. Only the matching boot can close that session.
type clientReport struct {
	Boot     string
	Roots    []string
	Shutdown bool
	Private  []Extent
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
		prev.Private = nil
		s.catalog.save(path, prev)
		return
	}
	require(!s.dynamic() || prev.Boot == req.Boot, "stale client session")
	require(req.Since >= req.Round && req.Since <= s.Generation && req.Round == s.Round, "stale root report")
	for _, p := range req.Roots {
		pathName(p)
	}
	if req.Round > 0 {
		s.report(s.peer, req.Round, req.Since, req.Pins)
	}
	s.validatePins(req.Private)
	s.catalog.save(path, clientReport{req.Boot, req.Roots, req.Op == "shutdown", req.Private})
	s.touch(req.Roots)
}

// The local checkpoint carries names for invalidation, never offsets into
// a recyclable catalog. Only private files need their old physical data.
type shutdownView struct {
	Boot       string
	Generation int
	Names      []string
}

func (c Config) frozen() bool {
	var v shutdownView
	return load(c.State+"/shutdown", &v) && v.Boot == bootID()
}

// Even --print-live deletes and prints non-store entries. Never send
// filesystem housekeeping names as roots. Other entries still go through
// the coordinator's strict store path validation.
func liveRoots(output string) []string {
	return slices.DeleteFunc(strings.Fields(output), func(p string) bool {
		return p == prefix+trash || p == prefix+"lost+found"
	})
}

func (c Config) reportRoots(final bool) {
	defer lock(c.State + "/ack.lock")()
	defer lock(c.State + "/client.lock")()
	if !final && c.frozen() {
		return
	}
	if !c.frozen() {
		c.advance()
	}
	m := c.mounted()
	require(m.active() && !load(c.State+"/pending-view", &pendingView{}), "incomplete publication")
	root := c.openRoot(true, false)
	defer unix.Close(root)
	// client.lock excludes route retirement while Nix removes the trash.
	roots := liveRoots(run(nil, "nix-store", "--store", "local", "--gc", "--print-live"))
	ensureTrash(root)
	_, meta := c.activeImages()
	pins := c.storePins(root, m.publishedPins(meta))
	req := Request{Op: "roots", Boot: m.Boot, Since: m.Generation, Round: m.Round, Roots: roots, Pins: pins}
	if final {
		v := shutdownView{Boot: m.Boot, Generation: m.Generation}
		volume := c.openMetadata()
		defer volume.Close()
		for _, l := range m.Layers {
			for p := range index(volume, l) {
				v.Names = append(v.Names, p)
			}
		}
		save(c.State+"/shutdown", v)
		req.Op = "shutdown"
		req.Private = m.Private.blocks()
	}
	c.rpc(req, nil)
}

func (c Config) periodicReports() {
	for {
		safe(func() { c.reportRoots(false) })
		time.Sleep(30 * time.Second)
	}
}

func (c Config) bootCandidates(m Mounted, volume *os.File, collect bool) Trees {
	var v shutdownView
	if !m.active() && collect && load(c.State+"/shutdown", &v) && v.Boot == m.Boot && v.Generation == m.Generation {
		candidates := Trees{}
		for _, p := range v.Names {
			candidates[p] = nil
		}
		for p, n := range m.Private {
			candidates[p] = n
		}
		return candidates
	}
	return m.retentionCandidates(volume, collect)
}
