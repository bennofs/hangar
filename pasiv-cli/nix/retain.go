package pasivnix

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Let libnix arbitrate temporary roots, persistent links, /proc and
// referrers from pending local objects using its normal GC protocol.
func retain(candidates map[string]bool) map[string]bool {
	kept := map[string]bool{}
	if len(candidates) == 0 {
		return kept
	}
	var input strings.Builder
	for p := range candidates {
		fmt.Fprintln(&input, p)
	}
	adapter := filepath.Join(filepath.Dir(must(os.Executable())), "../libexec/pasiv-nix-adapter")
	for _, p := range strings.Fields(run([]byte(input.String()), adapter, "--retain", "local")) {
		require(candidates[p], "unexpected retained path")
		kept[p] = true
	}
	return kept
}

func (ps placements) extents() []Extent {
	var xs []Extent
	for _, p := range ps {
		xs = append(xs, p.Extents...)
	}
	return ranges(xs)
}

// The coordinator already excludes current catalog blocks from retirement.
// Private paths and reused inodes can still refer to older physical copies.
func (m Mounted) publishedPins() []Extent {
	return ranges(append(m.Private.extents(), m.Reused.extents()...))
}

type Ack struct {
	Pending bool `json:",omitempty"`
	Round   int
	Pins    []Extent
}

// An interrupted prune can have dropped routes still needed by replay.
func (c Config) pinSnapshot(round int) (Request, bool) {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	if c.frozen() || !m.active() || m.Round != round || load(c.State+"/pending-view", &pendingView{}) {
		return Request{}, false
	}
	root := c.openRoot(true)
	defer unix.Close(root)
	pins := c.storePins(root, m.publishedPins())
	return Request{Op: "pins", Since: m.Generation, Round: round, Pins: pins}, true
}

func (c Config) acknowledge() {
	defer lock(c.State + "/ack.lock")()
	path := c.State + "/dax-ack"
	var prev Ack
	load(path, &prev)
	m := c.mounted()
	if m.Round == 0 || !m.active() || (!prev.Pending && prev.Round == m.Round && len(prev.Pins) == 0) {
		return
	}
	req, ok := c.pinSnapshot(m.Round)
	if !ok {
		return
	}
	if !prev.Pending && prev.Round == req.Round && slices.Equal(prev.Pins, req.Pins) {
		return
	}
	// The coordinator may commit even if the reply is lost. Persist the
	// snapshot first and retry pending reports, including empty ones.
	ack := Ack{Round: req.Round, Pins: req.Pins, Pending: true}
	save(path, ack)
	c.rpc(req, nil)
	ack.Pending = false
	save(path, ack)
}
