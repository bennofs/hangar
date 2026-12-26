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
// referrers from pending local objects using its normal GC protocol. It
// unregisters dead candidates and deletes their local copies. Return the others.
func retain(candidates map[string]bool) map[string]bool {
	return collectPaths("--retain", candidates)
}

// --retire also deletes dead referrers of the candidates.
func collectPaths(mode string, candidates map[string]bool) map[string]bool {
	kept := map[string]bool{}
	if len(candidates) == 0 {
		return kept
	}
	var input strings.Builder
	for p := range candidates {
		fmt.Fprintln(&input, p)
	}
	adapter := filepath.Join(filepath.Dir(must(os.Executable())), "../libexec/pasiv-nix-adapter")
	for _, p := range strings.Fields(run([]byte(input.String()), adapter, mode, "local")) {
		require(candidates[p], "unexpected retained path")
		kept[p] = true
	}
	return kept
}

// Delete dead paths that exist only on this client.
func (c Config) prune() {
	defer lock(c.State + "/client.lock")()
	c.advance()
	volume := c.openMetadata()
	defer volume.Close()
	published, _ := rootChanges(volume, Extent{}, c.mounted().Root)
	local := map[string]bool{}
	for _, e := range must(os.ReadDir(target)) {
		if p := prefix + e.Name(); storePattern.MatchString(p) && published[p] == 0 {
			local[p] = true
		}
	}
	retain(local)
	for p := range local {
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			fmt.Println(p)
		}
	}
}

// The coordinator tells clients which blocks a collection retired. Each
// client answers with those it still uses, until there are none.
type Ack struct {
	Pending bool `json:",omitempty"`
	Round   int
	Pins    []Extent
}

func (c Config) pins(round int, candidates []Extent) (Request, bool) {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	if c.frozen() || !m.active() || m.Round != round {
		return Request{}, false
	}
	root := c.openRoot(true)
	defer unix.Close(root)
	return Request{Op: "pins", Since: m.Generation, Round: round, Pins: inUse(root, candidates)}, true
}

func (c Config) acknowledge() {
	defer lock(c.State + "/ack.lock")()
	path := c.State + "/dax-ack"
	var prev Ack
	load(path, &prev)
	m := c.mounted()
	same := prev.Round == m.Round
	if m.Round == 0 || !m.active() || same && !prev.Pending && len(prev.Pins) == 0 {
		return
	}
	// Retired blocks can only fall out of use, so ask for the rest next time.
	candidates := prev.Pins
	if !same {
		candidates = c.rpc(Request{Op: "retired", Round: m.Round}, nil).Retired
	}
	req, ok := c.pins(m.Round, candidates)
	if !ok || same && !prev.Pending && slices.Equal(prev.Pins, req.Pins) {
		return
	}
	// The coordinator may commit even if the reply is lost. Persist the
	// report first and retry pending ones, including empty ones.
	ack := Ack{Round: req.Round, Pins: req.Pins, Pending: true}
	save(path, ack)
	c.rpc(req, nil)
	ack.Pending = false
	save(path, ack)
}
