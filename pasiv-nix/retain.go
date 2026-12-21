package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

func index(volume *os.File, l Layer) Trees {
	e := l.Index
	require(e.Length > 0, "missing managed layer index")
	var trees Trees
	check(stateDecoder.Unmarshal(readMetadata(volume, e), &trees))
	return trees
}

// Let libnix arbitrate temporary roots, persistent links, /proc and
// referrers from pending local objects using its normal GC protocol.
func retain(candidates Trees, known map[string]bool) Trees {
	var input strings.Builder
	for p := range candidates {
		if !known[p] {
			fmt.Fprintln(&input, p)
		}
	}
	kept := Trees{}
	if input.Len() > 0 {
		adapter := filepath.Join(filepath.Dir(must(os.Executable())), "../libexec/pasiv-nix-adapter")
		for _, p := range strings.Fields(run([]byte(input.String()), adapter, "--retain", "local")) {
			require(candidates[p] != nil, "unexpected retained path")
			kept[p] = candidates[p]
		}
	}
	return kept
}

// The unnamed file lives on the client's state filesystem. LOOP_AUTOCLEAR
// keeps it alive exactly while the dm target references it.
func (c Config) privateLower(t Trees) (int, int64) {
	end := must(os.Stat(c.Volume)).Size()
	if end == 0 {
		volume := must(os.Open(c.Volume))
		defer volume.Close()
		end = must(volume.Seek(0, 2))
	}
	objects := map[string]*Object{}
	for p, n := range t {
		objects[p] = &Object{Tree: n}
	}
	data := image(objects, end)
	file := must(os.CreateTemp(c.State, "private-*.erofs"))
	defer file.Close()
	check(os.Remove(file.Name()))
	put(file, 0, data)
	check(file.Sync())
	loop := loopDevice(file, os.O_RDONLY, unix.LO_FLAGS_READ_ONLY)
	defer loop.Close()
	length := int64(len(data))
	return c.lower(Layer{Meta: Extent{Length: length}, Data: end}, loop.Name()), length
}

// The dm name records exactly the PMEM metadata mapped by this device.
// It survives daemon crashes and disappears atomically with the device.
// Private loop metadata lives off-volume, but still counts as busy at boot.
const imageName = "pn-%d-%d-%d-%d"

func (c Config) activeImages() (busy bool, metadata []Extent) {
	if c.Role == "builder" {
		return false, nil
	}
	for _, name := range strings.Fields(run(nil, "dmsetup", "info", "-c", "--noheadings", "-o", "name")) {
		if !strings.HasPrefix(name, "pn-") {
			continue
		}
		busy = true
		var pid int
		var stamp int64
		var e Extent
		_, err := fmt.Sscanf(name, imageName, &pid, &stamp, &e.Offset, &e.Length)
		check(err)
		require(fmt.Sprintf(imageName, pid, stamp, e.Offset, e.Length) == name, "invalid store device name")
		if e != (Extent{}) {
			require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length%block == 0 && e.Offset <= 1<<44-e.Length, "invalid store metadata")
			metadata = append(metadata, e)
		}
	}
	return busy, metadata
}

// The coordinator already excludes current catalog blocks from retirement.
// Private paths and reused inodes can still refer to older physical copies.
func (m Mounted) publishedPins(metadata []Extent) []Extent {
	return ranges(append(append(metadata, m.Private.blocks()...), m.Reused.blocks()...))
}

type Ack struct {
	Pending bool `json:",omitempty"`
	Round   int
	Pins    []Extent
}

// Fetch candidates outside client.lock, then validate the checkpoint again.
// An interrupted prune can have dropped routes still needed by replay.
func (c Config) pinSnapshot(round int, candidates []Extent) (Request, bool) {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	if !m.active() || m.Round != round || load(c.State+"/pending-view", &pendingView{}) {
		return Request{}, false
	}
	root := c.openRoot(true, false)
	defer unix.Close(root)
	_, metadata := c.activeImages()
	pins := c.storePins(root, candidates, m.publishedPins(metadata))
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
	candidates := prev.Pins
	if prev.Round != m.Round {
		reply := c.rpc(Request{Op: "retired", Since: m.Generation, Round: m.Round}, nil)
		require(reply.Candidates != nil && reply.Candidates.Round == m.Round, "missing retired ranges")
		candidates = reply.Candidates.Pins
	}
	req, ok := c.pinSnapshot(m.Round, candidates)
	if !ok {
		return
	}
	if !prev.Pending && prev.Round == req.Round && slices.Equal(prev.Pins, req.Pins) {
		return
	}
	// The coordinator may commit even if the reply is lost. Persist the
	// smaller scan set first and retry pending reports, including empty ones.
	ack := Ack{Round: req.Round, Pins: req.Pins, Pending: true}
	save(path, ack)
	c.rpc(req, nil)
	ack.Pending = false
	save(path, ack)
}
