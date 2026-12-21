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
	check(unix.Fadvise(int(volume.Fd()), e.Offset, align(e.Length), unix.FADV_DONTNEED))
	var trees Trees
	check(stateDecoder.Unmarshal(readAt(volume, e.Offset, e.Length), &trees))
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
func (c Config) privateLower(t Trees, images *imageSet) int {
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
	ctl := must(os.Open("/dev/loop-control"))
	defer ctl.Close()
	id := must(unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE))
	loop := must(os.Open(fmt.Sprintf("/dev/loop%d", id)))
	defer loop.Close()
	check(unix.IoctlLoopConfigure(int(loop.Fd()), &unix.LoopConfig{Fd: uint32(file.Fd()), Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR}}))
	return c.lower(Layer{Meta: Extent{Length: int64(len(data))}, Data: end}, loop.Name(), images, append([]Extent{}, t.blocks()...))
}

// Journal before creating each device, including intermediate mounts that
// may survive an interrupted rotation. A deferred dm removal completes only
// after the last open file, mmap and detached mount releases the device.
type DeviceLease struct {
	Pins []Extent
}

// Serialized by client.lock. Deferred removal keeps the device visible
// through the last detached dirfd, mmap or route, even across a crash.
func (c Config) activeImages() imageSet {
	if c.Role == "builder" {
		return imageSet{}
	}
	check(os.MkdirAll(c.State+"/devices", 0700))
	active := map[string]bool{}
	for _, name := range strings.Fields(run(nil, "dmsetup", "info", "-c", "--noheadings", "-o", "name")) {
		if strings.HasPrefix(name, "pn-") {
			active[name] = true
		}
	}
	var images imageSet
	for _, e := range must(os.ReadDir(c.State + "/devices")) {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := c.State + "/devices/" + e.Name()
		if !active[e.Name()] {
			check(os.Remove(path))
			continue
		}
		var d DeviceLease
		require(load(path, &d) && d.Pins != nil, "missing device footprint")
		images.pins = append(images.pins, d.Pins...)
		images.busy = true
		delete(active, e.Name())
	}
	require(len(active) == 0, "active store device without a lease")
	images.pins = ranges(images.pins)
	return images
}

type imageSet struct {
	pins []Extent
	busy bool
}

// Compare the actual EROFS file blocks and metadata, not the whole
// dm-linear address space. Include earlier images from this same rotation.
func (images *imageSet) add(pins []Extent) {
	require(slices.Equal(subtract(pins, images.pins), pins), "store image overlaps an active device")
	images.pins = ranges(append(images.pins, pins...))
	images.busy = true
}

type Ack struct {
	Pending bool `json:",omitempty"`
	Round   int
	Pins    []Extent
}

func (c Config) pinSnapshot(prev Ack) (Request, bool) {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	if m.Round == 0 || !m.active() {
		return Request{}, false
	}
	if !prev.Pending && prev.Round == m.Round && len(prev.Pins) == 0 {
		return Request{}, false
	}
	images := c.activeImages()
	pins := append(images.pins, m.Private.blocks()...)
	return Request{Op: "pins", Since: m.Generation, Round: m.Round, Pins: ranges(pins)}, true
}

func (c Config) acknowledge() {
	defer lock(c.State + "/ack.lock")()
	path := c.State + "/dax-ack"
	var prev Ack
	load(path, &prev)
	req, ok := c.pinSnapshot(prev)
	if !ok {
		return
	}
	candidates := prev.Pins
	if prev.Round != req.Round {
		reply := c.rpc(Request{Op: "retired", Since: req.Since, Round: req.Round}, nil)
		require(reply.Candidates != nil && reply.Candidates.Round == req.Round, "missing retired ranges")
		candidates = reply.Candidates.Pins
	}
	req.Pins = c.daxPins(candidates, req.Pins)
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
