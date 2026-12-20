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
func retain(volume *os.File, m Mounted, known map[string]bool) Trees {
	candidates := m.Private
	if candidates == nil {
		candidates = Trees{}
	}
	for _, l := range m.Layers {
		for p, t := range index(volume, l) {
			candidates[p] = t
		}
	}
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
func (c Config) privateLower(t Trees, round int) int {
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
	return c.lower(Layer{Meta: Extent{Length: int64(len(data))}, Data: end}, round, loop.Name(), t.blocks())
}

// Journal before creating each device, including intermediate mounts that
// may survive an interrupted rotation. A deferred dm removal completes only
// after the last open file, mmap and detached mount releases the device.
type DeviceLease struct {
	Round int
	Layer Layer
	Pins  []Extent
}

type Ack struct {
	Round int
	Pins  []Extent
}

func (c Config) pinSnapshot() (Request, bool) {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	var prev Ack
	if m.Round == 0 || !m.active() {
		return Request{}, false
	}
	load(c.State+"/ack", &prev)
	if prev.Round == m.Round && len(prev.Pins) == 0 {
		return Request{}, false
	}
	active := map[string]bool{}
	for _, name := range strings.Fields(run(nil, "dmsetup", "info", "-c", "--noheadings", "-o", "name")) {
		active[name] = true
	}
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	pins := m.Private.blocks()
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
		require(load(path, &d), "missing device journal")
		if d.Round < m.Round && d.Layer.Index.Length > 0 {
			d.Pins = append(d.Layer.metadata(), index(volume, d.Layer).blocks()...)
			d.Layer = Layer{}
			save(path, d)
		}
		pins = append(pins, d.Pins...)
	}
	pins = ranges(pins)
	if prev.Round == m.Round && slices.Equal(prev.Pins, pins) {
		return Request{}, false
	}
	return Request{Op: "pins", Since: m.Generation, Round: m.Round, Pins: pins}, true
}
func (c Config) acknowledge() {
	req, ok := c.pinSnapshot()
	if !ok {
		return
	}
	c.rpc(req, nil)
	save(c.State+"/ack", Ack{req.Round, req.Pins})
}
