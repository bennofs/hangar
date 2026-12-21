package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const target = "/nix/store"

type Mounted struct {
	Round      int
	Private    Trees
	Generation int
	Layers     []Layer
	Boot       string
}

func fsopen(kind string) int { return must(unix.Fsopen(kind, unix.FSOPEN_CLOEXEC)) }
func mountFD(ctx int, flags int) int {
	check(unix.FsconfigCreate(ctx))
	return must(unix.Fsmount(ctx, unix.FSMOUNT_CLOEXEC, flags))
}
func (c Config) lower(l Layer, source string, images *imageSet, pins []Extent) int {
	name := fmt.Sprintf("pn-%d-%d-%d", os.Getpid(), l.Meta.Offset, time.Now().UnixNano())
	if c.Role == "builder" {
		// Disposable workers have separate state, including in the VM tests.
		name = "worker-" + name
	} else {
		require(pins != nil, "missing store image footprint")
		images.add(pins)
		save(c.State+"/devices/"+name, DeviceLease{pins})
	}
	sectors := l.Meta.Length / 512
	table := fmt.Sprintf("0 %d linear %s %d\n%d %d linear %s 0", sectors, source, l.Meta.Offset/512, sectors, l.Data/512, c.Volume)
	run(nil, "dmsetup", "create", name, "--readonly", "--table", table)
	defer run(nil, "dmsetup", "remove", "--deferred", name)
	ctx := fsopen("erofs")
	check(unix.FsconfigSetFlag(ctx, "ro"))
	defer unix.Close(ctx)
	minor := run(nil, "dmsetup", "info", "--columns", "--noheadings", "-o", "minor", name)
	check(unix.FsconfigSetString(ctx, "source", "/dev/dm-"+minor))
	if source == c.Volume {
		check(unix.FsconfigSetString(ctx, "dax", "always"))
	}
	return mountFD(ctx, unix.MOUNT_ATTR_RDONLY|unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
}
func (c Config) mounted() Mounted {
	var m Mounted
	load(c.State+"/mounted", &m)
	return m
}

func bootID() string {
	return strings.TrimSpace(string(must(os.ReadFile("/proc/sys/kernel/random/boot_id"))))
}
func (m Mounted) active() bool { return m.Boot == bootID() }

// Validate the registration graph before publication. Self references are
// legal, and references outside this batch are already installed.
func publicationOrder(db []byte) []string {
	refs := map[string][][]byte{}
	lines := bytes.Split(db, []byte{'\n'})
	for len(lines) > 1 {
		require(len(lines) >= 6, "short registration")
		p := string(lines[0])
		pathName(p)
		n := must(strconv.Atoi(string(lines[4])))
		require(n >= 0 && n <= len(lines)-6, "invalid reference count")
		refs[p] = lines[5 : 5+n]
		lines = lines[5+n:]
	}
	var order []string
	visiting := map[string]bool{}
	var visit func(string)
	visit = func(p string) {
		r, ok := refs[p]
		if !ok {
			return
		}
		require(!visiting[p], "cyclic publication")
		visiting[p] = true
		for _, b := range r {
			if q := string(b); q != p {
				visit(q)
			}
		}
		delete(refs, p)
		order = append(order, p)
	}
	for p := range refs {
		visit(p)
	}
	return order
}

// A reset on a live client supplies a catalog for GC plus a separate
// increment. An empty increment means there is nothing new to mount.
func (v View) mountLayers(active bool) []Layer {
	if !active || !v.Reset {
		return v.Layers
	}
	if v.Increment.DB.Length == 0 {
		return nil
	}
	return []Layer{v.Increment}
}

func (c Config) install(v View) { c.rotate(v, false) }

type pendingView struct {
	Boot  string
	View  View
	Prune bool
}

// Finish the exact interrupted increment before asking for a newer one.
// In particular, a catch-up may have different image boundaries.
func (c Config) replay() {
	var p pendingView
	if load(c.State+"/pending-view", &p) && p.Boot == bootID() {
		c.apply(p.View, p.Prune, true)
	}
}

func (c Config) rotate(v View, prune bool) { c.apply(v, prune, false) }

func (c Config) apply(v View, prune, replay bool) {
	m := c.mounted()
	active := m.active()
	if !prune && active && m.Generation == v.Generation {
		if replay {
			check(os.Remove(c.State + "/pending-view"))
		}
		return
	}
	require(v.Generation >= m.Generation, "publication rollback")
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	images := c.activeImages()
	root := c.openRoot(active, images.busy)
	defer unix.Close(root)
	bootBusy := !active && images.busy
	if !replay {
		save(c.State+"/pending-view", pendingView{bootID(), v, prune})
	}
	readDB := func(l Layer) []byte {
		if l.DB.Length == 0 {
			return nil
		}
		check(unix.Fadvise(int(volume.Fd()), l.DB.Offset, align(l.DB.Length), unix.FADV_DONTNEED))
		return readAt(volume, l.DB.Offset, l.DB.Length)
	}
	known := map[string]bool{}
	if active && v.Round > m.Round {
		for _, l := range v.Layers {
			for _, p := range publicationOrder(readDB(l)) {
				known[p] = true
			}
		}
	}
	var db bytes.Buffer
	var order []string
	sources := map[string]Layer{}
	for _, l := range v.mountLayers(active) {
		b := readDB(l)
		for _, p := range publicationOrder(b) {
			order = append(order, p)
			sources[p] = l
			known[p] = true
		}
		db.Write(b)
	}
	var dead []string
	priorPrivate := map[string]bool{}
	for p := range m.Private {
		priorPrivate[p] = true
	}
	collect := v.Round > m.Round && c.Role != "builder"
	if collect || prune {
		retired := m.Private
		if retired == nil {
			retired = Trees{}
		}
		if collect {
			require(v.Reset, "collection requires a full catalog")
			for _, l := range m.Layers {
				for p, n := range index(volume, l) {
					retired[p] = n
				}
			}
		}
		m.Private = retain(retired, known)
		for p := range retired {
			if !known[p] && m.Private[p] == nil {
				dead = append(dead, p)
			}
		}
	} else {
		for p := range m.Private {
			if known[p] {
				delete(m.Private, p)
			}
		}
	}
	var routes []route
	if len(dead) > 0 {
		original := bootstrap()
		defer original.Close()
		routes = c.retireRoutes(int(original.Fd()), dead)
	}
	if !active && len(m.Private) > 0 {
		missing := Trees{}
		for p, n := range m.Private {
			if replay && routed(root, p) {
				routes = append(routes, storeRoute(assertEROFS, p))
			} else {
				missing[p] = n
			}
		}
		if len(missing) > 0 {
			require(!bootBusy, "private image still in use during boot")
			fd := c.privateLower(missing, &images)
			defer unix.Close(fd)
			for p := range missing {
				routes = append(routes, storeRoute(fd, p))
			}
		}
	}
	fds := map[Layer]int{}
	for _, p := range order {
		if (replay || active && (priorPrivate[p] || v.Reset)) && routed(root, p) {
			routes = append(routes, storeRoute(assertEROFS, p))
			continue
		}
		l := sources[p]
		fd, ok := fds[l]
		if !ok {
			require(!bootBusy, "cannot mount boot image while previous images are active")
			var pins []Extent
			if c.Role != "builder" {
				pins = ranges(append(l.metadata(), index(volume, l).blocks()...))
			}
			fd = c.lower(l, c.Volume, &images, pins)
			defer unix.Close(fd)
			fds[l] = fd
		}
		routes = append(routes, storeRoute(fd, p))
	}
	check(updateRoutes(root, routes))
	// A single database transaction publishes the complete mounted closure.
	register("local", db.Bytes())
	if c.Role == "client" {
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if known[prefix+e.Name()] {
				dequeue(c.State, e.Name())
			}
		}
	}
	if v.Reset {
		m.Layers = nil
	}
	m.Layers = append(m.Layers, v.Layers...)
	m.Round = v.Round
	m.Boot = bootID()
	m.Generation = v.Generation
	save(c.State+"/mounted", m)
	check(os.Remove(c.State + "/pending-view"))
}

func (c Config) worker(job Job) {
	c.install(job.View)
	// All dependencies must already be registered. No substituters or other builders.
	args := []string{"nix", "build", "--store", "local", "--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1", "--no-link", job.Drv + "^*"}
	var pending []struct{ DrvPath string }
	check(json.Unmarshal([]byte(run(nil, append(args, "--dry-run", "--json", "--quiet")...)), &pending))
	require(len(pending) == 1 && pending[0].DrvPath == job.Drv, "worker must realise exactly one derivation")
	built := strings.Fields(run(nil, append(args, "--print-out-paths", "--print-build-logs")...))
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	f := must(os.OpenFile(c.Result, os.O_RDWR, 0))
	defer f.Close()
	fmt.Println(pack(f, job.Outputs))
}
