package pasivnix

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type Mounted struct {
	Round      int
	Private    Trees
	Reused     Trees
	Generation int
	Layers     []Layer
	Boot       string
}

type pendingView struct {
	Boot  string
	View  View
	Prune bool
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

func (c Config) install(v View) viewTiming { return c.apply(v, nil, false, false) }

// Install only the selected paths of each layer. The database still
// registers the entire catalog, so nothing outside the selection may be used.
func (c Config) installPaths(v View, selected [][]string) viewTiming {
	require(selected == nil || c.Role == "builder" && len(selected) == len(v.Layers), "invalid path selection")
	return c.apply(v, selected, false, false)
}

// Each call returns the time since the previous one.
func stopwatch() func() time.Duration {
	last := time.Now()
	return func() time.Duration {
		d := time.Since(last)
		last = last.Add(d)
		return d.Round(10 * time.Microsecond)
	}
}

// Where one view installation spent its time.
type viewTiming struct {
	Prepare, Metadata, Mount, Routes, Database, State time.Duration
	Layers, Paths, DatabaseBytes                      int
}

func (t viewTiming) total() time.Duration {
	return t.Prepare + t.Metadata + t.Mount + t.Routes + t.Database + t.State
}

func (t viewTiming) String() string {
	return fmt.Sprintf("view_install=%s view_prepare=%s view_metadata=%s view_mount=%s view_routes=%s view_database=%s view_state=%s view_layers=%d view_paths=%d view_database_bytes=%d",
		t.total(), t.Prepare, t.Metadata, t.Mount, t.Routes, t.Database, t.State, t.Layers, t.Paths, t.DatabaseBytes)
}

// Finish the exact interrupted increment before asking for a newer one.
// In particular, a catch-up may have different image boundaries.
func (c Config) replay() {
	var p pendingView
	if load(c.State+"/pending-view", &p) && p.Boot == bootID() {
		c.apply(p.View, nil, p.Prune, true)
	}
}

func (c Config) rotate(v View, prune bool) { c.apply(v, nil, prune, false) }

// Order matters for recovery. Journal before changing routes, publish all
// names before registering them with Nix, then checkpoint before clearing
// the journal. A replay can start after any one of these steps.
func (c Config) apply(v View, selected [][]string, prune, replay bool) (timing viewTiming) {
	lap := stopwatch()
	m := c.mounted()
	active := m.active()
	if !prune && active && m.Generation == v.Generation {
		if replay {
			check(os.Remove(c.State + "/pending-view"))
		}
		return timing
	}
	require(v.Generation >= m.Generation, "publication rollback")

	volume := c.openMetadata()
	defer volume.Close()
	var bootBusy bool
	if !active {
		bootBusy, _ = c.activeImages()
	}
	root := c.openRoot(active, bootBusy)
	defer unix.Close(root)
	if !replay {
		c.save(c.State+"/pending-view", pendingView{Boot: bootID(), View: v, Prune: prune})
	}

	timing.Prepare = lap()
	databaseReady := false
	installDatabase := func() {
		if active || replay || m.Boot != "" || v.Database == nil || !v.Reset || v.Database.Generation != v.Generation {
			return
		}
		safe(func() {
			v.Database.install(volume, c.State, must(os.ReadFile("/etc/pasiv-nix-registration")), c.durable())
			timing.DatabaseBytes = int(v.Database.Data.Length)
			databaseReady = true
		})
	}
	newRound := v.Round > m.Round
	var pub publication
	if selected != nil {
		// Registering paths one by one reads every derivation. Without the
		// complete database, fall back to installing the whole view.
		installDatabase()
		timing.Database = lap()
	}
	if databaseReady {
		pub = selectPublication(v, selected)
	} else {
		pub = readPublication(volume, v, active, newRound)
	}
	timing.Metadata = lap()
	timing.Layers = len(pub.layers)
	collect := newRound && c.Role != "builder"
	require(!collect || v.Reset, "collection requires a full catalog")
	candidates := c.bootCandidates(m, volume, collect)
	private, dead := retainedPaths(candidates, pub.known, collect, prune)
	if !active {
		m.Reused = nil
	} else if collect {
		maps.DeleteFunc(m.Reused, func(path string, _ *Node) bool { return !pub.known[path] })
	}
	routes := retireRoutes(root, dead)

	if !active {
		missing, existing := privateRoutes(root, private, replay)
		routes = append(routes, existing...)
		if len(missing) > 0 {
			require(!bootBusy, "private image still in use during boot")
			fd, offset := c.privateLower(missing)
			defer unix.Close(fd)
			for path := range missing {
				routes = append(routes, managedRoute(fd, path, offset))
			}
		}
	}

	// Open each required image once. Keep the descriptors alive through
	// the ioctl, which takes its own reference to every published route.
	for _, group := range pub.layers {
		fd := -1
		for _, path := range group.paths {
			_, wasPrivate := m.Private[path]
			reuse := replay || active && (wasPrivate || v.Reset)
			if reuse && routed(root, path) {
				if active && candidates[path] != nil {
					if m.Reused == nil {
						m.Reused = Trees{}
					}
					m.Reused[path] = candidates[path]
				}
				routes = append(routes, storeRoute(assertEROFS, path))
				continue
			}
			if fd < 0 {
				require(!bootBusy, "cannot mount boot image while previous images are active")
				fd = c.lower(group.layer, c.Volume)
				defer unix.Close(fd)
			}
			if c.Role == "builder" {
				routes = append(routes, storeRoute(fd, path))
			} else {
				routes = append(routes, managedRoute(fd, path, group.layer.Meta.Length))
			}
		}
	}
	timing.Mount = lap()
	timing.Paths = len(routes)
	check(updateRoutes(root, routes))
	timing.Routes = lap()
	if selected == nil && (c.Role == "builder" || c.Role == "client" && os.Getenv("PASIV_NIX_FRESH") == "1") {
		installDatabase()
	}
	if !databaseReady {
		register("local", pub.db)
	}
	timing.Database += lap()

	if c.Role == "client" {
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if pub.known[prefix+e.Name()] {
				dequeue(c.State, e.Name())
			}
		}
	}
	if v.Reset {
		m.Layers = nil
	}
	m.Layers = append(m.Layers, v.Layers...)
	m.Private = private
	m.Round = v.Round
	m.Boot = bootID()
	m.Generation = v.Generation
	c.save(c.State+"/mounted", m)
	check(os.Remove(c.State + "/pending-view"))
	timing.State = lap()
	return timing
}

// During a live collection known includes the full catalog for GC. Only
// the incoming layers need routes and Nix registrations.
type publication struct {
	known  map[string]bool
	layers []layerPaths
	db     []byte
}

type layerPaths struct {
	layer Layer
	paths []string
}

func selectPublication(v View, selected [][]string) publication {
	pub := publication{known: map[string]bool{}}
	for i, paths := range selected {
		if len(paths) == 0 {
			continue
		}
		pub.layers = append(pub.layers, layerPaths{v.Layers[i], paths})
		for _, path := range paths {
			pub.known[path] = true
		}
	}
	return pub
}

func readPublication(volume *os.File, v View, active, newRound bool) publication {
	readDB := func(l Layer) []byte {
		if l.DB.Length == 0 {
			return nil
		}
		return readMetadata(volume, l.DB)
	}
	pub := publication{known: map[string]bool{}}
	if active && newRound {
		for _, layer := range v.Layers {
			for _, path := range publicationOrder(readDB(layer)) {
				pub.known[path] = true
			}
		}
	}
	for _, layer := range v.mountLayers(active) {
		db := readDB(layer)
		paths := publicationOrder(db)
		pub.layers = append(pub.layers, layerPaths{layer, paths})
		for _, path := range paths {
			pub.known[path] = true
		}
		pub.db = append(pub.db, db...)
	}
	return pub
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

// Republished paths can have new offsets in the catalog while their
// original inodes remain routed. Reconstruct from the pinned copies
// if a later collection makes them private again.
func (m Mounted) retentionCandidates(volume *os.File, collect bool) Trees {
	if !collect {
		return m.Private
	}
	candidates := Trees{}
	maps.Copy(candidates, m.Private)
	for _, layer := range m.Layers {
		maps.Copy(candidates, index(volume, layer))
	}
	maps.Copy(candidates, m.Reused)
	return candidates
}

func retainedPaths(candidates Trees, known map[string]bool, collect, prune bool) (Trees, []string) {
	if !collect && !prune {
		kept := maps.Clone(candidates)
		maps.DeleteFunc(kept, func(path string, _ *Node) bool { return known[path] })
		return kept, nil
	}
	kept := retain(candidates, known)
	var dead []string
	for path := range candidates {
		if !known[path] && kept[path] == nil {
			dead = append(dead, path)
		}
	}
	return kept, dead
}
