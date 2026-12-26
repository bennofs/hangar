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

// The coordinator keeps the installed root directory allocated until this
// client reports a later round. Private paths are no longer published but
// still in use. Reused paths were published again while routed to older inodes.
type Mounted struct {
	Round      int
	Private    placements
	Reused     placements
	Generation int
	Root       Extent
	Boot       string
	Proposal   int      // undecided in this generation
	Answered   int      // last proposal answered
	Released   []string // may be unregistered until the proposal is decided
}

type placements map[string]placed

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

// Install only the selected paths. The database still registers the entire
// catalog, so nothing outside the selection may be used.
func (c Config) installPaths(v View, selected pathNIDs) viewTiming {
	require(selected == nil || c.Role == "builder", "invalid path selection")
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
	Paths, DatabaseBytes                              int
}

func (t viewTiming) total() time.Duration {
	return t.Prepare + t.Metadata + t.Mount + t.Routes + t.Database + t.State
}

func (t viewTiming) String() string {
	return fmt.Sprintf("view_install=%s view_prepare=%s view_metadata=%s view_mount=%s view_routes=%s view_database=%s view_state=%s view_paths=%d view_database_bytes=%d",
		t.total(), t.Prepare, t.Metadata, t.Mount, t.Routes, t.Database, t.State, t.Paths, t.DatabaseBytes)
}

// Finish the exact interrupted change before asking for a newer one.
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
func (c Config) apply(v View, selected pathNIDs, prune, replay bool) (timing viewTiming) {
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
	root := c.openRoot(active)
	defer unix.Close(root)
	if !replay {
		c.save(c.State+"/pending-view", pendingView{Boot: bootID(), View: v, Prune: prune})
	}

	timing.Prepare = lap()
	databaseReady := false
	installDatabase := func() {
		if active || replay || m.Boot != "" || v.Database == nil || v.Database.Generation != v.Generation {
			return
		}
		safe(func() {
			v.Database.install(volume, c.State, must(os.ReadFile("/etc/pasiv-nix-registration")), c.durable())
			timing.DatabaseBytes = int(v.Database.Data.Length)
			databaseReady = true
		})
	}
	if selected != nil {
		// Registering paths one by one reads every derivation. Without the
		// complete database, fall back to installing the whole view.
		installDatabase()
		timing.Database = lap()
	}

	// A live client only needs the names that changed since its last view.
	// Each boot starts over with the whole directory.
	collect := v.Round > m.Round && c.Role != "builder"
	fresh, gone := selected, pathNIDs{}
	switch {
	case databaseReady:
	case active:
		fresh, gone = rootChanges(volume, m.Root, v.Root)
	default:
		fresh, _ = rootChanges(volume, Extent{}, v.Root)
		if collect {
			gone = c.previousPaths(m, volume)
		}
	}
	previous := maps.Clone(gone)
	maps.DeleteFunc(gone, func(path string, _ uint64) bool { return fresh[path] != 0 })
	require(collect || len(gone) == 0, "paths removed without a collection")
	registered := maps.Clone(fresh)
	if active && len(m.Released) > 0 && v.Proposal != m.Proposal {
		// Another client kept some of the paths released here.
		names, _ := rootChanges(volume, Extent{}, v.Root)
		for _, p := range m.Released {
			if nid := names[p]; nid != 0 {
				registered[p] = nid
			}
		}
	}
	var db []byte
	if !databaseReady && (m.Boot != "" || v.Database == nil) {
		db = readRegistrations(volume, registered)
	}
	timing.Metadata = lap()

	private, dead := c.retainedPaths(m, volume, fresh, gone, collect || prune)
	if !active {
		m.Reused = nil
	}
	for path := range gone {
		delete(m.Reused, path)
	}
	routes := retireRoutes(root, dead)
	mount := -1
	add := func(path string, nid uint64) {
		if mount < 0 {
			mount = c.mountVolume()
		}
		routes = append(routes, inodeRoute(mount, path, nid))
	}
	defer func() {
		if mount >= 0 {
			unix.Close(mount)
		}
	}()
	if !active {
		// If an interrupted attempt reached the ioctl, keep its routes.
		for path, p := range private {
			if replay && routed(root, path) {
				routes = append(routes, storeRoute(assertEROFS, path))
			} else {
				add(path, p.NID)
			}
		}
	}
	for path, nid := range fresh {
		prior, known := placed{}, false
		if active {
			prior, known = m.prior(volume, path, previous[path])
		}
		if (replay || known) && routed(root, path) {
			if known && prior.NID != nid {
				if m.Reused == nil {
					m.Reused = placements{}
				}
				m.Reused[path] = prior
			} else {
				delete(m.Reused, path)
			}
			routes = append(routes, storeRoute(assertEROFS, path))
			continue
		}
		add(path, nid)
	}
	timing.Mount = lap()
	timing.Paths = len(routes)
	check(updateRoutes(root, routes))
	timing.Routes = lap()
	if selected == nil && (c.Role == "builder" || c.Role == "client" && os.Getenv("PASIV_NIX_FRESH") == "1") {
		installDatabase()
	}
	if !databaseReady {
		if db == nil {
			db = readRegistrations(volume, registered)
		}
		register("local", db)
	}
	timing.Database += lap()

	if c.Role == "client" {
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if fresh[prefix+e.Name()] != 0 {
				dequeue(c.State, e.Name())
			}
		}
	}
	if !active {
		m.Answered = 0
	}
	if !active || v.Proposal != m.Proposal {
		m.Released = nil
	}
	m.Proposal = v.Proposal
	m.Private = private
	m.Root = v.Root
	m.Round = v.Round
	m.Boot = bootID()
	m.Generation = v.Generation
	c.save(c.State+"/mounted", m)
	check(os.Remove(c.State + "/pending-view"))
	timing.State = lap()
	return timing
}

func readRegistrations(volume *os.File, paths pathNIDs) []byte {
	var db []byte
	for path, nid := range paths {
		_, record := readObject(volume, nid)
		require(bytes.HasPrefix(record, []byte(path+"\n")), "mismatched store metadata: "+path)
		db = append(db, record...)
	}
	validateRegistrations(db)
	return db
}

// Where the current route of a changed name points, if it had one.
func (m Mounted) prior(volume *os.File, path string, nid uint64) (placed, bool) {
	if p, ok := m.Reused[path]; ok {
		return p, true
	}
	if p, ok := m.Private[path]; ok {
		return p, true
	}
	if nid == 0 {
		return placed{}, false
	}
	p, _ := readObject(volume, nid)
	return p, true
}

// Nix requires an acyclic graph. Self references are legal, and references
// outside this batch are already installed.
func validateRegistrations(db []byte) {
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
	}
	for p := range refs {
		visit(p)
	}
}

// Names from the last boot. After a clean shutdown the old directory may
// already be recycled, but the checkpoint lists its names.
func (c Config) previousPaths(m Mounted, volume *os.File) pathNIDs {
	var v shutdownView
	if load(c.State+"/shutdown", &v) && v.Boot == m.Boot && v.Generation == m.Generation {
		names := pathNIDs{}
		for _, p := range v.Names {
			names[p] = 0
		}
		return names
	}
	require(m.Boot == "" || m.Root.Length > 0, "client state predates this volume layout, start a fresh client")
	names, _ := rootChanges(volume, Extent{}, m.Root)
	return names
}

// Paths outside the new directory stay routed while this VM uses them. A
// collection asks Nix about all removed names, and pruning about the rest.
func (c Config) retainedPaths(m Mounted, volume *os.File, fresh, gone pathNIDs, ask bool) (placements, []string) {
	candidates := map[string]bool{}
	for p := range m.Private {
		if fresh[p] == 0 {
			candidates[p] = true
		}
	}
	for p := range gone {
		candidates[p] = true
	}
	used := candidates
	if ask {
		used = retain(candidates)
	}
	kept := placements{}
	var dead []string
	for p := range candidates {
		if !used[p] {
			dead = append(dead, p)
			continue
		}
		at, ok := m.prior(volume, p, gone[p])
		require(ok && at.NID != 0, "missing data of retained path "+p)
		kept[p] = at
	}
	return kept, dead
}
