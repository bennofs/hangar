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
// client reports a later round.
type Mounted struct {
	Round      int
	Generation int
	Root       Extent
	Boot       string
	Proposal   int      // undecided in this generation
	Answered   int      // last proposal answered
	Released   []string // may be unregistered until the proposal is decided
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
	Prepare, Mount, Metadata, Database, State time.Duration
	DatabaseBytes                             int
}

func (t viewTiming) total() time.Duration {
	return t.Prepare + t.Mount + t.Metadata + t.Database + t.State
}

func (t viewTiming) String() string {
	return fmt.Sprintf("view_install=%s view_prepare=%s view_mount=%s view_metadata=%s view_database=%s view_state=%s view_database_bytes=%d",
		t.total(), t.Prepare, t.Mount, t.Metadata, t.Database, t.State, t.DatabaseBytes)
}

// Show a view's root directory in the store, then register its paths with
// Nix. Every step can be repeated. After a crash the saved state still
// describes the previous view, so the next attempt covers all changes since.
func (c Config) install(v View) (timing viewTiming) {
	lap := stopwatch()
	m := c.mounted()
	active := m.active()
	if active && m.Generation == v.Generation {
		return
	}
	require(v.Generation >= m.Generation, "publication rollback")
	volume := c.openMetadata()
	defer volume.Close()
	root := c.openRoot(active)
	defer unix.Close(root)
	timing.Prepare = lap()

	if v.Root.Length > 0 {
		mount := c.mountVolume()
		defer unix.Close(mount)
		reload(root, mount, uint64(v.Root.Offset/inodeSlot))
	}
	timing.Mount = lap()

	// A pristine disk can start with a complete database.
	complete := false
	fresh := c.Role == "builder" || c.Role == "client" && os.Getenv("PASIV_NIX_FRESH") == "1"
	if fresh && m.Boot == "" && v.Database != nil && v.Database.Generation == v.Generation {
		safe(func() {
			v.Database.install(volume, c.State, must(os.ReadFile("/etc/pasiv-nix-registration")), c.durable())
			timing.DatabaseBytes = int(v.Database.Data.Length)
			complete = true
		})
	}
	timing.Database = lap()
	if !complete {
		c.registerChanges(m, v, volume, lap, &timing)
	}

	if !active {
		m.Answered = 0
	}
	if !active || v.Proposal != m.Proposal {
		m.Released = nil
	}
	m.Proposal = v.Proposal
	m.Root = v.Root
	m.Round = v.Round
	m.Boot = bootID()
	m.Generation = v.Generation
	c.save(c.State+"/mounted", m)
	timing.State = lap()
	return
}

// A live client only needs the names that changed since its last view. Each
// boot registers the whole directory again.
func (c Config) registerChanges(m Mounted, v View, volume *os.File, lap func() time.Duration, timing *viewTiming) {
	collected := v.Round > m.Round && c.Role != "builder"
	var added, gone pathNIDs
	if m.active() {
		added, gone = rootChanges(volume, m.Root, v.Root)
	} else {
		added, _ = rootChanges(volume, Extent{}, v.Root)
		if collected {
			gone = c.previousPaths(m, volume)
		}
	}
	maps.DeleteFunc(gone, func(path string, _ uint64) bool { return added[path] != 0 })
	require(collected || len(gone) == 0, "paths removed without a collection")
	registered := maps.Clone(added)
	if m.active() && len(m.Released) > 0 && v.Proposal != m.Proposal {
		// Another client kept some of the paths released here.
		names, _ := rootChanges(volume, Extent{}, v.Root)
		for _, p := range m.Released {
			if nid := names[p]; nid != 0 {
				registered[p] = nid
			}
		}
	}
	db := readRegistrations(volume, registered)
	timing.Metadata = lap()
	register("local", db)
	c.unregister(gone)
	timing.Database += lap()

	if c.Role == "client" {
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if added[prefix+e.Name()] != 0 {
				dequeue(c.State, e.Name())
			}
		}
	}
}

// A running client already did this when it answered the proposal. The
// coordinator doesn't wait for a stopped one, but keeps the paths it reported.
func (c Config) unregister(gone pathNIDs) {
	candidates := map[string]bool{}
	for p := range gone {
		candidates[p] = true
	}
	for p := range collectPaths("--retire", candidates) {
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "pasiv-nix: lost a store path in use:", p)
		}
	}
}

func readRegistrations(volume *os.File, paths pathNIDs) []byte {
	var db []byte
	for path, nid := range paths {
		record := readRecord(volume, nid)
		require(bytes.HasPrefix(record, []byte(path+"\n")), "mismatched store metadata: "+path)
		db = append(db, record...)
	}
	validateRegistrations(db)
	return db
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
