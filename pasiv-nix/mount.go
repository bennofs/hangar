package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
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
func (c Config) lower(l Layer, round int, source string, pins []Extent) int {
	name := fmt.Sprintf("pn-%d-%d-%d", os.Getpid(), l.Meta.Offset, time.Now().UnixNano())
	if (l.Index.Length > 0 || source != c.Volume) && c.Role != "builder" {
		check(os.MkdirAll(c.State+"/devices", 0700))
		save(c.State+"/devices/"+name, DeviceLease{round, l, pins})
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

// Each path is materialised before its referrers. Self references are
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

func (c Config) install(v View) { c.rotate(v, false) }

func (c Config) rotate(v View, prune bool) {
	m := c.mounted()
	active := m.active()
	if !prune && active && m.Generation == v.Generation {
		return
	}
	require(v.Generation >= m.Generation, "publication rollback")
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	if !active {
		c.storeRoot()
	}
	layers := v.Layers
	if active && v.Reset {
		// Never mount a merged image over an active DAX store.
		layers = nil
		if v.Increment.DB.Length > 0 {
			layers = []Layer{v.Increment}
		}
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
	for _, l := range layers {
		b := readDB(l)
		for _, p := range publicationOrder(b) {
			order = append(order, p)
			sources[p] = l
			known[p] = true
		}
		db.Write(b)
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
				removePath(p)
			}
		}
	} else {
		for p := range m.Private {
			if known[p] {
				delete(m.Private, p)
			}
		}
	}
	if !active && len(m.Private) > 0 {
		fd := c.privateLower(m.Private, v.Round)
		defer unix.Close(fd)
		for p := range m.Private {
			bindPath(fd, p)
		}
	}
	fds := map[Layer]int{}
	// Deltas are chronological and each references only itself or earlier deltas.
	for _, p := range order {
		if mountedEROFS(p) {
			continue
		}
		l := sources[p]
		fd, ok := fds[l]
		if !ok {
			fd = c.lower(l, v.Round, c.Volume, nil)
			defer unix.Close(fd)
			fds[l] = fd
		}
		bindPath(fd, p)
	}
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

// Give the VM one stable writable directory for local Nix inputs. Clone
// /nix without submounts so only the image's bootstrap runtime is inherited.
func (c Config) storeRoot() {
	if c.Role == "builder" {
		// Isolate the worker before covering any inherited shared store.
		check(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	}
	dir := c.State + "/store"
	check(os.MkdirAll(dir, 0755))
	base := must(unix.OpenTree(unix.AT_FDCWD, "/nix", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC))
	defer unix.Close(base)
	original := must(unix.Openat(base, "store", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	root := os.NewFile(uintptr(original), "bootstrap")
	defer root.Close()
	names := must(root.Readdirnames(-1))
	if !os.SameFile(must(os.Stat(dir)), must(os.Stat(target))) {
		check(unix.Mount(dir, target, "", unix.MS_BIND, ""))
		check(unix.Mount("", target, "", unix.MS_PRIVATE, ""))
		// Stock Nix unshares its mount namespace before evaluation. Propagate
		// new binds to those already-running evaluators.
		if c.Role == "client" {
			check(unix.Mount("", target, "", unix.MS_SHARED, ""))
		}
	}
	for _, name := range names {
		if storePattern.MatchString(prefix + name) {
			bindPath(original, prefix+name)
		}
	}
}

func mountedEROFS(p string) bool {
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return false
	}
	check(err)
	if st.Mode()&os.ModeSymlink != 0 {
		return false
	}
	var fs unix.Statfs_t
	check(unix.Statfs(p, &fs))
	return fs.Type == 0xe0f5e1e2
}

func bindPath(root int, p string) {
	pathName(p)
	name := filepath.Base(p)
	var src unix.Stat_t
	check(unix.Fstatat(root, name, &src, unix.AT_SYMLINK_NOFOLLOW))
	if src.Mode&unix.S_IFMT == unix.S_IFLNK {
		// Ordinary bind mounts follow symlinks. Preserve the literal target.
		buf := make([]byte, block)
		n := must(unix.Readlinkat(root, name, buf))
		require(n < len(buf), "long symlink")
		if existing, err := os.Readlink(p); err == nil {
			require(existing == string(buf[:n]), "conflicting symlink")
		} else {
			check(os.Symlink(string(buf[:n]), p))
		}
		return
	}
	dir := src.Mode&unix.S_IFMT == unix.S_IFDIR
	require(dir || src.Mode&unix.S_IFMT == unix.S_IFREG, "invalid bind source")
	if st, err := os.Lstat(p); os.IsNotExist(err) {
		if dir {
			check(os.Mkdir(p, 0555))
		} else {
			check(must(os.OpenFile(p, os.O_CREATE|os.O_EXCL, 0444)).Close())
		}
	} else {
		check(err)
		require(dir && st.IsDir() || !dir && st.Mode().IsRegular(), "conflicting mountpoint")
	}
	fd := must(unix.OpenTree(root, name, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_SYMLINK_NOFOLLOW))
	defer unix.Close(fd)
	check(unix.MoveMount(fd, "", unix.AT_FDCWD, p, unix.MOVE_MOUNT_F_EMPTY_PATH))
}

func removePath(p string) {
	pathName(p)
	if mountedEROFS(p) {
		check(unix.Unmount(p, unix.MNT_DETACH))
	}
	// Leave any underlying bootstrap bind in place.
	var st, parent unix.Statx_t
	check(unix.Statx(unix.AT_FDCWD, target, 0, unix.STATX_MNT_ID, &parent))
	err := unix.Statx(unix.AT_FDCWD, p, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &st)
	if err == unix.ENOENT {
		return
	}
	check(err)
	if st.Mnt_id == parent.Mnt_id {
		check(os.RemoveAll(p))
	}
}
