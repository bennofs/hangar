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
	Upper      string
	Local      []string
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

// The active upper's root is marked in-use by OverlayFS until its last
// reference disappears. Freeze pending immutable entries under a distinct
// directory root instead of reusing that mount's upper or work directory.
func snapshot(src, dst string) {
	st := must(os.Lstat(src))
	if !st.IsDir() {
		check(os.Link(src, dst))
		return
	}
	check(os.Mkdir(dst, 0755))
	for _, entry := range must(os.ReadDir(src)) {
		snapshot(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name()))
	}
	check(os.Chmod(dst, st.Mode().Perm()))
}
func freeze(m Mounted, dir string, known map[string]bool) []string {
	var result []string
	for _, old := range append([]string{m.Upper}, m.Local...) {
		if old == "" {
			continue
		}
		for _, e := range must(os.ReadDir(old)) {
			if !storePattern.MatchString(prefix+e.Name()) || known[prefix+e.Name()] {
				continue
			}
			if len(result) == 0 {
				check(os.Mkdir(dir, 0755))
				result = []string{dir}
			}
			// The upper shadows older local copies of the same store path.
			snapshot(filepath.Join(old, e.Name()), filepath.Join(dir, e.Name()))
			known[prefix+e.Name()] = true
		}
	}
	return result
}
func bootID() string {
	return strings.TrimSpace(string(must(os.ReadFile("/proc/sys/kernel/random/boot_id"))))
}
func (m Mounted) active() bool { return m.Boot == bootID() }
func (c Config) install(v View) {
	c.installWithDB(v, v.Layers)
}
func (c Config) installWithDB(v View, registrations []Layer) {
	c.rotate(v, registrations, false)
}
func (c Config) rotate(v View, registrations []Layer, prune bool) {
	m := c.mounted()
	boot := bootID()
	active := m.Boot == boot
	if !prune && active && m.Generation == v.Generation {
		return
	}
	require(v.Generation >= m.Generation, "publication rollback")
	old := m
	if v.Reset {
		m.Layers = nil
	}
	m.Layers = append(m.Layers, v.Layers...)
	require(len(m.Layers) <= 9, "need a merged view")
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	var db bytes.Buffer
	known := map[string]bool{}
	for _, l := range registrations {
		if l.DB.Length == 0 {
			continue
		}
		check(unix.Fadvise(int(volume.Fd()), l.DB.Offset, align(l.DB.Length), unix.FADV_DONTNEED))
		b := readAt(volume, l.DB.Offset, l.DB.Length)
		db.Write(b)
		// A deriver may itself have been evicted.
		lines := bytes.Split(b, []byte{'\n'})
		for len(lines) > 1 {
			known[string(lines[0])] = true
			n := must(strconv.Atoi(string(lines[4])))
			lines = lines[5+n:]
		}
	}
	if prune {
		m.Private = retain(volume, Mounted{Private: m.Private}, nil)
	} else if v.Round > m.Round && c.Role != "builder" {
		require(v.Reset, "collection requires a full view")
		m.Private = retain(volume, old, known)
	} else {
		for p := range m.Private {
			if known[p] {
				delete(m.Private, p)
			}
		}
	}
	m.Round = v.Round
	dir := must(os.MkdirTemp(c.State, "mount-"))
	// A published input is no longer pending, even if a different
	// foreground request uploaded it as part of a larger closure.
	if c.Role == "client" {
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if known[prefix+e.Name()] {
				dequeue(c.State, e.Name())
			}
		}
	}
	m.Local = freeze(m, dir+"/frozen", known)
	m.Upper = dir + "/upper"
	check(os.Mkdir(m.Upper, 0755))
	check(os.Mkdir(dir+"/work", 0700))
	ctx := fsopen("overlay")
	defer unix.Close(ctx)
	check(unix.FsconfigSetString(ctx, "lower_root_cache", "on"))
	for _, p := range m.Local {
		check(unix.FsconfigSetString(ctx, "lowerdir+", p))
	}
	if len(m.Private) > 0 {
		fd := c.privateLower(m.Private, m.Round)
		defer unix.Close(fd)
		check(unix.FsconfigSetFd(ctx, "lowerdir+", fd))
	}
	for i := len(m.Layers) - 1; i >= 0; i-- {
		fd := c.lower(m.Layers[i], m.Round, c.Volume, nil)
		defer unix.Close(fd)
		check(unix.FsconfigSetFd(ctx, "lowerdir+", fd))
	}
	// Clone /nix non-recursively so its original store remains available for
	// the guest runtime, without adding a bind mount to the namespace.
	base := must(unix.OpenTree(unix.AT_FDCWD, "/nix", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC))
	defer unix.Close(base)
	original := must(unix.Openat(base, "store", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(original)
	check(unix.FsconfigSetFd(ctx, "lowerdir+", original))
	check(unix.FsconfigSetString(ctx, "upperdir", m.Upper))
	check(unix.FsconfigSetString(ctx, "workdir", dir+"/work"))
	fd := mountFD(ctx, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
	defer unix.Close(fd)
	if !active {
		// MOVE_MOUNT_BENEATH requires a parent other than the namespace root.
		check(unix.Mount(target, target, "", unix.MS_BIND, ""))
		check(unix.Mount("", target, "", unix.MS_PRIVATE, ""))
	}
	const beneath = 0x200
	flags := unix.MOVE_MOUNT_F_EMPTY_PATH
	if active {
		flags |= beneath
	}
	check(unix.MoveMount(fd, "", unix.AT_FDCWD, target, flags))
	if active {
		check(unix.Unmount(target, unix.MNT_DETACH))
	}
	register("local", db.Bytes())
	m.Boot = boot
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
