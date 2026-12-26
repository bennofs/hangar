package pasivnix

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func skipUnlessGuest(t *testing.T, mode string) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" || !strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn."+mode) {
		t.Skip("requires disposable " + mode + " guest")
	}
	t.Setenv("NIX_STATE_DIR", "/state/nix-state")
}

func guestInode(path string) uint64 {
	var st unix.Stat_t
	check(unix.Lstat(path, &st))
	return st.Ino
}

// Objects of the volume have inode numbers above 32 bits, local files don't.
func isLocal(path string) bool { return guestInode(path)>>32 == 0 }

func visible(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func registered(path string) bool {
	return exec.Command("nix-store", "--check-validity", path).Run() == nil
}

func checkStoreMount(t *testing.T) {
	t.Helper()
	var mounts []string
	for _, line := range strings.Split(string(must(os.ReadFile("/proc/self/mountinfo"))), "\n") {
		if fields := strings.Fields(line); len(fields) > 4 && strings.HasPrefix(fields[4]+"/", prefix) {
			mounts = append(mounts, line)
		}
	}
	if len(mounts) != 1 || !strings.Contains(mounts[0], " - extrofs ") {
		t.Fatalf("expected one extrofs at %s: %q", target, mounts)
	}
	var fs unix.Statfs_t
	check(unix.Statfs(target, &fs))
	require(fs.Flags&(unix.ST_NOSUID|unix.ST_NODEV) == unix.ST_NOSUID|unix.ST_NODEV, "unsafe store mount flags")
}

// Pasiv tests extrofs on its own. This test covers what the client does with
// it, on one VM that also plays the coordinator.
func TestGuestStore(t *testing.T) {
	skipUnlessGuest(t, "vfs")
	c := Config{State: "/state", Volume: "/dev/pmem0", Role: "client"}
	s := openStore(c)
	defer s.f.Close()
	s.Clients = []string{"client"}
	check(os.Mkdir(c.State+"/queue", 0700))
	check(os.Mkdir(c.State+"/builders", 0700))
	file, image, kept := testPath("a", "file"), testPath("b", "image"), testPath("c", "kept")
	check(os.WriteFile("/tmp/file", []byte("data"), 0444))
	s.publish(map[string]*Object{file: s.local("/tmp/file"), image: s.local("/etc/fixtures.erofs"), kept: s.local("/tmp/file")})
	first := s.view()

	t.Log("boot helper without a mounted store")
	testPreboot(t, s, file, false)

	t.Log("mount and install")
	check(os.Chown(target, 123, 456))
	check(unix.Chmod(target, 01775))
	c.install(s.view())
	checkStoreMount(t)
	var st unix.Stat_t
	check(unix.Stat(target, &st))
	require(st.Uid == 123 && st.Gid == 456 && st.Mode&07777 == 01775, "lost owner or mode of the store")
	require(string(must(os.ReadFile(file))) == "data" && !isLocal(file) && registered(file), "missing published path")
	client := must(exec.LookPath("pasiv-nix-client"))
	check(os.Symlink(filepath.Join(filepath.Dir(client), "../libexec"), "/libexec"))
	require(isLocal(must(filepath.EvalSymlinks(client))), "bootstrap tools are not local")

	t.Log("boot helper with a mounted store")
	testPreboot(t, s, file, true)
	require(!visible(kept), "release shows other paths")
	c.install(s.view())
	require(visible(kept), "view does not replace the release")
	checkStoreMount(t)

	t.Log("evict paths in use")
	root := c.openRoot(true)
	fd := must(os.Open(file))
	loop := loopEROFS(image)
	evicted := map[string]*Object{file: s.Objects[file], image: s.Objects[image]}
	s.collectLocked([]string{kept})
	c.install(s.view())
	for p := range evicted {
		require(!visible(p) && !registered(p), "evicted path is still there")
	}
	require(visible(kept) && registered(kept), "lost a live path")
	extents := func(paths ...string) (xs []Extent) {
		for _, p := range paths {
			xs = append(append(xs, evicted[p].Meta), Trees{p: evicted[p].Tree}.blocks()...)
		}
		return ranges(xs)
	}
	wait := func(want []Extent) {
		t.Helper()
		var got []Extent
		for range 100 {
			if got = inUse(root, s.pool().Retired); slices.Equal(got, want) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("blocks in use %v, want %v", got, want)
	}
	wait(extents(file, image))
	inner := must(unix.Openat(loop, "file", unix.O_RDONLY, 0))
	check(unix.Close(inner))
	check(unix.Close(loop))
	wait(extents(file))
	require(string(readAt(fd, 0, 4)) == "data", "open file lost its data")
	check(fd.Close())
	wait(nil)

	testRecycledMetadata(t, c, s, root, evicted[file].Meta, file, first)
	check(unix.Close(root))
	testGuestReboot(t, c, s, kept)
}

// Another VM can reuse the blocks of a removed path for a new one with the
// same inode number. This VM still has the old inode in its page cache.
// Write through a partition, which has a page cache of its own.
func testRecycledMetadata(t *testing.T, c Config, s *Store, root int, meta Extent, path string, v View) {
	t.Log("reuse blocks behind the page cache")
	show := func(v View) {
		mount := c.mountVolume()
		defer unix.Close(mount)
		reload(root, mount, uint64(v.Root.Offset/inodeSlot))
	}
	// Nothing reused the blocks of the old root directory.
	show(v)
	require(string(must(os.ReadFile(path))) == "data", "wrong old data")
	show(s.view())
	check(os.WriteFile("/tmp/replacement", []byte("replaced"), 0444))
	data := objectImage(path, s.local("/tmp/replacement")).place(meta.Offset)
	check(s.f.Sync())
	require(int64(len(data)) == meta.Length, "different metadata size")

	part := unix.BlkpgPartition{Start: meta.Offset, Length: meta.Length, Pno: 1}
	arg := unix.BlkpgIoctlArg{Op: unix.BLKPG_ADD_PARTITION, Datalen: int32(unsafe.Sizeof(part)), Data: (*byte)(unsafe.Pointer(&part))}
	partition := func() {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, s.f.Fd(), unix.BLKPG, uintptr(unsafe.Pointer(&arg)))
		require(errno == 0, "BLKPG: "+errno.Error())
	}
	partition()
	var f *os.File
	for i := 0; ; i++ {
		var err error
		if f, err = os.OpenFile(s.Volume+"p1", os.O_RDWR|unix.O_DIRECT, 0); err == nil {
			break
		}
		require(i < 100, "missing partition")
		time.Sleep(10 * time.Millisecond)
	}
	buf := alignedBytes(meta.Length)
	copy(buf, data)
	put(f, 0, buf)
	check(f.Close())
	arg.Op = unix.BLKPG_DEL_PARTITION
	partition()

	show(v)
	require(string(must(os.ReadFile(path))) == "replaced", "read stale metadata")
	show(s.view())
}

// While a VM is stopped, a collection can evict paths that its Nix database
// still has. Local files are only on its own disk.
func testGuestReboot(t *testing.T, c Config, s *Store, kept string) {
	t.Log("reboot")
	instantiate := func(name, extra string) string {
		return run(nil, "nix-instantiate", "--store", "local", "-E",
			`derivation {name="`+name+`";system="x";builder="/bin/sh";`+extra+`}`)
	}
	evicted := instantiate("evicted", "")
	referrer := instantiate("referrer", `src=derivation {name="evicted";system="x";builder="/bin/sh";};`)
	rooted, unused := instantiate("rooted", ""), instantiate("unused", "")
	check(os.Symlink(rooted, "/state/nix-state/gcroots/rooted"))

	m := c.mounted()
	m.Boot = "previous"
	save(c.State+"/mounted", m)
	save(c.State+"/shutdown", shutdownView{Boot: m.Boot, Generation: m.Generation, Names: []string{evicted, rooted, kept}})
	check(unix.Unmount(target, 0))
	s.collectLocked([]string{kept})
	c.install(s.view())
	checkStoreMount(t)
	for _, p := range []string{evicted, referrer} {
		require(!visible(p) && !registered(p), "kept a dead path: "+p)
	}
	for _, p := range []string{kept, rooted, unused} {
		require(visible(p) && registered(p), "lost a path: "+p)
	}

	t.Log("collect local paths")
	c.prune()
	require(!visible(unused) && !registered(unused), "kept unused local path")
	require(visible(rooted) && registered(kept), "pruned a path in use")
}

// The initrd helper finds the runtime through its release directory.
func testPreboot(t *testing.T, s *Store, path string, mounted bool) {
	t.Helper()
	r := Release{Meta: s.releaseDirectory(map[string]bool{path: true})}
	commitRelease(s, r)
	script := `set -e; /preboot "$1" "$2" "$3" 0; [ "$(cat "/nix/store/$4/file" 2>/dev/null || cat "/nix/store/$4")" = data ]`
	args := []string{"sh", "-c", script, "sh", s.Volume, fmt.Sprint(r.Meta.Offset), fmt.Sprint(r.Meta.Length), path[len(prefix):]}
	if !mounted {
		args[2] += `; [ "$(ls /nix/store)" = "$4" ]`
		args = append([]string{"unshare", "-m"}, args...)
	}
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("preboot: %v %s", err, out)
	}
}

func commitRelease(s *Store, r Release) {
	s.updateRoot(nil, nil, &r)
	s.nextGeneration(nil)
	check(s.f.Sync())
	s.commitCatalog(nil, false)
	s.announce()
}

// Start like a clone of the seed VM. Its checkpoint has an empty store mounted,
// and the boot helper attaches the runtime after the restore. Clones don't
// share /run, but the workers in this test do.
const bootSeed = `
truncate -s 2G "$1/store.img"
mkfs.ext4 -q -F "$1/store.img"
loop=$(losetup -f --show "$1/store.img")
mount -t extrofs -o nosuid,nodev "$loop" /nix/store
losetup -d "$loop"
read -r _ _ meta size end _ < /run/pasiv-boot
# The coordinator's unwritten blocks in this VM's page cache prevent a reload.
for try in 1 2 3 4 5; do
    sync
    flock /run/preboot.lock /preboot /dev/pmem0 "$meta" "$size" "$end" && break
done
`

// Publish this guest's tools as the current release, for managed VMs.
func publishRuntime(c Config) {
	c.Role = ""
	s := openStore(c)
	defer s.f.Close()
	runtime := testPath("d", "runtime")
	objects := map[string]*Object{}
	var tools []string
	for _, e := range must(os.ReadDir(target)) {
		if p := prefix + e.Name(); storePattern.MatchString(p) && s.Objects[p] == nil {
			objects[p] = s.local(p)
			tools = append(tools, p)
		}
	}
	objects[runtime] = s.local("/etc/group")
	objects[runtime].Refs = tools
	s.publish(objects)
	s.Current = Release{ID: runtime, Runtime: runtime, Meta: s.releaseDirectory(s.closure([]string{runtime}))}
	commitRelease(s, s.Current)
	check(os.WriteFile("/run/pasiv-boot", []byte(s.Current.descriptor()+"\n"), 0600))
}
