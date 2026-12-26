package pasivnix

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// x/sys does not export RESOLVE_CACHED on Linux yet.
const resolveCached = 0x20

func checkCached(t *testing.T, dir int, path string, want unix.Errno) {
	t.Helper()
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: resolveCached}
	fd, err := unix.Openat2(dir, path, &how)
	if err != nil {
		if err != want {
			t.Errorf("openat2 dirfd=%d %s: %v, want %v", dir, path, err, want)
		}
		return
	}
	defer unix.Close(fd)
	if want != 0 {
		t.Errorf("openat2 succeeded for %s, want %v", path, want)
		return
	}
	var got, expected unix.Stat_t
	check(unix.Fstat(fd, &got))
	check(unix.Fstatat(dir, path, &expected, 0))
	require(got.Mode&unix.S_IFMT == unix.S_IFREG && got.Ino == expected.Ino && got.Dev == expected.Dev, "openat2 resolved wrong file")
}

// PN_GUEST_ONLY=bench boots a disposable VM with a blank, writable arena.
// Keep the original fsmount fd for both publication and direct lookup.
func TestGuestPaths(t *testing.T) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" || !strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.bench") {
		t.Skip("requires disposable benchmark guest")
	}
	withGuestPaths(t, benchmarkPaths)
}

func withGuestPaths(t *testing.T, run func(*testing.T, int, int, string, string, route)) {
	c := Config{State: "/state", Volume: "/dev/pmem0", Role: "client"}
	defer lock(c.State + "/client.lock")()
	s := openStore(c)
	defer s.f.Close()
	name := strings.Repeat("a", 32) + "-paths"
	deep := strings.Repeat("level/", 16) + "file"
	tmp := t.TempDir()
	check(os.MkdirAll(filepath.Dir(tmp+"/"+deep), 0755))
	for _, path := range []string{"file", deep} {
		check(os.WriteFile(tmp+"/"+path, []byte("data"), 0444))
	}
	check(os.Symlink("file", tmp+"/link"))
	other := name + "-churn"
	cold := prefix + name + "-cold"
	subtree := prefix + name + "-subtree"
	s.publish(map[string]*Object{
		prefix + name: s.local(tmp), prefix + other: s.local(tmp),
		cold: s.local(tmp + "/file"), subtree: s.local(tmp),
	})
	nids := publishedPaths(s)
	direct := -1
	publish := func(path string) route { return inodeRoute(direct, path, nids[path]) }
	testPreboot(t, s, subtree, false)
	root := c.storeRoot()
	defer unix.Close(root)
	testPreboot(t, s, subtree, true)
	volume := c.openMetadata()
	defer volume.Close()
	direct = c.mountVolume()
	check(updateRoutes(root, []route{publish(prefix + name)}))
	upper := must(unix.Openat(root, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(upper)
	run(t, direct, upper, name, deep, publish(prefix+other))
	// Neither the file nor the descendants of this directory have been read.
	check(updateRoutes(root, []route{publish(cold), publish(subtree)}))
	held := must(os.Open(cold))
	defer held.Close()
	dir := must(os.Open(subtree))
	defer dir.Close()
	wait := func(want []Extent) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := c.storePins(root, nil)
			if slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("StoreFS pins %v, want %v", got, want)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	pins := func(paths ...string) []Extent {
		held := placements{}
		for _, p := range paths {
			held[p], _ = readObject(volume, nids[p])
		}
		return held.extents()
	}
	// Live publications contribute no kernel pins. Removing them pins
	// their metadata and data until the last inode is gone.
	wait(nil)
	check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+name), storeRoute(dropRoute, cold), storeRoute(dropRoute, subtree)}))
	wait(pins(cold, subtree))
	child := os.NewFile(uintptr(must(unix.Openat(int(dir.Fd()), deep, unix.O_RDONLY, 0))), deep)
	require(string(readAt(child, 0, 4)) == "data", "unfaulted subtree lost its data")
	check(child.Close())
	check(dir.Close())
	wait(pins(cold))
	require(string(readAt(held, 0, 4)) == "data", "unfaulted file lost its data")
	check(held.Close())
	wait(nil)
	testRecycledMetadata(t, s, root, direct, publish(cold), cold)
	check(unix.Close(direct))
}

// Another VM can reuse the blocks of a removed path for a new one with the
// same inode number. This VM still has the old inode in its page cache.
// Write through a partition, which has a page cache of its own.
func testRecycledMetadata(t *testing.T, s *Store, root, direct int, cold route, path string) {
	t.Helper()
	check(updateRoutes(root, []route{cold}))
	require(string(must(os.ReadFile(path))) == "data", "wrong old data")
	check(updateRoutes(root, []route{storeRoute(dropRoute, path)}))
	meta := s.Objects[path].Meta
	src := t.TempDir() + "/file"
	check(os.WriteFile(src, []byte("replaced"), 0444))
	data := objectImage(path, s.local(src)).place(meta.Offset)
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

	cached := must(os.Open(s.Volume))
	defer cached.Close()
	require(!slices.Equal(readAt(cached, meta.Offset, meta.Length), data), "expected a stale page cache")
	check(updateRoutes(root, []route{cold}))
	require(string(must(os.ReadFile(path))) == "replaced", "read stale metadata")
	check(updateRoutes(root, []route{storeRoute(dropRoute, path)}))
}

// The initrd helper finds the runtime through its release directory.
func testPreboot(t *testing.T, s *Store, path string, mounted bool) {
	t.Helper()
	r := Release{Meta: s.releaseDirectory(map[string]bool{path: true})}
	s.updateRoot(nil, nil, &r)
	s.nextGeneration(nil)
	s.commitCatalog(nil, false)
	s.announce()
	script := `set -e; /preboot "$1" "$2" "$3" 0; [ "$(ls /nix/store)" = "$4" ]; [ "$(cat "/nix/store/$4/file")" = data ]`
	if mounted {
		// The routes stay in this namespace, next to StoreFS housekeeping.
		script = `set -e; /preboot "$1" "$2" "$3" 0; [ "$(cat "/nix/store/$4/file")" = data ]; rm /run/pasiv-store-premounted`
	}
	args := []string{"sh", "-c", script, "sh", s.Volume, fmt.Sprint(r.Meta.Offset), fmt.Sprint(r.Meta.Length), path[len(prefix):]}
	if !mounted {
		args = append([]string{"unshare", "-m"}, args...)
	}
	started := exec.Command(args[0], args[1:]...)
	if out, err := started.CombinedOutput(); err != nil {
		t.Fatalf("preboot: %v %s", err, out)
	}
}

func benchmarkPaths(t *testing.T, direct, upper int, name, deep string, churn route) {
	other := name + "-churn"
	root := must(unix.Openat(upper, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	const baseline = "/state/native-ext4"
	check(os.Mkdir(baseline, 0755))
	for _, parent := range []string{target, baseline} {
		dir := parent + "/" + name + "-local"
		check(os.Mkdir(dir, 0755))
		check(os.WriteFile(dir+"/file", []byte("data"), 0644))
	}
	local := must(unix.Open(baseline, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(local)

	// Each pair alternates which filesystem runs first. Report all samples
	// and their medians, never a timing-dependent pass/fail threshold.
	const samples, ops = 11, 100000
	require(runtime.GOMAXPROCS(0) >= 2, "benchmark needs two vCPUs")
	t.Logf("workers=1 or 2 GOMAXPROCS=%d samples=%d statx calls/sample=%d", runtime.GOMAXPROCS(0), samples, ops)
	for _, tc := range []struct {
		label, path string
		want        unix.Errno
		workers     int
	}{
		{"warm", name + "/file", 0, 1},
		{"symlink", name + "/link", 0, 1},
		{"ext4", name + "-local/file", 0, 1},
		{"negative", name + "/missing", unix.ENOENT, 1},
		{"root-negative", name + "-missing", unix.ENOENT, 1},
		{"deep", name + "/" + deep, 0, 1},
		{"parallel", name + "/file", 0, 2},
	} {
		fds := [2]int{direct, upper}
		if tc.label == "ext4" {
			fds[0] = local
		}
		var times [2][]int64
		for _, fd := range fds {
			measureStatx(fd, tc.path, tc.want, tc.workers, 1000)
			checkCached(t, fd, tc.path, tc.want)
		}
		for i := range samples {
			for j := range fds {
				which := (i + j) % 2
				ns := measureStatx(fds[which], tc.path, tc.want, tc.workers, ops)
				times[which] = append(times[which], ns)
			}
		}
		t.Logf("%s statx ns/op direct=%v routed=%v", tc.label, times[0], times[1])
		var ratios []float64
		for i := range samples {
			ratios = append(ratios, float64(times[1][i])/float64(times[0][i]))
		}
		slices.Sort(ratios)
		for _, series := range times {
			slices.Sort(series)
		}
		a, b := times[0][samples/2], times[1][samples/2]
		t.Logf("%s median direct=%d routed=%d paired-ratio=%.3f", tc.label, a, b, ratios[samples/2])
	}
	// Exercise concurrent lookup while the root table changes. A lookup
	// racing removal may observe either state, never another object or error.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 20000 {
				var st unix.Statx_t
				err := unix.Statx(upper, other+"/"+deep, 0, unix.STATX_BASIC_STATS, &st)
				if err != unix.ENOENT && (err != nil || st.Size != 4 || st.Mode&unix.S_IFMT != unix.S_IFREG) {
					t.Errorf("racing lookup returned size=%d mode=%o err=%v", st.Size, st.Mode, err)
					return
				}
			}
		}()
	}
	close(start)
	previous := -1
	var st unix.Statx_t
	for range 500 {
		check(updateRoutes(root, []route{churn}))
		if previous >= 0 {
			check(unix.Statx(previous, deep, 0, unix.STATX_BASIC_STATS, &st))
			require(st.Size == 4, "lost snapshot after republication")
			check(unix.Close(previous))
		}
		previous = must(unix.Openat(upper, other, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
		check(unix.Statx(previous, "file", 0, unix.STATX_BASIC_STATS, &st))
		check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+other)}))
		require(unix.Statx(upper, other, 0, unix.STATX_BASIC_STATS, &st) == unix.ENOENT, "stale positive lookup")
		check(unix.Statx(previous, "file", 0, unix.STATX_BASIC_STATS, &st))
		require(st.Size == 4, "lost cached snapshot after retirement")
	}
	check(unix.Close(previous))
	wg.Wait()
}

func measureStatx(fd int, path string, want unix.Errno, workers, ops int) int64 {
	// Prepare the C string outside the timed loop and avoid allocations
	// and Go scheduler transitions around this short cached syscall.
	p := must(unix.BytePtrFromString(path))
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(workers)
	done.Add(workers)
	for range workers {
		go func() {
			defer done.Done()
			var st unix.Statx_t
			ready.Done()
			<-start
			for range ops / workers {
				_, _, errno := unix.RawSyscall6(unix.SYS_STATX, uintptr(fd), uintptr(unsafe.Pointer(p)), 0, unix.STATX_BASIC_STATS, uintptr(unsafe.Pointer(&st)), 0)
				if errno != want || (errno == 0 && (st.Size != 4 || st.Mode&unix.S_IFMT != unix.S_IFREG)) {
					panic("unexpected statx result")
				}
			}
			runtime.KeepAlive(p)
		}()
	}
	ready.Wait()
	begin := time.Now()
	close(start)
	done.Wait()
	return time.Since(begin).Nanoseconds() / int64(ops)
}
