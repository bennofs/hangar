package main

import (
	"os"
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

func checkCached(t *testing.T, dir int, path string, want unix.Errno, storeSymlink bool) {
	t.Helper()
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: resolveCached}
	fd, err := unix.Openat2(dir, path, &how)
	if err == unix.EAGAIN && storeSymlink && os.Getenv("PN_UNPATCHED_GUEST") == "1" {
		t.Logf("%s: RESOLVE_CACHED returned EAGAIN on unpatched guest, symlink fast path unverified", path)
		how.Resolve = 0
		fd, err = unix.Openat2(dir, path, &how)
	}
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

func withGuestPaths(t *testing.T, run func(*testing.T, int, int, string, string)) {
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
	s.publish(map[string]*Object{prefix + name: s.local(tmp), prefix + other: s.local(tmp)})
	l := s.Merged
	images := c.activeImages()
	require(!images.busy, "expected a fresh VM")
	root := c.storeRoot()
	defer unix.Close(root)
	direct := c.lower(l, c.Volume, &images, ranges(append(l.metadata(), index(s.f, l).blocks()...)))
	check(updateRoutes(root, []route{storeRoute(direct, prefix+name)}))
	upper := must(unix.Openat(root, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(upper)
	run(t, direct, upper, name, deep)
	held := must(unix.Openat(upper, name+"/file", unix.O_RDONLY, 0))
	check(unix.Close(direct))
	check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+name)}))
	require(c.activeImages().busy, "open file lost device lease")
	check(unix.Close(held))
	deadline := time.Now().Add(5 * time.Second)
	for c.activeImages().busy && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	require(len(must(os.ReadDir(c.State+"/devices"))) == 0, "leaked device lease")
}

func benchmarkPaths(t *testing.T, direct, upper int, name, deep string) {
	other := name + "-churn"
	root := must(unix.Openat(upper, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	check(os.Mkdir(prefix+name+"-local", 0755))
	check(os.WriteFile(prefix+name+"-local/file", []byte("data"), 0644))
	local := must(unix.Open("/state/store", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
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
			checkCached(t, fd, tc.path, tc.want, fd == upper && tc.label == "symlink")
		}
		for i := range samples {
			for j := range fds {
				which := (i + j) % 2
				ns := measureStatx(fds[which], tc.path, tc.want, tc.workers, ops)
				times[which] = append(times[which], ns)
			}
		}
		t.Logf("%s statx ns/op direct=%v storefs=%v", tc.label, times[0], times[1])
		var ratios []float64
		for i := range samples {
			ratios = append(ratios, float64(times[1][i])/float64(times[0][i]))
		}
		slices.Sort(ratios)
		for _, series := range times {
			slices.Sort(series)
		}
		a, b := times[0][samples/2], times[1][samples/2]
		t.Logf("%s median direct=%d storefs=%d paired-ratio=%.3f", tc.label, a, b, ratios[samples/2])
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
		check(updateRoutes(root, []route{storeRoute(direct, prefix+other)}))
		if previous >= 0 {
			require(unix.Statx(previous, deep, 0, unix.STATX_BASIC_STATS, &st) == unix.ENOENT, "republished child visible via stale dirfd")
			check(unix.Close(previous))
		}
		previous = must(unix.Openat(upper, other, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
		check(unix.Statx(previous, "file", 0, unix.STATX_BASIC_STATS, &st))
		check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+other)}))
		require(unix.Statx(upper, other, 0, unix.STATX_BASIC_STATS, &st) == unix.ENOENT, "stale positive lookup")
		require(unix.Statx(previous, "file", 0, unix.STATX_BASIC_STATS, &st) == unix.ENOENT, "cached child survived deletion")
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
