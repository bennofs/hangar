package pasivnix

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
// Compare lookups in the store with the same ones directly on EROFS.
func TestGuestPaths(t *testing.T) {
	skipUnlessGuest(t, "bench")
	c := Config{State: "/state", Volume: "/dev/pmem0", Role: "client"}
	s := openStore(c)
	defer s.f.Close()
	check(os.Mkdir(c.State+"/queue", 0700))
	name := strings.Repeat("a", 32) + "-paths"
	deep := strings.Repeat("level/", 16) + "file"
	tmp := t.TempDir()
	check(os.MkdirAll(filepath.Dir(tmp+"/"+deep), 0755))
	for _, path := range []string{"file", deep} {
		check(os.WriteFile(tmp+"/"+path, []byte("data"), 0444))
	}
	check(os.Symlink("file", tmp+"/link"))
	s.publish(map[string]*Object{prefix + name: s.local(tmp)})
	c.install(s.view())
	direct := c.mountVolume()
	defer unix.Close(direct)
	upper := must(unix.Open(target, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(upper)
	benchmarkPaths(t, direct, upper, name, deep)
}

func benchmarkPaths(t *testing.T, direct, upper int, name, deep string) {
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
		t.Logf("%s statx ns/op direct=%v store=%v", tc.label, times[0], times[1])
		var ratios []float64
		for i := range samples {
			ratios = append(ratios, float64(times[1][i])/float64(times[0][i]))
		}
		slices.Sort(ratios)
		for _, series := range times {
			slices.Sort(series)
		}
		a, b := times[0][samples/2], times[1][samples/2]
		t.Logf("%s median direct=%d store=%d paired-ratio=%.3f", tc.label, a, b, ratios[samples/2])
	}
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
