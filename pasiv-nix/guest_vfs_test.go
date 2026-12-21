package main

import (
	"bytes"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func guestStat(path string) unix.Stat_t {
	var st unix.Stat_t
	check(unix.Lstat(path, &st))
	return st
}

func TestGuestVFS(t *testing.T) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" || !strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.vfs") {
		t.Skip("requires disposable VFS guest")
	}
	boot := prefix + strings.Repeat("b", 32) + "-boot"
	check(os.Mkdir(boot, 0711))
	check(os.WriteFile(boot+"/file", []byte("data"), 0644))
	check(os.Link(boot+"/file", boot+"/alias"))
	check(os.Chown(target, 123, 456))
	check(unix.Chmod(target, 01775))
	c := Config{State: "/state", Role: "client"}
	verify := func() {
		for _, path := range []string{target, c.State + "/store"} {
			st := guestStat(path)
			if st.Uid != 123 || st.Gid != 456 || st.Mode&07777 != 01775 {
				t.Fatalf("%s uid=%d gid=%d mode=%o", path, st.Uid, st.Gid, st.Mode)
			}
		}
	}
	root := c.openRoot(false, false)
	verify()
	reopened := c.openRoot(false, false)
	require(mountID(root) == mountID(reopened), "restart replaced live mount")
	check(unix.Close(reopened))
	verify()
	check(unix.Close(root))
	check(unix.Unmount(target, 0))
	check(os.Chown(c.State+"/store", 0, 0))
	check(os.Chmod(c.State+"/store", 0755))
	withGuestPaths(t, func(t *testing.T, direct, upper int, name, _ string) {
		verify()
		cmd := exec.Command("/test", "-test.run=^TestGuestSearchOnly$")
		cmd.Env = append(os.Environ(), "PN_SEARCH_ONLY="+boot)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("unprivileged stat: %v %s", err, out)
		}
		testWritable(t)
		testDirectIO(t, direct, upper, name)
		testRouteIdentity(t)
		testRootHardlinks(t)
		for _, dir := range []string{target, prefix + "local", prefix + name, boot} {
			checkDirCookies(t, dir)
		}
		for _, p := range []string{name + "/link", "local/file", "local/link"} {
			check(unix.Close(must(unix.Openat(upper, p, unix.O_PATH, 0))))
			checkCached(t, upper, p, 0, strings.HasSuffix(p, "/link"))
		}
	})
}

func TestGuestSearchOnly(t *testing.T) {
	dir := os.Getenv("PN_SEARCH_ONLY")
	if dir == "" {
		t.Skip("requires unprivileged helper")
	}
	if _, err := os.ReadDir(dir); !os.IsPermission(err) {
		t.Fatal("directory must be searchable but unreadable")
	}
	if guestStat(dir+"/file").Nlink != 2 {
		t.Fatal("lost hardlink")
	}
}

func testWritable(t *testing.T) {
	dir := prefix + "local"
	check(os.Mkdir(dir, 0755))
	p := dir + "/file"
	check(os.Symlink("file", dir+"/link"))
	fd := must(unix.Open(p, unix.O_RDWR|unix.O_CREAT, 0644))
	defer unix.Close(fd)
	check(unix.Setxattr(p, "user.test", []byte("data"), 0))
	var buf [256]byte
	require(string(buf[:must(unix.Fgetxattr(fd, "user.test", buf[:]))]) == "data", "xattr value")
	require(bytes.Contains(buf[:must(unix.Listxattr(p, buf[:]))], []byte("user.test\x00")), "missing xattr")
	check(unix.Removexattr(p, "user.test"))
	_, err := unix.Getxattr(p, "user.test", nil)
	require(err == unix.ENODATA, "xattr survived removal")
	check(unix.Fallocate(fd, 0, 0, 8192))
	require(guestStat(p).Size == 8192, "fallocate size")
	check(unix.Fadvise(fd, 0, 0, unix.FADV_RANDOM))
	check(unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED))
	tmp := must(unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR, 0644))
	defer unix.Close(tmp)
	must(unix.Write(tmp, []byte("tmp")))
	check(unix.Linkat(tmp, "", unix.AT_FDCWD, dir+"/tmp", unix.AT_EMPTY_PATH))
	require(string(must(os.ReadFile(dir+"/tmp"))) == "tmp", "tmpfile link")
	check(unix.Mkfifo(dir+"/fifo", 0600))
	fifo := must(unix.Open(dir+"/fifo", unix.O_RDWR|unix.O_NONBLOCK, 0))
	defer unix.Close(fifo)
	must(unix.Write(fifo, []byte("pipe")))
	require(must(unix.Read(fifo, buf[:])) == 4, "fifo read")
	sock := must(unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0))
	defer unix.Close(sock)
	addr := &unix.SockaddrUnix{Name: dir + "/sock"}
	check(unix.Bind(sock, addr))
	check(unix.Sendto(sock, []byte("socket"), 0, addr))
	require(must(unix.Read(sock, buf[:])) == 6, "socket read")
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 10000 {
				must(unix.Seek(fd, 1, unix.SEEK_CUR))
			}
		}()
	}
	close(start)
	wg.Wait()
	require(must(unix.Seek(fd, 0, unix.SEEK_CUR)) == 20000, "lost concurrent seek")
	t.Log("verified writable file operations")
}

func testDirectIO(t *testing.T, direct, upper int, name string) {
	t.Helper()
	// Anonymous mmap gives us a page-aligned buffer for both filesystems.
	buf := must(unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON))
	defer unix.Munmap(buf)
	for _, tmp := range []bool{false, true} {
		path, flags := "local/direct", unix.O_CREAT|unix.O_EXCL
		if tmp {
			path, flags = "local", unix.O_TMPFILE
		}
		fd := must(unix.Openat(upper, path, flags|unix.O_RDWR|unix.O_DIRECT, 0600))
		defer unix.Close(fd)
		want := bytes.Repeat([]byte{0xa5}, len(buf))
		copy(buf, want)
		require(must(unix.Pwrite(fd, buf, 0)) == len(buf), "short direct write")
		clear(buf)
		require(must(unix.Pread(fd, buf, 0)) == len(buf) && bytes.Equal(buf, want), "direct read mismatch")

		// Check the effect on I/O, since F_GETFL alone can't detect a
		// stale IOCB_DIRECT flag after F_SETFL.
		fl := must(unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0))
		require(fl&unix.O_DIRECT != 0, "missing O_DIRECT")
		must(unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl&^unix.O_DIRECT))
		want[1] = 0x42
		require(must(unix.Pwrite(fd, want[1:2], 1)) == 1, "short buffered write")
		require(must(unix.Pread(fd, buf[:1], 1)) == 1 && buf[0] == want[1], "buffered read mismatch")
		must(unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl))
		if _, err := unix.Pread(fd, buf[:1], 1); err != unix.EINVAL {
			t.Fatalf("%s misaligned direct read: %v, want EINVAL", path, err)
		}
		if tmp {
			path = "local/direct-linked"
			check(unix.Linkat(fd, "", upper, path, unix.AT_EMPTY_PATH))
		}
		require(bytes.Equal(must(os.ReadFile(prefix+path)), want), "direct file contents")
	}

	// Start buffered as well, so enabling direct I/O differs from the
	// original flags on the backing descriptor for both reads and writes.
	fd := must(unix.Openat(upper, "local/direct", unix.O_RDWR, 0))
	defer unix.Close(fd)
	must(unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_DIRECT))
	if _, err := unix.Pread(fd, buf[:1], 1); err != unix.EINVAL {
		t.Fatalf("enabled O_DIRECT read: %v, want EINVAL", err)
	}
	if _, err := unix.Pwrite(fd, buf[:1], 1); err != unix.EINVAL {
		t.Fatalf("enabled O_DIRECT write: %v, want EINVAL", err)
	}
	testEROFSDirectIO(t, direct, upper, name, buf)
}

func testEROFSDirectIO(t *testing.T, direct, upper int, name string, buf []byte) {
	// Compare with the original detached EROFS mount. Whether O_DIRECT
	// is available depends on the backing file's operations.
	path := name + "/file"
	type result struct {
		open, set, read error
		data            string
	}
	read := func(root, flags int) (r result) {
		fd, err := unix.Openat(root, path, flags, 0)
		if err != nil {
			r.open = err
			return
		}
		defer unix.Close(fd)
		if flags&unix.O_DIRECT == 0 {
			_, r.set = unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_DIRECT)
		}
		clear(buf)
		n, err := unix.Pread(fd, buf, 0)
		r.read = err
		if n > 0 {
			r.data = string(buf[:n])
		}
		return
	}
	for _, flags := range []int{unix.O_RDONLY | unix.O_DIRECT, unix.O_RDONLY} {
		want, got := read(direct, flags), read(upper, flags)
		if got != want || (want.open == nil && want.read == nil && want.data != "data") {
			t.Fatalf("EROFS flags=%#x direct=%+v storefs=%+v", flags, want, got)
		}
		t.Logf("EROFS flags=%#x direct and storefs=%+v", flags, got)
	}
	for _, tc := range []struct {
		path  string
		flags int
	}{
		{path, unix.O_RDWR | unix.O_DIRECT},
		{name, unix.O_TMPFILE | unix.O_RDWR | unix.O_DIRECT},
	} {
		for _, root := range []int{direct, upper} {
			fd, err := unix.Openat(root, tc.path, tc.flags, 0600)
			if fd >= 0 {
				unix.Close(fd)
			}
			if err != unix.EROFS {
				t.Fatalf("EROFS dirfd=%d flags=%#x: %v, want EROFS", root, tc.flags, err)
			}
		}
	}
	const mask = unix.STATX_DIOALIGN | unix.STATX_DIO_READ_ALIGN
	var a, b unix.Statx_t
	check(unix.Statx(direct, path, 0, mask, &a))
	check(unix.Statx(upper, path, 0, mask, &b))
	if a.Mask&mask != b.Mask&mask || a.Dio_mem_align != b.Dio_mem_align || a.Dio_offset_align != b.Dio_offset_align ||
		a.Dio_read_offset_align != b.Dio_read_offset_align || a.Attributes != b.Attributes || a.Attributes_mask != b.Attributes_mask {
		t.Errorf("EROFS statx direct=%+v storefs=%+v", a, b)
	}
}

func checkRootLinks(t *testing.T) {
	want := uint64(2)
	for _, e := range must(os.ReadDir(target)) {
		if e.IsDir() {
			want++
		}
	}
	if got := guestStat(target).Nlink; got != want {
		t.Errorf("root links %d want %d", got, want)
	}
}

func testRouteIdentity(t *testing.T) {
	root := must(unix.Open(target, unix.O_DIRECTORY, 0))
	defer unix.Close(root)
	name := strings.Repeat("c", 32) + "-route"
	path := prefix + name
	source := func() int {
		src := t.TempDir()
		dir := src + "/" + name
		check(os.Mkdir(dir, 0755))
		check(os.WriteFile(dir+"/file", []byte("data"), 0644))
		check(os.Link(dir+"/file", dir+"/alias"))
		fd := must(unix.Open(src, unix.O_DIRECTORY, 0))
		t.Cleanup(func() { check(unix.Close(fd)) })
		return fd
	}
	update := func(fd int) {
		before := guestStat(target)
		time.Sleep(20 * time.Millisecond)
		check(updateRoutes(root, []route{storeRoute(fd, path)}))
		after := guestStat(target)
		if after.Mtim.Nano() <= before.Mtim.Nano() || after.Ctim.Nano() <= before.Ctim.Nano() {
			t.Errorf("root timestamps did not advance on update %d", fd)
		}
		checkRootLinks(t)
	}
	checkRootLinks(t)
	check(os.Mkdir(path, 0755))
	checkRootLinks(t)
	first := source()
	update(first)
	old := must(os.Open(path + "/file"))
	defer old.Close()
	dir := must(os.Open(path))
	defer dir.Close()
	type inodes struct{ dir, file uint64 }
	identity := func() inodes {
		checkDirCookies(t, path)
		checkDirCookies(t, target)
		st := guestStat(path + "/file")
		require(st.Nlink == 2 && st.Ino == guestStat(path+"/alias").Ino, "hardlink identity")
		return inodes{guestStat(path).Ino, st.Ino}
	}
	// Only inspect one name before replacement. The unseen alias must
	// retain its identity even when it is the first name looked up next.
	file := guestStat(path + "/file")
	require(file.Nlink == 2, "initial hardlink count")
	ino := inodes{guestStat(path).Ino, file.Ino}
	update(source())
	require(guestStat(path+"/alias").Ino == ino.file, "replacement split unseen alias")
	if out, err := exec.Command("gnu-find", target, "-maxdepth", "2", "-type", "d", "-printf", "").CombinedOutput(); err != nil || len(out) != 0 {
		t.Errorf("GNU find: %v %s", err, out)
	}
	require(identity() == ino, "equivalent replacement changed inode")
	var st unix.Stat_t
	check(unix.Fstat(int(old.Fd()), &st))
	require(st.Ino == ino.file && st.Nlink == 2, "replacement unlinked held file")
	check(os.Remove("/state/store/" + name))
	update(dropRoute)
	fd, err := unix.Openat(int(dir.Fd()), "new", unix.O_CREAT|unix.O_WRONLY, 0600)
	if fd >= 0 {
		unix.Close(fd)
	}
	if err != unix.ENOENT {
		t.Errorf("create in deleted directory: %v", err)
	}
	update(first)
	check(unix.Fstat(int(old.Fd()), &st))
	recreated := identity()
	require(st.Ino == ino.file && st.Nlink == 0 && recreated.file != ino.file && recreated.dir != ino.dir, "reused deleted inode")
	update(dropRoute)
}

// Hardlinks can span independent routes. Retiring one name must preserve
// the surviving alias, including for a descriptor opened via the retired name.
func testRootHardlinks(t *testing.T) {
	root := must(unix.Open(target, unix.O_DIRECTORY, 0))
	defer unix.Close(root)
	src := t.TempDir()
	fd := must(unix.Open(src, unix.O_DIRECTORY, 0))
	defer unix.Close(fd)
	a := strings.Repeat("d", 32) + "-link"
	b := a + "-alias"
	check(os.WriteFile(src+"/"+a, []byte("data"), 0644))
	check(os.Link(src+"/"+a, src+"/"+b))
	both := []route{storeRoute(fd, prefix+a), storeRoute(fd, prefix+b)}
	check(updateRoutes(root, both))
	old := must(os.Open(prefix + a))
	defer old.Close()
	var st unix.Stat_t
	check(unix.Fstat(int(old.Fd()), &st))
	ino := st.Ino
	require(st.Nlink == 2 && guestStat(prefix+b).Ino == ino, "split root hardlinks")
	checkDirCookies(t, target)
	check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+a)}))
	check(unix.Fstat(int(old.Fd()), &st))
	alias := guestStat(prefix + b)
	require(st.Nlink == 1 && alias.Nlink == 1 && alias.Ino == ino, "lost surviving alias")
	check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+b)}))
	check(updateRoutes(root, both))
	check(unix.Fstat(int(old.Fd()), &st))
	require(st.Nlink == 0 && st.Ino == ino && guestStat(prefix+a).Ino != ino, "revived retired hardlink")
	require(guestStat(prefix+a).Ino == guestStat(prefix+b).Ino, "split recreated hardlinks")
	checkDirCookies(t, target)
}

// Replay getdents64 cookies just as seekdir and rewinddir do, including
// the transition from root routes to the writable backing directory.
func checkDirCookies(t *testing.T, path string) {
	t.Helper()
	fd := must(unix.Open(path, unix.O_DIRECTORY, 0))
	defer unix.Close(fd)
	type entry struct {
		name string
		ino  uint64
		off  int64
	}
	read := func() []entry {
		var entries []entry
		var buf [512]byte
		for {
			n := must(unix.Getdents(fd, buf[:]))
			if n == 0 {
				return entries
			}
			for i := 0; i < n; {
				d := (*unix.Dirent)(unsafe.Pointer(&buf[i]))
				name := buf[i+int(unsafe.Offsetof(d.Name)) : i+int(d.Reclen)]
				entries = append(entries, entry{unix.ByteSliceToString(name), d.Ino, d.Off})
				i += int(d.Reclen)
			}
		}
	}
	all := read()
	require(len(all) > 2, "short directory")
	for i, e := range all {
		if e.name != "." && e.name != ".." && guestStat(path+"/"+e.name).Ino != e.ino {
			t.Errorf("%s/%s d_ino differs from stat", path, e.name)
		}
		must(unix.Seek(fd, e.off, unix.SEEK_SET))
		if !slices.Equal(read(), all[i+1:]) {
			t.Fatalf("%s seek after %s", path, e.name)
		}
	}
	must(unix.Seek(fd, 0, unix.SEEK_SET))
	if !slices.Equal(read(), all) {
		t.Fatalf("%s rewind", path)
	}
}
