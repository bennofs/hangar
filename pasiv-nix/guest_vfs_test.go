package pasivnix

import (
	"bytes"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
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
	check(os.Chown(target, 123, 456))
	check(unix.Chmod(target, 01775))
	c := Config{State: "/state", Role: "client"}
	verify := func() {
		st := guestStat(target)
		if st.Uid != 123 || st.Gid != 456 || st.Mode&07777 != 01775 {
			t.Fatalf("store uid=%d gid=%d mode=%o", st.Uid, st.Gid, st.Mode)
		}
		ts := guestStat(prefix + trash)
		require(ts.Uid == 0 && ts.Mode&0777 == 0700, "unsafe trash")
	}
	root := c.openRoot(false, false)
	verify()
	require(!routed(root, boot), "bootstrap counted as a shared publication")
	require(updateRoutes(root, []route{storeRoute(cleanShadow, boot)}) == unix.ENOENT, "cleaned a bootstrap-only name")
	invalid := storeRoute(dropRoute, boot)
	invalid.Flags = bootstrapFlag
	require(updateRoutes(root, []route{invalid}) == unix.EINVAL, "accepted flags on a drop")
	tmp := must(os.Open(t.TempDir()))
	defer tmp.Close()
	require(updateRoutes(root, []route{storeRoute(int(tmp.Fd()), boot)}) == unix.EINVAL, "accepted non-EROFS source")
	reopened := c.openRoot(false, false)
	require(mountID(root) == mountID(reopened), "restart replaced live mount")
	check(unix.Close(reopened))
	verify()
	persist := prefix + "persist"
	check(os.WriteFile(persist, []byte("durable"), 0600))
	check(unix.Setxattr(persist, "user.persist", []byte("yes"), 0))
	ino := guestStat(persist).Ino
	check(os.Chown(target, 0, 0))
	check(os.Chmod(target, 0755))
	check(unix.Close(root))
	check(unix.Unmount(target, 0))
	rejected(t, func() { c.openRoot(true, false) })
	withGuestPaths(t, func(t *testing.T, direct, upper int, name, _ string, churn route) {
		verify()
		var value [3]byte
		require(guestStat(persist).Ino == ino && string(must(os.ReadFile(persist))) == "durable", "local inode lost on remount")
		require(must(unix.Getxattr(persist, "user.persist", value[:])) == 3 && string(value[:]) == "yes", "xattr lost on remount")
		cmd := exec.Command("/test", "-test.run=^TestGuestSearchOnly$")
		cmd.Env = append(os.Environ(), "PN_SEARCH_ONLY="+boot)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("unprivileged stat: %v %s", err, out)
		}
		testWritable(t)
		testMixedInodes(t, direct, upper, name, boot)
		testDirectIO(t, direct, upper, name)
		testTransitions(t, upper, name, churn)
		testRouteIdentity(t)
		testRootHardlinks(t)
		for _, dir := range []string{target, prefix + "local", prefix + name, boot} {
			checkDirCookies(t, dir)
		}
		for _, p := range []string{name + "/link", "local/file", "local/link"} {
			check(unix.Close(must(unix.Openat(upper, p, unix.O_PATH, 0))))
			checkCached(t, upper, p, 0)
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

func testMixedInodes(t *testing.T, direct, root int, name, boot string) {
	t.Helper()
	var fs unix.Statfs_t
	check(unix.Fstatfs(root, &fs))
	dev := guestStat(target).Dev
	seen := map[uint64]string{}
	for _, p := range []string{target, prefix + "local/file", boot, boot + "/file", prefix + name, prefix + name + "/file"} {
		st := guestStat(p)
		if prior, ok := seen[st.Ino]; ok || st.Dev != dev {
			t.Fatalf("unexpected store identity for %s dev=%d ino=%d prior=%q", p, st.Dev, st.Ino, prior)
		}
		seen[st.Ino] = p
		var got unix.Statfs_t
		check(unix.Statfs(p, &got))
		require(got.Type == fs.Type && got.Fsid == fs.Fsid && got.Blocks == fs.Blocks && got.Flags == fs.Flags, "inconsistent store statfs")
	}
	var lower unix.Stat_t
	check(unix.Fstatat(direct, name+"/file", &lower, 0))
	require(lower.Dev != dev, "physical EROFS device exposed")
	for _, dir := range []string{boot, prefix + name} {
		p := dir + "/file"
		if err := unix.Setxattr(p, "user.test", []byte("mutation"), 0); err != unix.EROFS {
			t.Fatalf("setxattr %s: %v", p, err)
		}
		if err := unix.Unlink(p); err != unix.EROFS {
			t.Fatalf("unlink %s: %v", p, err)
		}
		if err := unix.Mkdir(dir+"/new", 0700); err != unix.EROFS {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		require(string(must(os.ReadFile(p))) == "data", "immutable file changed")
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
			t.Fatalf("EROFS flags=%#x direct=%+v routed=%+v", flags, want, got)
		}
		t.Logf("EROFS flags=%#x direct and routed=%+v", flags, got)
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
		t.Errorf("EROFS statx direct=%+v routed=%+v", a, b)
	}
}

func testRouteIdentity(t *testing.T) {
	root := must(unix.Open(target, unix.O_DIRECTORY, 0))
	defer unix.Close(root)
	name := strings.Repeat("c", 32) + "-route"
	path := prefix + name
	src := localEROFS("/etc/fixtures.erofs")
	defer src.Close()
	fd := int(src.Fd())
	update := func(source int) {
		check(updateRoutes(root, []route{storeRoute(source, path)}))
	}
	before := guestStat(target)
	check(os.Mkdir(path, 0755))
	require(guestStat(target).Nlink == before.Nlink+1, "missing local directory link")
	update(fd)
	old := must(os.Open(path + "/file"))
	defer old.Close()
	dir := must(os.Open(path))
	defer dir.Close()
	// Replay the same source, then look up its unseen hardlink.
	update(fd)
	alias := must(os.Stat(path + "/alias"))
	var buf [256]byte
	require(string(buf[:must(unix.Fgetxattr(int(old.Fd()), "user.source", buf[:]))]) == "value", "lost source xattr")
	require(bytes.Contains(buf[:must(unix.Listxattr(path+"/alias", buf[:]))], []byte("user.source\x00")), "missing source xattr")
	require(os.SameFile(alias, must(old.Stat())) && guestStat(path+"/file").Nlink == 2, "replay split hardlinks")
	require(os.SameFile(must(dir.Stat()), must(os.Stat(path))), "replay replaced directory")
	checkDirCookies(t, path)
	checkDirCookies(t, target)
	if out, err := exec.Command("gnu-find", target, "-maxdepth", "2", "-type", "d", "-printf", "").CombinedOutput(); err != nil || len(out) != 0 {
		t.Errorf("GNU find: %v %s", err, out)
	}
	update(dropRoute)
	require(guestStat(target).Nlink == before.Nlink+1, "lost shadow link")
	check(os.Remove(path))
	require(guestStat(target).Nlink == before.Nlink, "lost native root link count")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("retired name still visible: %v", err)
	}
	update(fd)
	require(os.SameFile(alias, must(os.Stat(path+"/file"))), "lost native source identity")
	update(dropRoute)
}

// Hardlinks can span independent routes. Retiring one name must preserve
// the surviving alias, including for a descriptor opened via the retired name.
func testRootHardlinks(t *testing.T) {
	root := must(unix.Open(target, unix.O_DIRECTORY, 0))
	defer unix.Close(root)
	src := localEROFS("/etc/fixtures.erofs")
	defer src.Close()
	fd := int(src.Fd())
	a := strings.Repeat("d", 32) + "-link"
	b := a + "-alias"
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
	require(st.Nlink == 2 && alias.Nlink == 2 && alias.Ino == ino, "lost surviving alias")
	check(updateRoutes(root, []route{storeRoute(dropRoute, prefix+b)}))
	check(updateRoutes(root, both))
	check(unix.Fstat(int(old.Fd()), &st))
	require(st.Nlink == 2 && st.Ino == ino && guestStat(prefix+a).Ino == ino, "lost native hardlink identity")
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
	seen := map[string]bool{}
	for i, e := range all {
		if seen[e.name] {
			t.Errorf("%s lists %q twice", path, e.name)
		}
		seen[e.name] = true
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

// A namespace cloned before publication must see the subsequent update.
func TestGuestNamespace(t *testing.T) {
	path := os.Getenv("PN_NAMESPACE_LINK")
	if path == "" {
		t.Skip("requires cloned guest namespace")
	}
	must(os.Stdin.Read(make([]byte, 1)))
	require(string(must(os.ReadFile(path))) == "data", "namespace missed publication")
}

func testTransitions(t *testing.T, root int, name string, churn route) {
	path := prefix + name
	dir := must(os.Open(path))
	defer dir.Close()
	require(must(os.Readlink("/proc/self/fd/"+strconv.Itoa(int(dir.Fd())))) == path, "wrong routed proc path")
	cwd := must(os.Open("."))
	defer cwd.Close()
	defer cwd.Chdir()
	check(dir.Chdir())
	require(must(unix.Getwd()) == path, "wrong routed cwd")
	check(unix.Chdir(".."))
	require(must(unix.Getwd()) == target, "wrong routed parent")
	check(cwd.Chdir())

	open := func(path string, resolve uint64, want error) {
		t.Helper()
		fd, err := unix.Openat2(root, path, &unix.OpenHow{Flags: unix.O_PATH, Resolve: resolve})
		if fd >= 0 {
			defer unix.Close(fd)
		}
		if err != want {
			t.Fatalf("openat2 %q resolve=%x: %v, want %v", path, resolve, err, want)
		}
		if err == nil {
			var st unix.Stat_t
			check(unix.Fstat(fd, &st))
			expected := guestStat(prefix + strings.TrimPrefix(path, "/"))
			require(st.Dev == expected.Dev && st.Ino == expected.Ino, "wrong scoped lookup")
		}
	}
	open(name+"/file", unix.RESOLVE_BENEATH, nil)
	open("/"+name+"/file", unix.RESOLVE_IN_ROOT, nil)
	open(name+"/../..", unix.RESOLVE_BENEATH, unix.EXDEV)
	open(name+"/file", unix.RESOLVE_NO_XDEV, nil)
	open(name+"/../local/file", unix.RESOLVE_NO_XDEV, nil)
	open("local/file", unix.RESOLVE_NO_XDEV, nil)

	// The second object exists physically in this image even while hidden.
	// Ascending from either object must always re-enter the published store.
	other := name + "-churn"
	control := must(os.Open(target))
	defer control.Close()
	open(name+"/../"+other, 0, unix.ENOENT)
	check(updateRoutes(int(control.Fd()), []route{churn}))
	sibling := must(os.Open(prefix + other))
	defer sibling.Close()
	require(mountID(root) == mountID(int(dir.Fd())) && mountID(root) == mountID(int(sibling.Fd())), "objects crossed mounts")
	open(name+"/../"+other+"/file", unix.RESOLVE_BENEATH|unix.RESOLVE_NO_XDEV, nil)
	check(updateRoutes(int(control.Fd()), []route{storeRoute(dropRoute, prefix+other)}))
	open(name+"/../"+other, 0, unix.ENOENT)
	for _, f := range []*os.File{dir, sibling} {
		parent := must(unix.Openat(int(f.Fd()), "..", unix.O_PATH|unix.O_DIRECTORY, 0))
		require(mountID(parent) == mountID(root), "escaped into hidden image root")
		var parentStat unix.Stat_t
		check(unix.Fstat(parent, &parentStat))
		require(parentStat.Ino == guestStat(target).Ino && parentStat.Dev == guestStat(target).Dev, "wrong parent after retirement")
		check(unix.Close(parent))
		var st unix.Stat_t
		require(unix.Fstatat(int(f.Fd()), "../"+other, &st, 0) == unix.ENOENT, "retired sibling exposed")
	}

	// A sandbox exposes only the selected object at its bind destination.
	parentDir := t.TempDir()
	sandbox := parentDir + "/input"
	check(os.Mkdir(sandbox, 0755))
	for _, clone := range []bool{true, false} {
		if clone {
			tree := must(unix.OpenTree(root, name, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE))
			check(unix.MoveMount(tree, "", unix.AT_FDCWD, sandbox, unix.MOVE_MOUNT_F_EMPTY_PATH))
			check(unix.Close(tree))
		} else {
			check(unix.Mount(path, sandbox, "", unix.MS_BIND|unix.MS_REC, ""))
		}
		require(os.SameFile(must(dir.Stat()), must(os.Stat(sandbox))), "bound wrong directory")
		bind := must(unix.Open(sandbox, unix.O_PATH|unix.O_DIRECTORY, 0))
		require(mountID(bind) != mountID(root), "sandbox lacks separate bind mount")
		check(unix.Close(bind))
		require(string(must(os.ReadFile(sandbox+"/link"))) == "data", "lost bind contents")
		require(os.SameFile(must(os.Stat(sandbox+"/..")), must(os.Stat(parentDir))), "bind escaped to source store")
		check(unix.Unmount(sandbox, 0))
	}

	link := name + "-relative"
	fd := localEROFS("/etc/fixtures.erofs")
	defer fd.Close()
	cmd := exec.Command("/test", "-test.run=^TestGuestNamespace$")
	cmd.Env = append(os.Environ(), "PN_NAMESPACE_LINK="+prefix+link)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	w := must(cmd.StdinPipe())
	defer w.Close()
	check(cmd.Start())
	check(updateRoutes(int(control.Fd()), []route{storeRoute(int(fd.Fd()), prefix+link)}))
	must(w.Write([]byte{1}))
	if err := cmd.Wait(); err != nil {
		t.Fatalf("cloned namespace: %v %s", err, log.Bytes())
	}
	require(must(os.Readlink(prefix+link)) == name+"/file", "changed relative link")
	open(link, unix.RESOLVE_NO_SYMLINKS, unix.ELOOP)
	check(updateRoutes(int(control.Fd()), []route{storeRoute(dropRoute, prefix+link)}))
}
