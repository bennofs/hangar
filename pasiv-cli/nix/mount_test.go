package pasivnix

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestStoreABI(t *testing.T) {
	if unsafe.Sizeof(reloadArgs{}) != 16 || unsafe.Sizeof(inUseArgs{}) != 24 || unsafe.Sizeof(Extent{}) != 16 {
		t.Fatal("wrong extrofs ABI")
	}
	fd := must(unix.Open(t.TempDir(), unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(fd)
	if isExtroFS(fd) {
		t.Fatal("mistook another filesystem for the store")
	}
}

func TestRegistrationRecord(t *testing.T) {
	s := fixture(t)
	p := testPath("a", "tree")
	s.publish(map[string]*Object{p: testObject(s)})
	volume := s.openMetadata()
	defer volume.Close()
	if must(unix.FcntlInt(volume.Fd(), unix.F_GETFL, 0))&unix.O_DIRECT == 0 {
		t.Fatal("metadata reads must bypass the page cache")
	}
	nid := publishedPaths(s)[p]
	if string(readRecord(volume, nid)) != string(registration(s.Objects)) {
		t.Fatal("wrong registration")
	}
	// A path is only valid at its own address.
	rejected(t, func() { readRegistrations(volume, pathNIDs{testPath("b", "other"): nid}) })
	rejected(t, func() { readRecord(volume, nid+block/inodeSlot) })
}

func TestPinsOfAnotherRound(t *testing.T) {
	c := Config{State: t.TempDir()}
	save(c.State+"/mounted", Mounted{Boot: bootID(), Round: 1, Generation: 2})
	if _, ok := c.pins(2, nil); ok {
		t.Fatal("answered for a view that isn't installed")
	}
}

func TestStoreImageReuse(t *testing.T) {
	c := Config{State: t.TempDir()}
	path := c.State + "/store.img"
	check(os.WriteFile(path, []byte("unrecognised image"), 0600))
	t.Setenv("PATH", c.State)
	file := c.storeImage()
	defer file.Close()
	require(os.SameFile(must(os.Stat(path)), must(file.Stat())) && string(must(os.ReadFile(path))) == "unrecognised image", "existing image was replaced")
}
