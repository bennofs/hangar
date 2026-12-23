package pasivnix

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Only the coordinator writes the image. Clients may suggest sources,
// never supply the cache files or database mappings.
const maxFetcherImage = 256 << 20

type fetcherImage struct {
	Data   Extent
	Digest [sha256.Size]byte
	Direct bool `json:",omitempty"`
}

// Legacy readers take a verified private copy. Direct readers keep the
// physical extent pinned until Pasiv confirms a cold stop or deletion.
// The coordinator records these pins durably before replying to online.
type fetcherSlots struct {
	Sources       sourceList
	Current       fetcherImage
	Active, Spare Extent
	Extra         []Extent
	Readers       map[int64][]string
}

func (c Config) fetcherSlots() (slots fetcherSlots) {
	load(c.State+"/fetcher-slots", &slots)
	return
}

func (f fetcherSlots) extents() []Extent {
	return append([]Extent{f.Active, f.Spare}, f.Extra...)
}

func (s *Store) offerFetcher(direct bool) *fetcherImage {
	if !direct || !s.dynamic() {
		image := s.fetcherSlots().Current
		if image.Data.Length == 0 {
			return nil
		}
		return &image
	}
	defer lock(s.State + "/fetcher.lock")()
	f := s.fetcherSlots()
	image := f.Current
	if image.Data.Length == 0 {
		return nil
	}
	var vm string
	for _, p := range s.Peers {
		if p.Key == s.peer {
			vm = p.VM
			break
		}
	}
	require(vmID.MatchString(vm), "missing fetcher peer")
	offset := image.Data.Offset
	if !slices.Contains(f.Readers[offset], vm) {
		if f.Readers == nil {
			f.Readers = map[int64][]string{}
		}
		f.Readers[offset] = append(f.Readers[offset], vm)
		save(s.State+"/fetcher-slots", f)
	}
	image.Direct = true
	return &image
}

// Query only inactive slots. No new reader can acquire one while the
// sole publisher is checking it. Active snapshots and checkpoints remain
// pinned even when a client reports a clean shutdown.
func (f *fetcherSlots) reuse(n int64, active func(string) bool) Extent {
	var dest Extent
	var keep []Extent
	for _, e := range append([]Extent{f.Spare}, f.Extra...) {
		if e.Length == 0 {
			continue
		}
		readers := slices.DeleteFunc(f.Readers[e.Offset], func(vm string) bool { return !active(vm) })
		if len(readers) != 0 {
			f.Readers[e.Offset] = readers
			keep = append(keep, e)
			continue
		}
		delete(f.Readers, e.Offset)
		if dest.Length == 0 && e.Length >= n {
			dest = e
		}
		// Unpinned surplus slots return to the allocator on the next GC.
	}
	f.Extra = keep
	return dest
}

func (s *Store) publishFetcher(data []byte) {
	defer shared(s.State + "/gc.lock")()
	s.publishSources(data, s.fetcherSlots().Sources)
}

func (s *Store) publishSources(data []byte, sources sourceList) {
	n := int64(len(data))
	require(n > 0 && n <= maxFetcherImage && n%block == 0, "invalid fetcher image size")
	digest := sha256.Sum256(data)
	defer lock(s.State + "/fetcher-publish.lock")()
	slots := s.fetcherSlots()
	slots.Sources = sources
	dest := slots.reuse(n, func(vm string) bool {
		state := s.clientVM("state", vm).State
		return state != "deleted" && state != "stopped"
	})
	if dest.Length < n {
		// Leave headroom for small changes to the nixpkgs tree.
		size := (n + (16 << 20) - 1) &^ ((16 << 20) - 1)
		dest = Extent{s.reserve(size), size}
	}
	put(s.f, dest.Offset, data)
	check(s.f.Sync())
	defer lock(s.State + "/fetcher.lock")()
	// Keep any leases acquired on the previous active image during refresh.
	if active := s.fetcherSlots().Readers[slots.Active.Offset]; len(active) > 0 {
		if slots.Readers == nil {
			slots.Readers = map[int64][]string{}
		}
		slots.Readers[slots.Active.Offset] = active
	}
	slots.Current = fetcherImage{Data: Extent{dest.Offset, n}, Digest: digest}
	slots.Spare, slots.Active = slots.Active, dest
	save(s.State+"/fetcher-slots", slots)
}

func (image fetcherImage) validate() {
	e := image.Data
	require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length <= maxFetcherImage && e.Length%block == 0, "invalid fetcher image")
}

func (c Config) mountFetcher(image fetcherImage) {
	image.validate()
	require(image.Direct, "fetcher image has no lease")
	const lower = "/run/pasiv-fetcher/lower"
	check(os.MkdirAll(lower, 0755))
	name := fmt.Sprintf("pasiv-fetcher-%d", os.Getpid())
	table := fmt.Sprintf("0 %d linear %s %d", image.Data.Length/512, c.Volume, image.Data.Offset/512)
	run(nil, "dmsetup", "create", name, "--readonly", "--table", table)
	defer run(nil, "dmsetup", "remove", "--deferred", name)
	minor := run(nil, "dmsetup", "info", "--columns", "--noheadings", "-o", "minor", name)
	fd := mountEROFS("/dev/dm-"+strings.TrimSpace(minor), true)
	defer unix.Close(fd)
	check(unix.MoveMount(fd, "", unix.AT_FDCWD, lower, unix.MOVE_MOUNT_F_EMPTY_PATH))
}

func (c Config) copyFetcher(image fetcherImage, path string) {
	image.validate()
	e := image.Data
	volume := c.openMetadata()
	defer volume.Close()
	data := readMetadata(volume, e)
	// The slot might have been recycled while this VM was paused.
	require(sha256.Sum256(data) == image.Digest, "stale fetcher image")
	check(os.WriteFile(path+".tmp", data, 0600))
	check(os.Rename(path+".tmp", path))
}
