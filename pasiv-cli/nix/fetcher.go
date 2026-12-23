package pasivnix

import (
	"encoding/hex"
	"os"

	"golang.org/x/sys/unix"
)

const maxFetcherImage = 256 << 20
const fetcherName = "pasiv-fetcher-cache.erofs"

type fetcherManifest struct {
	Image   string
	Sources sourceList
}

func (c Config) fetcher() (m fetcherManifest) {
	if !load(c.State+"/fetcher", &m) {
		// Preserve learned sources across the transition from raw PMEM slots.
		load(c.State+"/fetcher-slots", &m)
	}
	return
}

// The single refresh worker holds the shared GC lock until the new root
// is durable. A failed publication leaves the previous manifest intact.
func (s *Store) publishSources(image string, sources sourceList) {
	n := must(os.Stat(image)).Size()
	require(n > 0 && n <= maxFetcherImage && n%block == 0, "invalid fetcher image size")
	obj := s.local(image)
	path := sourcePath("source", fetcherName, must(hex.DecodeString(obj.Hash)), nil)
	s.publishSource(path, obj)
	save(s.State+"/fetcher", fetcherManifest{Image: path, Sources: sources})
}

// Pre-upgrade guests can still be reading raw PMEM, including from a
// checkpoint. No new leases are issued. Retire these slots at GC only.
func (s *Store) legacyFetcherPins() []Extent {
	var old struct {
		Active, Spare Extent
		Extra         []Extent
		Readers       map[int64][]string
	}
	path := s.State + "/fetcher-slots"
	if !load(path, &old) {
		return nil
	}
	var pins []Extent
	for _, e := range append(old.Extra, old.Active, old.Spare) {
		for _, vm := range old.Readers[e.Offset] {
			state := s.clientVM("state", vm).State
			if state != "stopped" && state != "deleted" {
				pins = append(pins, e)
				break
			}
		}
	}
	if len(pins) == 0 && s.fetcher().Image != "" {
		check(os.Remove(path))
	}
	return pins
}

func mountFetcher(path string) {
	require(pathName(path) == fetcherName, "unexpected fetcher path")
	root := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	require(routed(root, path), "fetcher image is not published")
	const lower = "/run/pasiv-fetcher/lower"
	check(os.MkdirAll(lower, 0755))
	fd := loopEROFS(path)
	defer unix.Close(fd)
	check(unix.MoveMount(fd, "", unix.AT_FDCWD, lower, unix.MOVE_MOUNT_F_EMPTY_PATH))
}
