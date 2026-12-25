package pasivnix

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The standalone image contains only the static mapper. Runtime files are
// normal catalog objects. Their immutable EROFS index is shared across boots.
type Release struct {
	ID, Image, Runtime string
	Boot, Meta         Extent
	End                int64
	Digest             [32]byte
}

func (r Release) descriptor() string {
	return fmt.Sprintf("%d %d %d %d %d %s %x", r.Boot.Offset, r.Boot.Length, r.Meta.Offset, r.Meta.Length, r.End, r.Runtime, r.Digest)
}

func (s *Store) alreadyActive(path string) bool {
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	if s.Current.ID != path {
		return false
	}
	// Recover a crash between catalog commit and PMEM publication.
	s.announce()
	return true
}

// Import a trusted local Nix closure only once. Don't hold up builds while
// copying it. The shared lease excludes GC until both roots are committed.
func (s *Store) activate(path string) {
	defer lock(s.State + "/release.lock")()
	defer shared(s.State + "/gc.lock")()
	pathName(path)
	if s.alreadyActive(path) {
		return
	}
	runtime := must(os.Readlink(path + "/runtime"))
	boot := must(os.Readlink(path + "/bootstrap"))
	var infos map[string]struct {
		References []string
		NarHash    string
	}
	check(json.Unmarshal([]byte(run(nil, "nix", "path-info", "--json", "--json-format", "1", "-r", path)), &infos))
	records := map[string]*Object{}
	for p, info := range infos {
		pathName(p)
		obj := s.Objects[p]
		if obj == nil {
			obj = s.local(p)
			obj.Refs = info.References
			records[p] = obj
		}
		digest := must(hex.DecodeString(obj.Hash))
		require("sha256-"+base64.StdEncoding.EncodeToString(digest) == info.NarHash, "release hash mismatch: "+p)
	}
	s.publish(records)
	// A client derivation can use an executable from the shared runtime
	// directly. Its references must also exist in the validation database.
	s.registerSources([]string{path})
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	if s.Previous.ID == path {
		s.Current, s.Previous = s.Previous, s.Current
	} else {
		objects := map[string]*Object{}
		for p := range s.closure([]string{runtime}) {
			objects[p] = s.Objects[p]
		}
		n := s.Objects[boot].Tree
		require(n.Kind == 'f' && n.Size > 0 && n.Size <= 16<<20 && n.Size%block == 0, "invalid bootstrap image")
		var end int64
		require(s.catalog.load("tail", &end), "missing allocation journal")
		meta := s.append(image(objects, end))
		s.Previous = s.Current
		s.Current = Release{ID: path, Image: boot, Runtime: runtime, Boot: Extent{n.Offset, n.Size}, Meta: meta, End: end, Digest: sha256.Sum256(readAt(s.f, n.Offset, n.Size))}
	}
	// A release-only publication has no delta. Force readers spanning it to
	// reload the merged view instead of indexing the preceding delta.
	if len(s.pendingLayers()) > 0 {
		var end int64
		require(s.catalog.load("tail", &end), "missing allocation journal")
		s.mergeBase(end)
	}
	s.nextGeneration(nil)
	s.BaseGeneration = s.Generation
	s.Deltas = nil
	check(s.f.Sync())
	s.commitCatalog(nil, false)
	s.announce()
}

type bootLease struct {
	Incarnation            string
	Granted                bool
	Running, Disk, Pending Release
}

// Journal first so a crash after binding always leaves a cleanup record.
func (s *Store) bindBoot(vm, incarnation string) {
	defer lock(s.State + "/boots.lock")()
	path := s.leasePath(vm)
	var b bootLease
	load(path, &b)
	require(incarnation != "" && (b.Incarnation == "" || b.Incarnation == incarnation), "client incarnation changed")
	b.Incarnation = incarnation
	save(path, b)
	require(s.clientRequest("bind", vm, incarnation).State == "bind", "cannot bind client")
}

func (s *Store) markBootGranted(vm, incarnation string) {
	defer lock(s.State + "/boots.lock")()
	path := s.leasePath(vm)
	var b bootLease
	load(path, &b)
	require(b.Incarnation == incarnation, "client incarnation changed")
	b.Granted = true
	save(path, b)
}

func (s *Store) leasePath(vm string) string {
	require(vmID.MatchString(vm), "invalid boot VM")
	return s.State + "/boot-" + vm
}

// Persist before handing out any PMEM offsets. A crash between rename and
// acknowledgement leaves both disks protected. Never expire a paused VM.
func (s *Store) offerBoot(vm, running, disk string) Release {
	defer lock(s.State + "/boots.lock")()
	var b bootLease
	path := s.leasePath(vm)
	load(path, &b)
	require(s.Current.ID != "", "missing active release")
	if running != "" {
		for _, r := range []Release{b.Running, b.Disk, b.Pending} {
			if running == r.descriptor() {
				b.Running = r
			}
			if disk == r.descriptor() {
				b.Disk = r
			}
		}
		require(b.Running.descriptor() == running, "unknown running release")
		if disk != "" {
			require(b.Disk.descriptor() == disk, "unknown installed release")
		}
		if b.Pending.ID != "" && b.Disk.ID == b.Pending.ID {
			b.Pending = Release{}
		}
	}
	if b.Pending.ID == "" && b.Disk.ID != s.Current.ID {
		b.Pending = s.Current
	}
	save(path, b)
	if b.Pending.ID != "" {
		return b.Pending
	}
	return b.Disk
}

func (s *Store) releases() []Release {
	rs := []Release{s.Current, s.Previous}
	for _, p := range must(filepath.Glob(s.State + "/boot-*")) {
		if !vmID.MatchString(strings.TrimPrefix(filepath.Base(p), "boot-")) {
			continue
		}
		var b bootLease
		if load(p, &b) {
			b.Running.Image = ""
			b.Disk.Image = ""
			rs = append(rs, b.Running, b.Disk, b.Pending)
		}
	}
	return rs
}

func (s *Store) reapBoots() {
	defer lock(s.State + "/gc.lock")()
	s.refresh()
	enrolled := map[string]bool{}
	for _, peer := range s.Peers {
		enrolled[peer.VM] = true
	}
	for _, p := range must(filepath.Glob(s.State + "/boot-*")) {
		vm := strings.TrimPrefix(filepath.Base(p), "boot-")
		if vmID.MatchString(vm) && !enrolled[vm] && s.clientVM("state", vm).State == "deleted" {
			var b bootLease
			if !load(p, &b) {
				continue
			}
			s.clientVM("revoke", vm)
			if b.Incarnation != "" {
				require(s.clientRequest("unbind", vm, b.Incarnation).State == "unbind", "cannot release client binding")
			}
			if err := os.Remove(p); !os.IsNotExist(err) {
				check(err)
			}
		}
	}
}

func (c Config) refreshBoot() {
	running, err := os.ReadFile("/run/pasiv-boot")
	if os.IsNotExist(err) {
		return
	}
	check(err)
	for {
		safe(func() {
			disk, err := os.ReadFile(c.State + "/boot")
			if !os.IsNotExist(err) {
				check(err)
			}
			req := Request{Op: "bootstrap", Boot: strings.TrimSpace(string(running)), Path: strings.TrimSpace(string(disk))}
			r := c.rpc(req, nil).Release
			require(r != nil && r.ID != "", "missing bootstrap")
			if req.Path == r.descriptor() {
				return
			}
			require(r.Boot.Length > 0 && r.Boot.Length <= 16<<20, "invalid bootstrap size")
			volume := c.openMetadata()
			defer volume.Close()
			data := readMetadata(volume, r.Boot)
			require(sha256.Sum256(data) == r.Digest, "bootstrap digest mismatch")
			writeFile(fmt.Sprintf("%s/%x.erofs", c.State, r.Digest), data)
			req.Path = r.descriptor()
			writeFile(c.State+"/boot", []byte(req.Path+"\n"))
			c.rpc(req, nil)
		})
		time.Sleep(time.Minute)
	}
}

var syncVolume = (*os.File).Sync

func (s *Store) releaseLayer() Layer {
	if len(s.pendingLayers()) == 0 {
		return s.Merged
	}
	var end int64
	require(s.catalog.load("tail", &end), "missing allocation journal")
	// Flush buffered volume writes before dm-linear reads PMEM directly.
	meta := s.append(image(s.Objects, end))
	check(syncVolume(s.f))
	return Layer{Meta: meta, Data: end}
}

// Use a private store database so a coordinator upgrade can substitute
// already published paths without exposing its own writable store to clients.
// Run under unshare -m: even SIGKILL tears down the mount with the process.
func (s *Store) buildRelease(src string) string {
	defer shared(s.State + "/gc.lock")()
	s.refresh()
	dir := must(os.MkdirTemp(s.State, "upgrade-cache-"))
	defer os.RemoveAll(dir)
	s.loadRegistrations(dir, nil, s.Objects)
	fd := s.lower(s.releaseLayer(), s.Volume)
	defer unix.Close(fd)
	mount := dir + "/nix/store"
	check(unix.MoveMount(fd, "", unix.AT_FDCWD, mount, unix.MOVE_MOUNT_F_EMPTY_PATH))
	defer unix.Unmount(mount, unix.MNT_DETACH)
	return run(nil, "nix", "build", "--store", "local", "--no-update-lock-file", "--no-link", "--print-out-paths", "--cores", "2", "--extra-substituters", "local?root="+dir+"&priority=1", "path:"+src+"#release")
}
