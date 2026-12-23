package pasivnix

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Sources are committed alongside the image and are GC roots for its lifetime.
type sourceList struct {
	Alias  string
	Latest cachedSource
	LRU    []cachedSource // most recent first, excluding the registry pin
}

const maxLearned = 32

func (list *sourceList) touch(key string) bool {
	for i, item := range list.LRU {
		if item.Key == key {
			copy(list.LRU[1:i+1], list.LRU[:i])
			list.LRU[0] = item
			return true
		}
	}
	return false
}

func (list *sourceList) pin(source cachedSource) {
	if source.Key != "" {
		for _, old := range append(list.LRU, list.Latest) {
			require(old.Key != source.Key || old.Path == source.Path, "conflicting pinned revision")
		}
		list.LRU = slices.DeleteFunc(list.LRU, func(old cachedSource) bool { return old.Key == source.Key || old.Key == list.Alias })
	}
	list.Latest = source
}

// Write a fresh cache from the registry seed and verified store objects.
// No external Git repository, cache database or filesystem image is accepted.
func (s *Store) writeSource(cache string, item cachedSource) {
	cmd := exec.Command(s.adapter, "--fetch-cache", string(jsonBytes(item)))
	cmd.Env = append(os.Environ(), "XDG_CACHE_HOME="+cache)
	cmd.Stderr = os.Stderr
	pipe := must(cmd.StdinPipe())
	check(cmd.Start())
	defer func() {
		pipe.Close()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	out := bufio.NewWriterSize(pipe, 256<<10)
	encoder := scanner{out: out}
	encoder.word("nix-archive-1")
	encoder.node(s.f, s.Objects[item.Path].Tree)
	check(out.Flush())
	check(pipe.Close())
	check(cmd.Wait())
}

func (s *Store) sourceImage(base string, list sourceList) []byte {
	dir := must(os.MkdirTemp("", "pasiv-snapshot-"))
	defer os.RemoveAll(dir)
	cache := dir + "/cache"
	run(nil, "cp", "-a", base, cache)
	for _, item := range list.LRU {
		if gitRevision.MatchString(item.Key) || strings.HasPrefix(item.Key, "https://") || strings.HasPrefix(item.Key, "http://") {
			s.writeSource(cache, item)
		}
	}
	image := dir + "/cache.erofs"
	run(nil, "mkfs.erofs", "--quiet", "-b4096", image, cache)
	if must(os.Stat(image)).Size() > maxFetcherImage {
		return nil
	}
	return must(os.ReadFile(image))
}

func (list *sourceList) trim(objects map[string]*Object) {
	// Limit both the work to reconstruct the image and its final packed size.
	var total int64
	for i, item := range list.LRU {
		total += objects[item.Path].Size
		if total > 1<<30 || i >= maxLearned {
			list.LRU = list.LRU[:i]
			break
		}
	}
}

func (s *Store) snapshot(base string, list sourceList, refresh bool) {
	list.trim(s.Objects)
	for {
		if data := s.sourceImage(base, list); data != nil {
			s.publishSources(data, list)
			return
		}
		require(len(list.LRU) > 0, "nixpkgs cache exceeds image limit")
		// Do not discard the entire working set to admit an oversized miss.
		if len(list.LRU) == 1 && !refresh {
			return
		}
		list.LRU = list.LRU[:len(list.LRU)-1]
	}
}

// The registry is coordinator-selected. Keep its original fetcher metadata,
// including redirects and registry aliases, independent of client reports.
func (c Config) refreshLatest() {
	dir := must(os.MkdirTemp(c.State, ".fetch-"))
	defer removeFetch(dir)
	result := prefetch(dir, "nixpkgs")
	// Nix's registry cache is a symlink into the temporary store. Keep
	// an independent registry file for guests starting with an empty store.
	link := dir + "/cache/nix/flake-registry.json"
	if path, err := os.Readlink(link); err == nil {
		require(pathName(path) == "flake-registry.json", "invalid registry path")
		check(os.WriteFile(dir+"/cache/registry.json", must(os.ReadFile(dir+"/store"+path)), 0644))
		check(os.Remove(link))
	} else if !os.IsNotExist(err) {
		check(err)
	}
	defer shared(c.State + "/gc.lock")()
	s := openStore(c)
	defer s.f.Close()
	p := result.StorePath
	hash := must(base64.StdEncoding.Strict().DecodeString(result.Hash[7:]))
	require(p == sourcePath("source", "source", hash, nil), "unexpected nixpkgs path")
	obj := s.Objects[p]
	if obj == nil {
		obj = s.local(dir + "/store" + p)
	}
	require(obj.Hash == hex.EncodeToString(hash), "nixpkgs hash mismatch")
	list := s.fetcherSlots().Sources
	list.Alias = result.Original.URL
	list.pin(cachedSource{Key: result.key(), Path: p, LastModified: result.Locked.LastModified})
	s.publishSource(p, obj)
	s.snapshot(dir+"/cache", list, true)
	// The seed is scratch. A missing seed after restart is recreated before
	// processing reports. Never replace the old image on a failed refresh.
	base := c.State + "/fetch-seed"
	check(os.RemoveAll(base))
	check(os.Rename(dir+"/cache", base))
}

// Cache hits only reorder the compact manifest. Never open the store or
// acquire a build slot for a hit.
func (c Config) touchSource(h fetchHint) bool {
	key := h.key()
	defer lock(c.State + "/fetcher.lock")()
	slots := c.fetcherSlots()
	list := &slots.Sources
	if list.Latest.Key == key || list.Alias == key {
		return true
	}
	changed := len(list.LRU) > 0 && list.LRU[0].Key != key
	if !list.touch(key) {
		return false
	}
	if h.NarHash != "" {
		digest := must(base64.StdEncoding.Strict().DecodeString(h.NarHash[7:]))
		if list.LRU[0].Path != sourcePath("source", "source", digest, nil) {
			// Mutable archives can change at the same URL. Only a fresh
			// independent fetch may replace the mapping. Never remap a revision.
			require(h.Type == "tarball" || h.Type == "file", "conflicting revision hash")
			return false
		}
	}
	if changed {
		save(c.State+"/fetcher-slots", slots)
	}
	return true
}

func (c Config) learn(h fetchHint) {
	defer shared(c.State + "/gc.lock")()
	defer c.poolSlots.acquire()()
	s := openStore(c)
	defer s.f.Close()
	list := s.fetcherSlots().Sources
	result := s.launch(Job{Fetch: &h})
	item := s.importFetch(h, result)
	list.LRU = slices.DeleteFunc(list.LRU, func(old cachedSource) bool { return old.Key == item.Key })
	list.LRU = append([]cachedSource{item}, list.LRU...)
	s.snapshot(c.State+"/fetch-seed", list, false)
}

// Only one disposable fetch at a time. Bound the queue, per-peer misses
// and retries independently of the client's build and the periodic refresh.
func (c Config) refreshFetchers() {
	refresh := time.NewTimer(0)
	quota := time.NewTicker(time.Minute)
	defer quota.Stop()
	peers := map[string]int{}
	attempted := map[string]bool{}
	_, seedErr := os.Stat(c.State + "/fetch-seed/nix")
	ready := seedErr == nil
	for {
		select {
		case <-refresh.C:
			safe(func() {
				c.refreshLatest()
				ready = true
				fmt.Fprintln(os.Stderr, "Pasiv: published nixpkgs flake fetcher cache")
			})
			refresh.Reset(45 * time.Minute)
		case <-quota.C:
			clear(peers)
			clear(attempted)
		case batch := <-c.hints:
			if !ready {
				continue
			}
			for _, hint := range batch.hints {
				safe(func() {
					if c.touchSource(hint) {
						return
					}

					if peers[batch.peer] >= 8 || attempted[hint.key()] || len(attempted) >= 32 {
						return
					}
					peers[batch.peer]++
					attempted[hint.key()] = true
					c.learn(hint)
				})
			}
		}
	}
}
