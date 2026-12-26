package pasivnix

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type cachePath struct {
	NarHash    string
	NarSize    int64
	References []string
}

// Only the coordinator chooses URLs and Nix trust settings. A 404 is a
// normal miss. Never silently turn a failed download or signature check into
// a source build (potentially an entire bootstrap).
func available(cache string, paths []string) bool {
	u := must(url.Parse(cache))
	require(u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "", "expected HTTPS binary cache URL")
	client := http.Client{Timeout: 20 * time.Second}
	for _, p := range paths {
		pathName(p)
		resp := must(client.Get(cache + "/" + p[len(prefix):len(prefix)+32] + ".narinfo"))
		// Drain small narinfos so a large plan can reuse HTTPS connections.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return false
		}
		require(resp.StatusCode == http.StatusOK, cache+": "+resp.Status)
	}
	return true
}

// Nix owns transport, decompression and signature verification. Only the
// serving goroutine forwards events. The other end of the pipes streams
// NARs directly into unpublished arena extents. Verified paths are published
// while later ones are still in flight: prepare completes each group before
// its commit, announce reports requested or imported paths once visible.
func (s *Store) streamCache(adapter, cache string, paths []string, prio map[string]buildPriority, prepare func(map[string]*Object), announce func([]string)) {
	cmd := exec.Command(adapter, append([]string{"--cache", cache}, paths...)...)
	stdin := must(cmd.StdinPipe())
	stdout := must(cmd.StdoutPipe())
	stderr := must(cmd.StderrPipe())
	// One full-duplex socket per independent NAR stream. The control
	// pipes carry only metadata, selection and live Nix activity events.
	fetch := s.fetchers()
	var sockets []*os.File
	for range min(16, cap(fetch.slots)) {
		pair := must(unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0))
		local, peer := os.NewFile(uintptr(pair[0]), "parser"), os.NewFile(uintptr(pair[1]), "cache")
		defer local.Close()
		defer peer.Close()
		sockets = append(sockets, local)
		cmd.ExtraFiles = append(cmd.ExtraFiles, peer)
	}
	check(cmd.Start())
	for _, peer := range cmd.ExtraFiles {
		peer.Close()
	}
	finished := make(chan any, 1)
	go func() {
		defer func() {
			err := recover()
			if err != nil {
				cmd.Process.Kill()
			}
			stdin.Close()
			stdout.Close()
			finished <- err
		}()
		r := bufio.NewReaderSize(stdout, 128<<10)
		var infos map[string]cachePath
		message(r, &infos)
		selected := s.missingCachePaths(paths, infos, prio)
		unclaim := func([]string) {}
		if s.claims != nil && len(selected) > 0 {
			claimed := selected
			unclaim = s.claims.claim(claimed)
			defer func() { unclaim(claimed) }()
			s.refresh()
			selected = s.missingCachePaths(paths, infos, prio)
			// Another import may have published these while this one waited.
			unclaim(without(claimed, selected))
		}
		announce(without(paths, selected))
		lanes, release := fetch.borrow(min(len(sockets), len(selected)))
		defer release()
		check(json.NewEncoder(stdin).Encode(struct {
			Paths []string
			Lanes int
		}{selected, lanes}))
		// Journal a single reservation for the batch. NAR bytes are an
		// estimate: per-file block padding can still require extra extents.
		offsets := make([]int64, len(selected)+1)
		for i, p := range selected {
			n := infos[p].NarSize
			require(n > 0 && n <= s.capacity-offsets[i], "invalid cache closure size")
			offsets[i+1] = offsets[i] + align(n)
		}
		var base int64
		if len(selected) > 0 {
			base = s.reserve(offsets[len(selected)])
		}
		// The publisher needs its own catalog view. Commits replace it while
		// the lanes keep reserving space through this one.
		publisher := *s
		stream := newCacheImport(selected, infos, func(records map[string]*Object) {
			prepare(records)
			publisher.publish(records)
			names := slices.Sorted(maps.Keys(records))
			unclaim(names)
			announce(names)
		})
		// Join the publisher before the caller drops locks or its GC lease.
		stop := stream.start(func() { cmd.Process.Kill() })
		defer stop()
		var workers sync.WaitGroup
		failures := make(chan any, lanes)
		// Each lane requests its next path when it is free, so a large
		// transfer delays nothing else. An empty name ends the lane.
		var next atomic.Int64
		for _, socket := range sockets[:lanes] {
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() {
					if failure := recover(); failure != nil {
						failures <- failure
						cmd.Process.Kill()
					}
				}()
				arena := narArena{s: s}
				in := bufio.NewReaderSize(socket, 128<<10)
				for {
					i := int(next.Add(1)) - 1
					if i >= len(selected) {
						must(io.WriteString(socket, "\n"))
						return
					}
					p := selected[i]
					must(io.WriteString(socket, p+"\n"))
					arena.next, arena.end = base+offsets[i], base+offsets[i+1]
					stream.add(p, arena.read(in, infos[p]))
					must(io.WriteString(socket, "ok\n"))
				}
			}()
		}
		workers.Wait()
		close(failures)
		// A failed publication kills the adapter, so report it before the
		// broken streams it caused.
		if failure := stop(); failure != nil {
			panic(failure)
		}
		if failure := <-failures; failure != nil {
			panic(failure)
		}
		stdin.Close()
		_, err := r.ReadByte()
		require(err == io.EOF, "trailing cache stream data")
		stream.finish()
	}()
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			<-finished
			cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(stderr)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		line := lines.Bytes()
		raw, ok := bytes.CutPrefix(line, []byte("@nix "))
		if !ok || !json.Valid(raw) {
			status(s.events, cleanLog(line))
			continue
		}
		var msg struct {
			Action, Msg string
			Level       int
		}
		check(json.Unmarshal(raw, &msg))
		if msg.Action == "msg" {
			if msg.Level <= 3 {
				status(s.events, cleanLog([]byte(msg.Msg)))
			}
		} else if s.events != nil {
			send(s.events, frame{Activity: raw})
		}
	}
	check(lines.Err())
	failure := <-finished
	err := cmd.Wait()
	if failure != nil {
		panic(fmt.Errorf("cache import: %v", failure))
	}
	check(err)
}

// The members of paths that are not among the selected ones.
func without(paths, selected []string) []string {
	left := make(map[string]bool, len(selected))
	for _, p := range selected {
		left[p] = true
	}
	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return left[p] })
}

// Every generation carries a database snapshot and a root directory. Pace the
// commits of one import so a stream of small paths shares them. An import
// shorter than this still publishes once.
const importInterval = 500 * time.Millisecond

// Collects verified paths and publishes each one once its references are
// published or part of the same group.
type cacheImport struct {
	publish func(map[string]*Object)
	mu      sync.Mutex
	missing map[string]int      // references not yet publishable
	parents map[string][]string // importing paths that refer to this one
	waiting map[string]*Object  // verified, but missing references
	ready   map[string]*Object
}

func newCacheImport(selected []string, infos map[string]cachePath, publish func(map[string]*Object)) *cacheImport {
	c := &cacheImport{publish: publish, missing: map[string]int{}, parents: map[string][]string{},
		waiting: map[string]*Object{}, ready: map[string]*Object{}}
	importing := make(map[string]bool, len(selected))
	for _, p := range selected {
		importing[p] = true
	}
	for _, p := range selected {
		for _, ref := range infos[p].References {
			if ref != p && importing[ref] {
				c.missing[p]++
				c.parents[ref] = append(c.parents[ref], p)
			}
		}
	}
	return c
}

func (c *cacheImport) add(p string, obj *Object) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting[p] = obj
	queue := []string{p}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if c.waiting[p] == nil || c.missing[p] > 0 {
			continue
		}
		c.ready[p] = c.waiting[p]
		delete(c.waiting, p)
		for _, parent := range c.parents[p] {
			c.missing[parent]--
			queue = append(queue, parent)
		}
	}
}

func (c *cacheImport) flush() {
	c.mu.Lock()
	records := c.ready
	c.ready = map[string]*Object{}
	c.mu.Unlock()
	if len(records) > 0 {
		c.publish(records)
	}
}

// Publish in the background until stopped. The returned function waits for
// a commit in progress and reports the failure that ended publication.
func (c *cacheImport) start(abort func()) func() any {
	quit := make(chan struct{})
	done := make(chan struct{})
	var failure any
	go func() {
		defer close(done)
		defer func() {
			if failure = recover(); failure != nil {
				abort()
			}
		}()
		tick := time.NewTicker(importInterval)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				return
			case <-tick.C:
				c.flush()
			}
		}
	}()
	return sync.OnceValue(func() any {
		close(quit)
		<-done
		return failure
	})
}

// With every stream verified the rest is closed under references, even if
// the cache signed a reference cycle.
func (c *cacheImport) finish() {
	c.mu.Lock()
	maps.Copy(c.ready, c.waiting)
	clear(c.waiting)
	c.mu.Unlock()
	c.flush()
}

func (s *Store) findCache(paths []string) string {
	for _, cache := range s.TrustedCaches {
		cache = strings.TrimRight(cache, "/")
		if !available(cache, paths) {
			continue
		}
		return cache
	}
	return ""
}

// Validate the entire signed graph before reserving any space. A path already
// present in PMEM must agree with the signed NAR digest and length. Closures
// of the outputs that the most urgent builds wait for come first.
func (s *Store) missingCachePaths(outputs []string, infos map[string]cachePath, prio map[string]buildPriority) []string {
	selected := []string{}
	seen := map[string]bool{}
	urgency := map[string]buildPriority{}
	var current buildPriority
	outputs = slices.Clone(outputs)
	sort.SliceStable(outputs, func(i, j int) bool { return betterPriority(prio[outputs[i]], prio[outputs[j]]) })
	var queue []string
	for len(queue) > 0 || len(outputs) > 0 {
		// Finish one output's closure before starting the next.
		if len(queue) == 0 {
			queue = append(queue, outputs[0])
			current = prio[outputs[0]]
			outputs = outputs[1:]
		}
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		pathName(p)
		require(!strings.HasSuffix(p, ".drv"), "unexpected derivation in cache closure")
		info, ok := infos[p]
		require(ok, "incomplete cache closure: "+p)
		seen[p] = true
		urgency[p] = current
		queue = append(queue, info.References...)
		if obj := s.Objects[p]; obj != nil {
			hash := "sha256-" + base64.StdEncoding.EncodeToString(must(hex.DecodeString(obj.Hash)))
			require(hash == info.NarHash && obj.Size == info.NarSize, "cached NAR mismatch: "+p)
		} else {
			selected = append(selected, p)
		}
	}
	require(len(seen) == len(infos), "unrelated cache object")
	// Among equals start the largest transfers first to reduce the tail.
	sort.Slice(selected, func(i, j int) bool {
		ui, uj := urgency[selected[i]], urgency[selected[j]]
		if ui != uj {
			return betterPriority(ui, uj)
		}
		a, b := infos[selected[i]].NarSize, infos[selected[j]].NarSize
		if a == b {
			return selected[i] < selected[j]
		}
		return a > b
	})
	return selected
}

func (s *Store) substitute(cache string, outputs []string, drvs []string) bool {
	if s.events != nil {
		s.events = &eventWriter{out: s.events}
	}
	return s.substituteBatch(&fetchBatchJob{cache: cache, paths: outputs, drvs: drvs}, func([]string) {})
}

// Calls published with paths of the batch as they become visible, possibly
// from another goroutine but never concurrently or after returning. Their
// output locks are released first, so other sessions can use them too.
func (s *Store) substituteBatch(batch *fetchBatchJob, published func([]string)) bool {
	cache, outputs := batch.cache, batch.paths
	unlocks := map[string]func(){}
	defer func() {
		for _, unlock := range unlocks {
			unlock()
		}
	}()
	for _, p := range outputs {
		unlocks[p] = s.lockOutput(p)
	}
	announce := func(paths []string) {
		for _, p := range paths {
			if unlock := unlocks[p]; unlock != nil {
				unlock()
				delete(unlocks, p)
			}
		}
		published(paths)
	}
	missing := outputs
	update := func() bool {
		s.refresh()
		var present, absent []string
		for _, p := range missing {
			if s.Objects[p] == nil {
				absent = append(absent, p)
			} else {
				present = append(present, p)
			}
		}
		missing = absent
		announce(present)
		return len(missing) == 0
	}
	// Published paths need no slot. Others can arrive while waiting for one.
	if update() {
		return true
	}
	defer s.fetchers().acquirePriority(batch.prio, nil)()
	if update() {
		return true
	}
	if cache == "" {
		status(s.events, "Pasiv: checking trusted caches for "+outputs[0])
		cache = s.findCache(missing)
		if cache == "" {
			return false
		}
	}
	status(s.events, fmt.Sprintf("Pasiv: fetching %d paths from %s", len(missing), cache))
	// A substitution-only request supplies no trusted derivation metadata.
	// Only the signed cache may establish path identities and references.
	type origin struct {
		drv string
		out Output
	}
	origins := map[string][]origin{}
	for _, drv := range batch.drvs {
		for _, o := range s.plan(drv).Outputs {
			origins[o.Path] = append(origins[o.Path], origin{drv, o})
		}
	}
	s.streamCache(s.adapter, cache, missing, batch.urgency, func(records map[string]*Object) {
		for p, obj := range records {
			for _, o := range origins[p] {
				checkFixed(s.f, obj, o.out)
				obj.Drv = o.drv
			}
		}
	}, announce)
	s.refresh()
	return true
}
