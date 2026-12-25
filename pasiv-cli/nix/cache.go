package pasivnix

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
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
// NARs directly into unpublished arena extents.
func (s *Store) streamCache(adapter, cache string, paths []string) map[string]*Object {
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
	var records map[string]*Object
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
		selected := s.missingCachePaths(paths, infos)
		if s.claims != nil && len(selected) > 0 {
			s.releaseCache = s.claims.claim(selected)
			s.refresh()
			selected = s.missingCachePaths(paths, infos)
		}
		lanes, release := fetch.borrow(min(len(sockets), len(selected)))
		defer release()
		check(json.NewEncoder(stdin).Encode(struct {
			Paths []string
			Lanes int
		}{selected, lanes}))
		// Journal a single reservation for the batch. NAR bytes are an
		// estimate: per-file block padding can still require extra extents.
		arenas := make([]narArena, lanes)
		var total int64
		for i, p := range selected {
			n := infos[p].NarSize
			require(n > 0 && n <= s.capacity-total, "invalid cache closure size")
			total += n
			arenas[i%lanes].end += n
		}
		if total > 0 {
			var size int64
			for i := range arenas {
				size += align(arenas[i].end)
			}
			pos := s.reserve(size)
			for i := range arenas {
				end := pos + align(arenas[i].end)
				arenas[i] = narArena{s: s, next: pos, end: end}
				pos = end
			}
		}
		results := make([]*Object, len(selected))
		var workers sync.WaitGroup
		failures := make(chan any, lanes)
		for i, socket := range sockets[:lanes] {
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() {
					if failure := recover(); failure != nil {
						failures <- failure
						cmd.Process.Kill()
					}
				}()
				arena := &arenas[i]
				stream := bufio.NewReaderSize(socket, 128<<10)
				for j := i; j < len(selected); j += lanes {
					results[j] = arena.read(stream, infos[selected[j]])
					must(io.WriteString(socket, "ok\n"))
				}
			}()
		}
		workers.Wait()
		close(failures)
		if failure := <-failures; failure != nil {
			panic(failure)
		}
		records = map[string]*Object{}
		for j, p := range selected {
			records[p] = results[j]
		}
		stdin.Close()
		_, err := r.ReadByte()
		require(err == io.EOF, "trailing cache stream data")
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
	return records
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
// present in PMEM must agree with the signed NAR digest and length.
func (s *Store) missingCachePaths(outputs []string, infos map[string]cachePath) []string {
	selected := []string{}
	seen := map[string]bool{}
	queue := append([]string(nil), outputs...)
	for len(queue) > 0 {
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
		queue = append(queue, info.References...)
		if obj := s.Objects[p]; obj != nil {
			hash := "sha256-" + base64.StdEncoding.EncodeToString(must(hex.DecodeString(obj.Hash)))
			require(hash == info.NarHash && obj.Size == info.NarSize, "cached NAR mismatch: "+p)
		} else {
			selected = append(selected, p)
		}
	}
	require(len(seen) == len(infos), "unrelated cache object")
	// Start the largest transfers first to reduce the tail of the batch.
	sort.Slice(selected, func(i, j int) bool {
		a, b := infos[selected[i]].NarSize, infos[selected[j]].NarSize
		if a == b {
			return selected[i] < selected[j]
		}
		return a > b
	})
	return selected
}

func (s *Store) substitute(cache string, outputs []string, drvs []string) bool {
	return s.substitutePriority(cache, outputs, drvs, buildPriority{})
}

func (s *Store) substitutePriority(cache string, outputs []string, drvs []string, prio buildPriority) bool {
	for _, p := range outputs {
		defer s.lockOutput(p)()
	}
	defer s.fetchers().acquirePriority(prio, nil)()
	s.refresh()
	var missing []string
	for _, p := range outputs {
		if s.Objects[p] == nil {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return true
	}
	if cache == "" {
		status(s.events, "Pasiv: checking trusted caches for "+outputs[0])
		cache = s.findCache(missing)
		if cache == "" {
			return false
		}
	}
	label := fmt.Sprintf("%d paths from %s", len(missing), cache)
	status(s.events, "Pasiv: fetching "+label)
	defer func() {
		if s.releaseCache != nil {
			s.releaseCache()
			s.releaseCache = nil
		}
	}()
	records := s.streamCache(s.adapter, cache, missing)
	// A substitution-only request supplies no trusted derivation metadata.
	// Only the signed cache may establish path identities and references.
	for _, drv := range drvs {
		for _, o := range s.plan(drv).Outputs {
			if obj := records[o.Path]; obj != nil {
				checkFixed(s.f, obj, o)
				obj.Drv = drv
			}
		}
	}
	status(s.events, "Pasiv: publishing cached closure for "+label)
	s.publish(records)
	return true
}
