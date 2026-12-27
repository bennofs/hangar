package pasivnix

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Info struct {
	CA         string
	References []string
}

func timingsEnabled() bool {
	return os.Getenv("PASIV_NIX_TIMINGS") == "1"
}

func (c Config) rpc(req Request, inputs map[string]Info) Response {
	in := c.dialCoordinator()
	defer in.Close()
	switch req.Op {
	case "bootstrap", "online", "roots", "shutdown", "pins", "retired", "proposal", "release", "reclaim":
		check(in.SetDeadline(time.Now().Add(time.Minute)))
	}
	out := bufio.NewReader(in)
	enc := json.NewEncoder(in)
	req.Incarnation = c.Incarnation
	req.Format = volumeFormat
	if timingsEnabled() {
		req.Timings = true
	}
	check(enc.Encode(req))
	if req.Op == "sync" {
		response := receive(out, printStatus)
		missing := response.Missing
		var drvs map[string]json.RawMessage
		var scratch *os.File
		for i, p := range missing {
			if len(missing) > 10 && (i%25 == 0 || i+1 == len(missing)) {
				printStatus(fmt.Sprintf("Pasiv: uploading input %d of %d (%s)", i+1, len(missing), filepath.Base(p)))
			}
			info, ok := inputs[p]
			require(ok, "unexpected source request")
			u := Upload{Refs: info.References}
			if strings.HasSuffix(p, ".drv") {
				// Amortize Nix startup without retaining the whole graph.
				if drvs[filepath.Base(p)] == nil {
					var batch []string
					for _, dep := range missing[i:min(i+128, len(missing))] {
						_, ok := inputs[dep]
						require(ok, "unexpected derivation request")
						if strings.HasSuffix(dep, ".drv") {
							batch = append(batch, dep)
						}
					}
					drvs = show("local", batch...)
				}
				u.Drv = drvs[filepath.Base(p)]
				require(u.Drv != nil, "missing derivation")
				checkUpload(in, out, enc.Encode(u))
				continue
			}
			// --load-db omits CA strings. For retained inputs recover the
			// original method, which the coordinator verifies again on upload.
			kind := response.Sources[p]
			u.Text = kind == "text" || strings.HasPrefix(info.CA, "text:sha256:")
			u.Flat = kind == "flat" || strings.HasPrefix(info.CA, "fixed:sha256:")
			u.Infer = info.CA == "" && kind == ""
			require(u.Infer || u.Text || u.Flat || kind == "source" || strings.HasPrefix(info.CA, "fixed:r:sha256:"), "unsupported input or client build output: "+p)
			if scratch == nil {
				scratch = must(os.CreateTemp("", "source-"))
				defer os.Remove(scratch.Name())
				defer scratch.Close()
			}
			u.Length = pack(scratch, []string{p})
			checkUpload(in, out, enc.Encode(u))
			_, err := io.CopyN(in, io.NewSectionReader(scratch, 0, u.Length), u.Length)
			checkUpload(in, out, err)
			check(scratch.Truncate(0))
		}
	}
	reply := receive(out, printStatus).Result
	require(reply != nil, "invalid coordinator response")
	return *reply
}

// The coordinator reports a rejected input and closes the connection while
// the client still writes. Prefer its report over the resulting reset.
func checkUpload(conn net.Conn, out *bufio.Reader, err error) {
	if err == nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var f frame
		line, failed := out.ReadBytes('\n')
		if failed != nil || json.Unmarshal(line, &f) != nil {
			panic(err)
		}
		if f.Error != "" {
			panic(fmt.Errorf("%s", f.Error))
		}
	}
}

func (c Config) push(roots []string) {
	// Query Nix once for the closure. Send children before parents, including
	// text references. Unknown, non-content-addressed inputs cannot be uploaded.
	var paths map[string]Info
	args := []string{"nix", "path-info", "--store", "local", "--json", "--json-format", "1", "--recursive"}
	check(json.Unmarshal([]byte(run(nil, append(args, roots...)...)), &paths))
	seen := map[string]bool{}
	var leaves, order []string
	var visit func(string)
	visit = func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		info, ok := paths[p]
		require(ok, "missing local input")
		for _, dep := range info.References {
			visit(dep)
		}
		// Send independent sources together so the coordinator can register
		// them in one transaction. Keep all other inputs in dependency order.
		if len(info.References) == 0 && !strings.HasSuffix(p, ".drv") {
			leaves = append(leaves, p)
		} else {
			order = append(order, p)
		}
	}
	for _, p := range roots {
		visit(p)
	}
	order = append(leaves, order...)
	c.rpc(Request{Op: "sync", Paths: order}, paths)
	for _, p := range order {
		dequeue(c.State, filepath.Base(p))
	}
}
func dequeue(state, name string) {
	err := os.Remove(state + "/queue/" + name)
	if !os.IsNotExist(err) {
		check(err)
	}
}
func (c Config) flush(roots []string) {
	// Serialize queue drains only. A foreground request must not wait for
	// unrelated evaluations. Inputs are immutable and the coordinator
	// coalesces overlapping publications after checking their NAR hashes.
	if roots == nil {
		if c.frozen() {
			return
		}
		defer lock(c.State + "/upload.lock")()
		for _, e := range must(os.ReadDir(c.State + "/queue")) {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if _, err := os.Lstat(prefix + e.Name()); os.IsNotExist(err) {
				dequeue(c.State, e.Name()) // collected before its upload
				continue
			}
			roots = append(roots, prefix+e.Name())
		}
	}
	if len(roots) == 0 {
		return
	}
	c.push(roots)
}
func (c Config) advance() {
	require(!c.frozen(), "client shut down")
	// Do not fall back to an older manifest slot after a clean stop.
	// Its metadata may already have been reclaimed.
	var online *View
	var fetcher string
	if c.VM != "" && !c.mounted().active() {
		var seed onlineSeed
		if load(c.State+"/online-seed", &seed) && seed.Boot == bootID() {
			_ = os.Remove(c.State + "/online-seed")
			online = &seed.View
			if seed.FetcherPath != "" && os.Getenv("PASIV_NIX_FETCHER_CACHE") == "1" {
				fetcher = seed.FetcherPath
			}
		} else {
			reply := c.rpc(Request{Op: "online", Boot: bootID()}, nil)
			online = &reply.View
			if reply.FetcherPath != "" && os.Getenv("PASIV_NIX_FETCHER_CACHE") == "1" {
				fetcher = reply.FetcherPath
			}
		}
	}
	if m := c.mounted(); !m.active() && len(m.Released) > 0 {
		// This boot registers everything again. Take back the answer, and
		// use the view from after that.
		reply := c.rpc(Request{Op: "reclaim", Since: m.Proposal}, nil)
		online = &reply.View
	}
	m := c.mounted()
	if !m.active() {
		var v View
		if online != nil {
			v = *online
		} else {
			v = c.manifest().view()
		}
		require(v.Generation >= m.Generation, "missing boot manifest")
		c.install(v)
		if fetcher != "" {
			safe(func() { mountFetcher(fetcher) })
		}
		return
	}
	if v := c.manifest().view(); v.Generation > m.Generation {
		c.install(v)
	}
}

// A stalled upload must not block publication to this VM.
func periodically(task func()) {
	for {
		func() {
			defer func() {
				if err := recover(); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}()
			task()
		}()
		time.Sleep(time.Second)
	}
}

func (c Config) refresh() {
	defer lock(c.State + "/client.lock")()
	if !c.frozen() {
		c.advance()
	}
}

// These commands run only in the client VM. The native adapter calls realise
// on a miss and waits for registration before it answers the Nix client.
func (c Config) Client(argv []string) {
	require(len(argv) > 0, "usage: pasiv-nix-client daemon|sync|prune")
	op, args := argv[0], argv[1:]
	switch op {
	case "shutdown":
		c.reportRoots(true)
		return
	case "daemon", "sync", "prune", "realise", "refresh":
	default:
		panic("unknown client command")
	}
	check(os.MkdirAll(c.State+"/queue", 0700))
	if op == "daemon" {
		c.daemon()
		return
	}
	if !c.mounted().active() {
		c.refresh()
	}
	switch op {
	case "prune":
		c.prune()
	case "sync":
		c.flush(nil)
		c.refresh()
	case "refresh":
		require(len(args) == 1, "expected one store path")
		pathName(args[0])
		c.refresh()
		defer lock(c.State + "/client.lock")()
		c.reclaim(args)
	case "realise":
		require(len(args) >= 1 && strings.HasSuffix(args[0], ".drv"), "expected one derivation")
		pathName(args[0])
		timings := timingsEnabled()
		tRealise := time.Now()
		var syncDur, buildDur, viewDur time.Duration
		var r Response
		// Leave the input closure on the background queue for ordinary
		// signed substitutions. Fixed outputs still need checkFixed.
		if len(args) > 1 && len(args) <= 257 {
			var plan Plan
			check(json.Unmarshal(show("local", args[0])[filepath.Base(args[0])], &plan))
			eligible := plan.allowSubstitutes()
			for _, o := range plan.Outputs {
				eligible = eligible && o.Hash == "" && o.Path != ""
			}
			if eligible {
				r = c.rpc(Request{Op: "substitute", Paths: args[1:]}, nil)
			}
		}
		if len(r.Paths) == 0 {
			printStatus("Pasiv: synchronising " + args[0])
			tSync := time.Now()
			c.flush(args[:1])
			syncDur = time.Since(tSync)
			tBuild := time.Now()
			r = c.rpc(Request{Op: "build", Path: args[0]}, nil)
			buildDur = time.Since(tBuild)
		}
		tView := time.Now()
		defer lock(c.State + "/client.lock")()
		require(!c.frozen(), "client shut down")
		if gen := c.mounted().Generation; gen < r.View.Generation {
			c.install(r.View)
		}
		c.reclaim(r.Paths)
		viewDur = time.Since(tView)
		for _, p := range r.Paths {
			pathName(p)
			must(os.Lstat(p))
		}
		if timings {
			printStatus(fmt.Sprintf(
				"Pasiv timing: outer phase=realise drv=%s total=%s input_sync=%s build_rpc=%s client_view_install=%s generation=%d",
				args[0],
				time.Since(tRealise).Round(10*time.Microsecond),
				syncDur.Round(10*time.Microsecond),
				buildDur.Round(10*time.Microsecond),
				viewDur.Round(10*time.Microsecond),
				c.mounted().Generation,
			))
		}
	}
}
