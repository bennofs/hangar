package pasivnix

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type jobTiming struct {
	Prep          time.Duration
	Restore       time.Duration
	GuestStart    time.Duration
	PrebootToExec time.Duration
	ViewInstall   time.Duration
	ViewSteps     string
	Select        time.Duration
	NixBuild      time.Duration
	Pack          time.Duration
	Stop          time.Duration
	CopyOrClone   time.Duration
	TransferMode  string
	TransferBytes int64
	Generation    int
}

type Job struct {
	Fetch   *fetchHint `json:",omitempty"`
	Network bool       `json:"-"`
	Timings bool       `json:",omitempty"`
	Timing  *jobTiming `json:"-"`
	Drv     string
	Outputs []string
	View    View
	// Store paths the build may read, by layer of View. Nil allows all.
	Paths [][]string `json:",omitempty"`
}

func (s *Store) closure(paths []string) map[string]bool {
	seen := map[string]bool{}
	for len(paths) > 0 {
		p := paths[0]
		paths = paths[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		obj := s.Objects[p]
		require(obj != nil, "unknown closure member")
		paths = append(paths, obj.Refs...)
	}
	return seen
}

func (s *Store) validateChecks(plan *Plan, name string, obj *Object) {
	// Enforce direct and transitive restrictions on the coordinator even if the
	// builder skipped all of Nix's checks.
	attrs := map[string]json.RawMessage{}
	if raw := plan.StructuredAttrs["outputChecks"]; raw != nil {
		var checks map[string]map[string]json.RawMessage
		check(json.Unmarshal(raw, &checks))
		for k, v := range checks[name] {
			attrs[k] = v
		}
	}
	for _, key := range []string{"allowedReferences", "disallowedReferences", "allowedRequisites", "disallowedRequisites"} {
		if value, ok := plan.Env[key]; ok {
			attrs[key] = jsonBytes(strings.Fields(value))
		}
		if v := plan.StructuredAttrs[key]; v != nil {
			attrs[key] = v
		}
	}
	for k, v := range attrs {
		if string(v) == "null" {
			continue
		}
		switch k {
		case "maxSize", "maxClosureSize":
			var limit int64
			check(json.Unmarshal(v, &limit))
			size := obj.Size
			if k == "maxClosureSize" {
				size = 0
				for p := range s.closure([]string{plan.Outputs[name].Path}) {
					size += s.Objects[p].Size
				}
			}
			require(size <= limit, "output size limit exceeded")
		case "allowedReferences", "disallowedReferences", "allowedRequisites", "disallowedRequisites":
			var names []string
			check(json.Unmarshal(v, &names))
			set := map[string]bool{}
			for _, p := range names {
				if o, ok := plan.Outputs[p]; ok {
					p = o.Path
				}
				set[p] = true
			}
			refs := map[string]bool{}
			for _, p := range obj.Refs {
				refs[p] = true
			}
			if strings.HasSuffix(k, "Requisites") {
				refs = s.closure([]string{plan.Outputs[name].Path})
				delete(refs, plan.Outputs[name].Path)
			}
			for p := range refs {
				require(set[p] == strings.HasPrefix(k, "allowed"), "output reference restriction violated")
			}
		default:
			panic("unsupported Nix output check: " + k)
		}
	}
}

func (p *Plan) allowSubstitutes() bool {
	if attr, ok := p.StructuredAttrs["allowSubstitutes"]; ok {
		return string(attr) == "true"
	}
	v, ok := p.Env["allowSubstitutes"]
	return !ok || v == "1"
}

func (p *Plan) fixed() bool {
	for _, o := range p.Outputs {
		if o.Hash != "" {
			return true
		}
	}
	return false
}

func (s *Store) derivation(drv string) (*Plan, []string) {
	pathName(drv)
	plan := s.plan(drv)
	var outputs []string
	for _, desc := range plan.Outputs {
		outputs = append(outputs, desc.Path)
	}
	sort.Strings(outputs)
	return plan, outputs
}

func (s *Store) realise(drv string, g *buildGraph) []string {
	return s.realiseScheduled(drv, g, buildPriority{}, nil, nil)
}

func (s *Store) realiseScheduled(drv string, g *buildGraph, prio buildPriority, onEnqueued, onDone func()) []string {
	plan, outputs := s.derivation(drv)
	var inputs []string
	complete := func() bool {
		for _, p := range outputs {
			if s.Objects[p] == nil {
				return false
			}
		}
		return true
	}
	if complete() {
		if onEnqueued != nil {
			onEnqueued()
		}
		if onDone != nil {
			onDone()
		}
		return outputs
	}
	if !g.scheduled {
		g.dependencies(plan)
	}
	for input, spec := range plan.Inputs.Drvs {
		dep := prefix + input
		for _, name := range spec.Outputs {
			inputs = append(inputs, s.plan(dep).Outputs[name].Path)
		}
	}
	for _, file := range plan.Inputs.Srcs {
		inputs = append(inputs, prefix+file)
	}
	// Lock after dependencies, in a stable order across multi-output builds.
	unlocks := make([]func(), 0, len(outputs))
	unlockAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
		unlocks = nil
	}
	defer unlockAll()
	for _, p := range outputs {
		unlocks = append(unlocks, s.lockOutputNotify(p, onEnqueued))
	}
	releaseSlot := sync.OnceFunc(s.poolSlots.acquirePriority(prio, onEnqueued))
	defer releaseSlot()
	s.refresh()
	if complete() {
		unlockAll()
		if onDone != nil {
			onDone()
		}
		return outputs
	}
	candidates := map[string]string{}
	needed := s.closure(inputs)
	for p := range needed {
		candidates[p[len(prefix):len(prefix)+32]] = p
	}
	for _, p := range outputs {
		candidates[p[len(prefix):len(prefix)+32]] = p
	}
	sentFinished := false
	if s.events != nil {
		send(s.events, frame{Build: drv})
		// The graph drains siblings before returning an error. Close this
		// activity even if publication fails.
		defer func() {
			if failure := recover(); failure != nil {
				send(s.events, frame{Failed: true, Finished: drv, Status: fmt.Sprintf("Pasiv: %s failed: %v", drv, failure)})
				panic(failure)
			}
			if !sentFinished {
				send(s.events, frame{Built: true, Finished: drv})
			}
		}()
	}
	launch := g.launch
	if launch == nil {
		launch = s.launch
	}
	var timing *jobTiming
	if s.timings {
		timing = &jobTiming{}
	}
	tJobStart := time.Now()
	// Nix also opens the derivation and its direct inputs, but nothing
	// deeper in the derivation graph.
	needed[drv] = true
	for input := range plan.Inputs.Drvs {
		needed[prefix+input] = true
	}
	view := s.view(0)
	selected := s.selectPaths(view, needed)
	if timing != nil {
		timing.Select = time.Since(tJobStart)
	}
	extent := launch(Job{Drv: drv, Outputs: outputs, View: view, Paths: selected, Network: plan.fixed(), Timings: s.timings, Timing: timing})
	tVerifyStart := time.Now()
	reader, release := s.readClone(extent)
	defer release()
	trees := unpack(reader, extent.Offset, extent.Length, len(outputs))
	verified := make([]*Object, len(outputs))
	s.poolSlots.verify(len(outputs), func(i int) {
		verified[i] = inspect(reader, trees[i], candidates)
	})
	records := map[string]*Object{}
	for i, p := range outputs {
		obj := verified[i]
		obj.Drv = drv
		records[p] = obj
		if old := s.Objects[p]; old != nil {
			require(old.Hash == obj.Hash, "existing output changed")
		}
		if old, ok := s.Evicted[p]; ok {
			require(old.Hash == obj.Hash, "conflicting retained store object")
		}
		s.Objects[p] = obj
	}
	for key, out := range plan.Outputs {
		obj := records[out.Path]
		checkFixed(reader, obj, out)
		s.validateChecks(plan, key, obj)
	}
	verifyDur := time.Since(tVerifyStart)
	// The output is verified in the arena and the VM is gone. Let another
	// build run while this one waits for its commit. The output locks stay
	// held until then.
	releaseSlot()
	status(s.events, "Pasiv: publishing "+drv)
	publishWait, publishDur := s.publishTimed(records)
	if s.timings && timing != nil {
		totalJob := time.Since(tJobStart)
		status(s.events, fmt.Sprintf(
			"Pasiv timing: drv=%s total_job=%s select=%s prep=%s restore=%s guest_start=%s preboot_to_execute=%s view_install=%s%s nix_build=%s pack=%s stop=%s copy_or_clone=%s transfer_mode=%s transfer_bytes=%d verify=%s publish=%s publish_wait=%s generation=%d",
			drv,
			totalJob.Round(10*time.Microsecond),
			timing.Select.Round(10*time.Microsecond),
			timing.Prep.Round(10*time.Microsecond),
			timing.Restore.Round(10*time.Microsecond),
			timing.GuestStart.Round(10*time.Microsecond),
			timing.PrebootToExec.Round(10*time.Microsecond),
			timing.ViewInstall.Round(10*time.Microsecond),
			timing.ViewSteps,
			timing.NixBuild.Round(10*time.Microsecond),
			timing.Pack.Round(10*time.Microsecond),
			timing.Stop.Round(10*time.Microsecond),
			timing.CopyOrClone.Round(10*time.Microsecond),
			timing.TransferMode,
			timing.TransferBytes,
			verifyDur.Round(10*time.Microsecond),
			publishDur.Round(10*time.Microsecond),
			publishWait.Round(10*time.Microsecond),
			timing.Generation,
		))
	}
	if s.events != nil {
		send(s.events, frame{Built: true, Finished: drv})
		sentFinished = true
	}
	unlockAll()
	if onDone != nil {
		onDone()
	}
	return outputs
}

// Newline-framed control messages with explicitly sized binary source bodies.
type Request struct {
	Incarnation string      `json:",omitempty"`
	Hints       []fetchHint `json:",omitempty"`

	Boot     string   `json:",omitempty"`
	Roots    []string `json:",omitempty"`
	Private  []Extent `json:",omitempty"`
	Round    int      `json:",omitempty"`
	Pins     []Extent `json:",omitempty"`
	Timings  bool     `json:",omitempty"`
	Op, Path string
	Paths    []string
	Since    int
}
type Upload struct {
	Refs   []string
	Text   bool
	Infer  bool `json:",omitempty"`
	Flat   bool `json:",omitempty"`
	Length int64
	Drv    json.RawMessage
}
type Response struct {
	Release     *Release `json:",omitempty"`
	FetcherPath string   `json:",omitempty"`
	Paths       []string
	View        View
}

func message(r *bufio.Reader, v any) {
	var b bytes.Buffer
	for {
		part, err := r.ReadSlice('\n')
		require(b.Len()+len(part) <= maxMetadata, "message too large")
		b.Write(part)
		if err == nil {
			break
		}
		if err != bufio.ErrBufferFull {
			check(err)
		}
	}
	check(json.Unmarshal(b.Bytes(), v))
}
func (s *Store) serve(in io.Reader, out io.Writer) {
	defer reportFailure(out)
	// An idle connection has no arena state to protect yet.
	r := bufio.NewReader(in)
	var req Request
	message(r, &req)
	if s.managed() {
		defer shared(s.State + "/gc.lock")()
		s.refresh()
		if s.dynamic() {
			require(req.Incarnation == s.peer && slices.Contains(s.Clients, s.peer), "client incarnation changed")
		}
	}
	s.events = out
	s.timings = req.Timings || os.Getenv("PASIV_NIX_TIMINGS") == "1"
	reply := Response{}
	switch req.Op {
	case "fetch":
		require(len(req.Hints) <= 32, "too many fetch hints")
		if s.hints != nil {
			for _, h := range req.Hints {
				require(h.valid(), "invalid fetch hint")
			}
			select {
			case s.hints <- fetchBatch{s.peer, req.Hints}:
			default:
			}
		}
		send(out, frame{Result: &reply})
		return
	case "sync":
		var missing []string
		sources := map[string]string{}
		seen := map[string]bool{}
		for _, p := range req.Paths {
			pathName(p)
			require(!seen[p], "duplicate input")
			seen[p] = true
			if s.Objects[p] == nil {
				missing = append(missing, p)
				if kind := s.Evicted[p].Source; kind != "" {
					sources[p] = kind
				}
			}
		}
		send(out, frame{Missing: missing, Sources: sources})
		importer := drvImporter{s: s}
		defer importer.close()
		pending := map[string]*Object{}
		var batch []string
		for _, p := range missing {
			var u Upload
			message(r, &u)
			var obj *Object
			if strings.HasSuffix(p, ".drv") {
				// libnix needs every referenced source before writing a derivation.
				s.registerSources(batch)
				batch = batch[:0]
				obj = importer.add(p, u.Drv)
			} else {
				obj = s.addSource(p, u, r)
				batch = append(batch, p)
			}
			s.Objects[p] = obj
			pending[p] = obj
		}
		importer.close()
		s.registerSources(batch)
		s.publish(pending)
	case "substitute":
		require(len(req.Paths) > 0 && len(req.Paths) <= 256, "invalid substitution request")
		sort.Strings(req.Paths)
		for i, p := range req.Paths {
			pathName(p)
			require(!strings.HasSuffix(p, ".drv") && (i == 0 || req.Paths[i-1] != p), "invalid substitution path")
		}
		if s.substitute("", req.Paths, nil) {
			reply.Paths = req.Paths
		}
	case "build":
		reply.Paths = s.build(req.Path, nil)
	case "bootstrap":
		require(s.dynamic() && req.Boot != "", "expected managed client")
		for _, p := range s.Peers {
			if p.Incarnation == s.peer {
				r := s.offerBoot(p.VM, req.Boot, req.Path)
				reply.Release = &r
				break
			}
		}
		require(reply.Release != nil, "missing boot lease")
	case "online", "roots", "shutdown":
		if s.managed() {
			s.recordClient(req)
		}
	case "pins":
		s.report(s.peer, req.Round, req.Since, req.Pins)
	case "catchup":
		require(req.Since >= 0 && req.Since <= s.Generation, "invalid generation")
		reply.View = s.view(0)
		missing := map[string]*Object{}
		for p, o := range s.Objects {
			if o.Published > req.Since || o.Published == 0 {
				missing[p] = o
			}
		}
		if len(missing) > 0 {
			var end int64
			require(s.catalog.load("tail", &end), "missing allocation journal")
			reply.View.Increment = s.layer(missing, end)
			check(s.f.Sync())
		}
		send(out, frame{Result: &reply})
		return
	case "view":
	default:
		panic(fmt.Errorf("unknown operation"))
	}
	if s.managed() {
		switch req.Op {
		case "sync":
			s.touch(req.Paths)
		case "build", "substitute":
			s.touch(reply.Paths)
		}
	}
	reply.View = s.updates(req.Since)
	if req.Op == "online" {
		reply.View = s.view(0)
		if s.FetcherCache {
			if p := s.fetcher().Image; s.Objects[p] != nil {
				reply.FetcherPath = p
			}
		}
	}
	send(out, frame{Result: &reply})
}
