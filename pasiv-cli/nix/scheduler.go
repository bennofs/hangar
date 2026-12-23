package pasivnix

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

type Job struct {
	Fetch   *fetchHint `json:",omitempty"`
	Drv     string
	Outputs []string
	View    View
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

func (s *Store) derivation(drv string) (*Plan, []string) {
	pathName(drv)
	o := s.Objects[drv]
	require(o != nil && o.Plan != nil, "unregistered derivation")
	plan := o.Plan
	var outputs []string
	for _, desc := range plan.Outputs {
		outputs = append(outputs, desc.Path)
	}
	sort.Strings(outputs)
	return plan, outputs
}

func (s *Store) realise(drv string, g *buildGraph) []string {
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
		return outputs
	}
	g.dependencies(plan)
	for input, spec := range plan.Inputs.Drvs {
		dep := prefix + input
		for _, name := range spec.Outputs {
			inputs = append(inputs, s.Objects[dep].Plan.Outputs[name].Path)
		}
	}
	for _, file := range plan.Inputs.Srcs {
		inputs = append(inputs, prefix+file)
	}
	// Lock after dependencies, in a stable order across multi-output builds.
	if g.staged == nil {
		for _, p := range outputs {
			defer s.lockOutput(p)()
		}
	}
	defer s.poolSlots.acquire()()
	if g.staged == nil {
		s.refresh()
	} else {
		g.staged.snapshot(s)
	}
	if complete() {
		return outputs
	}
	view := s.view(0)
	extra := map[string]*Object{}
	candidates := map[string]string{}
	for p := range s.closure(inputs) {
		if g.staged != nil && g.base.Objects[p] == nil {
			extra[p] = s.Objects[p]
		}
		candidates[p[len(prefix):len(prefix)+32]] = p
	}
	for _, p := range outputs {
		candidates[p[len(prefix):len(prefix)+32]] = p
	}
	if s.events != nil {
		send(s.events, frame{Build: drv})
		// The graph drains siblings before returning an error. Close this
		// activity before releasing its slot, even if publication fails.
		defer func() {
			if failure := recover(); failure != nil {
				send(s.events, frame{Failed: true, Finished: drv, Status: fmt.Sprintf("Pasiv: %s failed: %v", drv, failure)})
				panic(failure)
			}
			send(s.events, frame{Built: true, Finished: drv})
		}()
	}
	launch := g.launch
	if launch == nil {
		launch = s.launch
	}
	if len(extra) > 0 {
		var end int64
		require(load(s.State+"/tail", &end), "missing allocation journal")
		view.Layers = append(view.Layers, s.layer(extra, end))
		check(s.f.Sync())
	}
	if g.staged != nil && s.Current.ID != "" {
		view.Database = g.staged.database(s)
	}
	extent := launch(Job{Drv: drv, Outputs: outputs, View: view})
	volume := s.openMetadata()
	defer volume.Close()
	reader := cloneReader{volume}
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
	if g.staged != nil {
		g.staged.add(records)
	} else {
		status(s.events, "Pasiv: publishing "+drv)
		s.publish(records)
	}
	return outputs
}

// Newline-framed control messages with explicitly sized binary source bodies.
type Request struct {
	Hints []fetchHint `json:",omitempty"`

	Boot     string   `json:",omitempty"`
	Roots    []string `json:",omitempty"`
	Private  []Extent `json:",omitempty"`
	Round    int      `json:",omitempty"`
	Pins     []Extent `json:",omitempty"`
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
			require(slices.Contains(s.Clients, s.peer), "unknown dynamic peer")
		}
	}
	s.events = out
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
			if p.Key == s.peer {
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
			require(load(s.State+"/tail", &end), "missing allocation journal")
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
			if db := s.databaseSeed(); db.Generation != 0 && db.Generation == s.Generation {
				reply.View.Database = &db
			}
		}
	}
	send(out, frame{Result: &reply})
}
