package pasivnix

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// A path in use must never leave the root directory. The coordinator only
// knows old root reports, so it asks first. It announces the paths it wants
// to evict, every client unregisters those it doesn't use and names the
// others, and only then the coordinator removes what nobody kept.
type Proposal struct {
	ID       int // generation that announced it
	Paths    []string
	Kept     []string // needed by a client or requested since
	Answered []string // clients that unregistered all other paths
	// When the last round evicted nothing. Clients can hold on to paths that
	// their root reports don't list, so avoid asking again right away.
	Futile int64
}

const futileDelay = 10 * time.Minute

func (s *Store) proposal() (p Proposal) {
	if s.Proposal != 0 {
		require(s.catalog.load("proposal", &p) && p.ID == s.Proposal, "missing GC proposal")
	}
	return p
}

// Requests hold the shared GC lease, so the proposal can change but not end.
func (s *Store) editProposal(edit func(*Proposal)) {
	if s.Proposal == 0 {
		return
	}
	defer lock(s.State + "/allocation.lock")()
	p := s.proposal()
	edit(&p)
	s.catalog.save("proposal", p)
}

func (s *Store) propose(paths []string) {
	require(s.Proposal == 0, "unfinished GC proposal")
	slices.Sort(paths)
	s.Proposal = s.Generation + 1
	// Without the commit below nobody looks at this record.
	s.catalog.save("proposal", Proposal{ID: s.Proposal, Paths: paths})
	s.nextGeneration(nil)
	check(s.f.Sync())
	s.commitCatalog(nil, false)
	s.announce()
	fmt.Printf("generation %d: proposed to evict %d paths; awaiting clients\n", s.Generation, len(paths))
}

func (s *Store) answer(client string, id int, kept []string) {
	require(client != "" && slices.Contains(s.Clients, client), "unknown GC client")
	require(id != 0 && id == s.Proposal, "stale GC answer")
	s.editProposal(func(p *Proposal) {
		for _, path := range kept {
			_, ok := slices.BinarySearch(p.Paths, path)
			require(ok, "kept path was not proposed")
		}
		p.keep(kept)
		if !slices.Contains(p.Answered, client) {
			p.Answered = append(p.Answered, client)
		}
	})
	s.touch(kept)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (p *Proposal) keep(paths []string) {
	for _, path := range paths {
		if _, ok := slices.BinarySearch(p.Paths, path); ok {
			p.Kept = append(p.Kept, path)
		}
	}
	slices.Sort(p.Kept)
	p.Kept = slices.Compact(p.Kept)
}

// Somebody asked for these paths, so they have to stay.
func (s *Store) keepProposed(paths []string) {
	if s.Proposal == 0 || len(paths) == 0 {
		return
	}
	p := s.proposal()
	before := len(p.Kept)
	if p.keep(paths); len(p.Kept) > before {
		s.editProposal(func(p *Proposal) { p.keep(paths) })
	}
}

// A client that boots registers the whole directory again.
func (s *Store) withdrawAnswer(client string) {
	s.editProposal(func(p *Proposal) {
		p.Answered = slices.DeleteFunc(p.Answered, func(c string) bool { return c == client })
	})
}

// A cleanly stopped VM uses nothing beyond the roots in its last report.
func (s *Store) stoppedReport(p member) (r clientReport, ok bool) {
	safe(func() {
		ok = s.catalog.load(s.reportPath(p.Incarnation), &r) && r.Shutdown && s.clientVM("state", p.VM).State == "stopped"
	})
	return
}

func (s *Store) unanswered() []string {
	answered := s.proposal().Answered
	waiting := slices.DeleteFunc(slices.Clone(s.Clients), func(c string) bool { return slices.Contains(answered, c) })
	for _, p := range s.Peers {
		if i := slices.Index(waiting, p.Incarnation); i >= 0 {
			if _, ok := s.stoppedReport(p); ok {
				waiting = slices.Delete(waiting, i, i+1)
			}
		}
	}
	return waiting
}

// Paths published or reported since the proposal can depend on proposed ones.
func (s *Store) finishProposal() {
	p := s.proposal()
	keep := append(p.Kept, s.reportedRoots()...)
	for path := range s.Objects {
		if _, ok := slices.BinarySearch(p.Paths, path); !ok {
			keep = append(keep, path)
		}
	}
	before := len(s.Objects)
	s.collectLocked(keep)
	if len(s.Objects) == before {
		s.catalog.save("proposal", Proposal{Futile: time.Now().Unix()})
	}
}

// Take the next step of a collection. The caller holds the exclusive lease.
func (s *Store) advanceCollection(roots []string) {
	require(s.managed() && s.Root.Length > 0, "GC requires a managed store")
	s.requireNoBuilders()
	if s.Proposal != 0 {
		if waiting := s.unanswered(); len(waiting) > 0 {
			fmt.Printf("generation %d: awaiting answers from %s\n", s.Proposal, strings.Join(waiting, ", "))
			return
		}
		s.finishProposal()
		return
	}
	live := s.closure(roots)
	var dead []string
	for path := range s.Objects {
		if !live[path] {
			dead = append(dead, path)
		}
	}
	if len(dead) == 0 || len(s.Clients) == 0 {
		s.collectLocked(roots)
		return
	}
	s.propose(dead)
}

// The client side. Released paths can be missing from the Nix database while
// their files are still visible. Anyone who needs one again reclaims it.
func (c Config) answerProposal() {
	defer lock(c.State + "/client.lock")()
	m := c.mounted()
	if c.frozen() || !m.active() || m.Proposal == 0 || m.Answered == m.Proposal || load(c.State+"/pending-view", &pendingView{}) {
		return
	}
	reply := c.rpc(Request{Op: "proposal"}, nil)
	if reply.View.Proposal != m.Proposal {
		return // already decided, wait for the next view
	}
	candidates := map[string]bool{}
	for _, p := range reply.Paths {
		pathName(p)
		candidates[p] = true
	}
	// Nix drops registrations before we learn which ones. List all of them
	// first, since registering a path twice does no harm.
	m.Released = reply.Paths
	c.save(c.State+"/mounted", m)
	kept := retain(candidates)
	c.rpc(Request{Op: "release", Since: m.Proposal, Paths: slices.Sorted(maps.Keys(kept))}, nil)
	m.Released = slices.DeleteFunc(m.Released, func(p string) bool { return kept[p] })
	m.Answered = m.Proposal
	c.save(c.State+"/mounted", m)
}

// Register released paths again, with their references. The coordinator has
// to agree first. The caller holds client.lock.
func (c Config) reclaim(paths []string) {
	m := c.mounted()
	released := map[string]bool{}
	for _, p := range m.Released {
		released[p] = true
	}
	queue := slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return !released[p] })
	if len(queue) == 0 || c.frozen() {
		return
	}
	volume := c.openMetadata()
	defer volume.Close()
	names, _ := rootChanges(volume, Extent{}, m.Root)
	wanted := pathNIDs{}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if !released[p] {
			continue
		}
		delete(released, p)
		wanted[p] = names[p]
		_, record := readObject(volume, names[p])
		queue = append(queue, recordReferences(record)...)
	}
	reply := c.rpc(Request{Op: "reclaim", Since: m.Proposal, Paths: slices.Sorted(maps.Keys(wanted))}, nil)
	if reply.View.Proposal != m.Proposal {
		// Too late. This registers the surviving paths and drops the others.
		c.install(reply.View)
		return
	}
	register("local", readRegistrations(volume, wanted))
	m.Released = slices.Sorted(maps.Keys(released))
	c.save(c.State+"/mounted", m)
}

func recordReferences(record []byte) []string {
	lines := bytes.Split(bytes.TrimSuffix(record, []byte("\n")), []byte("\n"))
	require(len(lines) >= 5, "short registration")
	var refs []string
	for _, line := range lines[5:] {
		refs = append(refs, string(line))
	}
	return refs
}
