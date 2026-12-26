package pasivnix

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

func testObject(s *Store, refs ...string) *Object {
	obj := s.local("/etc/group")
	obj.Refs = refs
	return obj
}

// Hold the turn until every request is queued.
func publishTogether(t *testing.T, s *Store, requests ...map[string]*Object) []any {
	t.Helper()
	failures := make([]any, len(requests))
	var done sync.WaitGroup
	s.publisher.turn.Lock()
	for i, records := range requests {
		worker := *s
		done.Add(1)
		go func() {
			defer done.Done()
			defer func() { failures[i] = recover() }()
			worker.publish(records)
			for p := range records {
				if worker.Objects[p] == nil {
					panic("publisher returned a stale catalog")
				}
			}
		}()
	}
	for {
		s.publisher.mu.Lock()
		n := len(s.publisher.queued)
		s.publisher.mu.Unlock()
		if n == len(requests) {
			break
		}
		runtime.Gosched()
	}
	s.publisher.turn.Unlock()
	done.Wait()
	s.refresh()
	return failures
}

func TestGroupPublication(t *testing.T) {
	s := fixture(t)
	a, b, c := testPath("a", "a"), testPath("b", "b"), testPath("c", "c")
	s.publish(map[string]*Object{a: testObject(s)})
	for _, failure := range publishTogether(t, s,
		map[string]*Object{b: testObject(s, a)},
		map[string]*Object{c: testObject(s, a)},
	) {
		if failure != nil {
			t.Fatal(failure)
		}
	}
	if s.Generation != 2 || len(s.Objects) != 3 || s.Objects[b].Published != 2 || s.Objects[c].Published != 2 {
		t.Fatal("requests did not share a generation", s.Generation)
	}
	if v := s.manifest().view(1); v.Generation != 2 || len(v.Layers) != 1 ||
		len(publicationOrder(readMetadata(s.openMetadata(), v.Layers[0].DB))) != 2 {
		t.Fatal("incomplete shared delta")
	}
}

func TestRejectedPublicationIsIsolated(t *testing.T) {
	s := fixture(t)
	a, good, bad := testPath("a", "a"), testPath("b", "good"), testPath("c", "bad")
	s.publish(map[string]*Object{a: testObject(s)})
	sibling := testPath("d", "sibling")
	failures := publishTogether(t, s,
		map[string]*Object{good: testObject(s)},
		map[string]*Object{sibling: testObject(s), bad: testObject(s, testPath("e", "absent"))},
	)
	if failures[0] != nil || failures[1] == nil || !strings.Contains(failures[1].(error).Error(), "missing reference") {
		t.Fatal(failures)
	}
	if s.Objects[good] == nil || s.Objects[bad] != nil || s.Objects[sibling] != nil {
		t.Fatal("rejected request was partially published")
	}
}

func TestFailedCommitFailsBatch(t *testing.T) {
	s := fixture(t)
	s.publish(map[string]*Object{testPath("a", "a"): testObject(s)})
	b, c := testObject(s), testObject(s)
	s.f.Close()
	for _, failure := range publishTogether(t, s,
		map[string]*Object{testPath("b", "b"): b},
		map[string]*Object{testPath("c", "c"): c},
	) {
		if failure == nil {
			t.Fatal("lost commit failure")
		}
	}
	s.f = must(os.OpenFile(s.Volume, os.O_RDWR, 0))
}

// Each selected path must come from a layer whose image contains it, before
// and after compaction moves the base forward.
func TestPathSelection(t *testing.T) {
	s := fixture(t)
	var paths []string
	for _, l := range []string{"a", "b", "c", "d"} {
		p := testPath(l, l)
		s.publish(map[string]*Object{p: testObject(s)})
		paths = append(paths, p)
	}
	all := map[string]bool{}
	for _, p := range paths {
		all[p] = true
	}
	verify := func(base, layers int) {
		t.Helper()
		v := s.view(0)
		if s.BaseGeneration != base || len(v.Layers) != layers {
			t.Fatal("unexpected layout", s.BaseGeneration, len(v.Layers))
		}
		if s.selectPaths(v, all) != nil {
			t.Fatal("selected paths without a complete database")
		}
		v.Database = &databaseSeed{}
		volume := s.openMetadata()
		defer volume.Close()
		found := 0
		for i, group := range s.selectPaths(v, all) {
			names := publicationOrder(readMetadata(volume, v.Layers[i].DB))
			for _, p := range group {
				if !slices.Contains(names, p) {
					t.Fatalf("layer %d lacks %s", i, p)
				}
				found++
			}
		}
		if found != len(all) {
			t.Fatal("lost a path", found)
		}
		if got := selectPublication(v, s.selectPaths(v, map[string]bool{paths[3]: true})); len(got.layers) != 1 ||
			got.layers[0].layer != v.Layers[layers-1] || !slices.Equal(got.layers[0].paths, paths[3:]) {
			t.Fatal("selected an unneeded layer or path", got)
		}
		if s.selectPaths(v, map[string]bool{testPath("e", "absent"): true}) != nil {
			t.Fatal("selected an unknown path")
		}
	}
	verify(1, 4)
	var end int64
	require(s.catalog.load("tail", &end), "missing tail")
	s.installBase(3, s.layer(s.Objects, end))
	verify(3, 2)
	s.Objects[paths[0]].Published = 0
	v := s.view(0)
	v.Database = &databaseSeed{}
	if s.selectPaths(v, all) != nil {
		t.Fatal("selected a path without a generation")
	}
}
