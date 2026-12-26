package pasivnix

import (
	"os"
	"runtime"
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
	first := s.Root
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
	added, removed := rootChanges(s.f, first, s.manifest().Root)
	if len(added) != 2 || added[b] == 0 || added[c] == 0 || len(removed) != 0 {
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

func TestPathSelection(t *testing.T) {
	s := fixture(t)
	a, b := testPath("a", "a"), testPath("b", "b")
	s.publish(map[string]*Object{a: testObject(s), b: testObject(s)})
	v := s.view()
	if s.selectPaths(v, map[string]bool{b: true}) != nil {
		t.Fatal("selected paths without a complete database")
	}
	v.Database = &databaseSeed{}
	if got := s.selectPaths(v, map[string]bool{b: true}); len(got) != 1 || got[b] != publishedPaths(s)[b] {
		t.Fatal("wrong selection", got)
	}
	if s.selectPaths(v, map[string]bool{testPath("e", "absent"): true}) != nil {
		t.Fatal("selected an unknown path")
	}
}
