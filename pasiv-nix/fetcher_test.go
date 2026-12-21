package pasivnix

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestFetcherPublication(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	check(os.Mkdir(s.State+"/reports", 0700))
	s.FetcherCache = true
	s.peer = "a"
	online := func() *fetcherImage {
		var out bytes.Buffer
		s.serve(strings.NewReader(`{"Op":"online","Boot":"test","Fetcher":{"Data":{"Length":4096}}}`+"\n"), &out)
		return receive(bufio.NewReader(&out), nil).Result.Fetcher
	}
	if online() != nil {
		t.Fatal("client supplied a cache")
	}
	image := bytes.Repeat([]byte{1}, block)
	s.publishFetcher(image)
	first := *online()
	dst := s.State + "/copy"
	s.copyFetcher(first, dst)
	if !bytes.Equal(must(os.ReadFile(dst)), image) {
		t.Fatal("wrong image")
	}
	rejected(t, func() { s.publishFetcher(nil) })
	if *online() != first {
		t.Fatal("failed refresh lost current image")
	}
	image[0]++
	s.publishFetcher(image)
	second := *online()
	if first.Data == second.Data {
		t.Fatal("overwrote current slot")
	}
	s.copyFetcher(first, dst)
	s.publish(map[string]*Object{prefix + strings.Repeat("a", 32) + "-file": {Tree: &Node{Kind: 'f', Offset: s.reserve(block), Size: 12}}})
	s.collect(nil)
	slots := s.fetcherSlots()
	held := []Extent{slots.Active, slots.Spare}
	if bytesIn(subtract(held, s.Retired)) != bytesIn(held) {
		t.Fatal("GC retired cache slots")
	}
	image[0]++
	s.publishFetcher(image)
	third := *online()
	if third.Data != first.Data {
		t.Fatal("did not reuse spare slot")
	}
	rejected(t, func() { s.copyFetcher(first, dst) })
	s.copyFetcher(third, dst)
	if !bytes.Equal(must(os.ReadFile(dst)), image) {
		t.Fatal("wrong refreshed image")
	}
}
