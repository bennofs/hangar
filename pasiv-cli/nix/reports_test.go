package pasivnix

import (
	"slices"
	"testing"
)

func TestLiveRootsExcludeFilesystemEntries(t *testing.T) {
	const root = "/nix/store/00000000000000000000000000000000-hello"
	got := liveRoots("/nix/store/lost+found\n" + root + "\nunexpected\n")
	if !slices.Equal(got, []string{root, "unexpected"}) {
		t.Fatalf("unexpected root report: %q", got)
	}
}
