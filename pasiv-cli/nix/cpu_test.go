package pasivnix

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOnlineCPUs(t *testing.T) {
	dir := t.TempDir()
	// The boot CPU has no online file, and cpuidle is not a CPU.
	for _, name := range []string{"cpu0", "cpu1", "cpu10", "cpuidle"} {
		check(os.Mkdir(filepath.Join(dir, name), 0o755))
	}
	for _, name := range []string{"cpu1", "cpu10", "cpuidle"} {
		check(os.WriteFile(filepath.Join(dir, name, "online"), []byte("0"), 0o644))
	}
	onlineCPUs(dir)
	for name, want := range map[string]string{"cpu1": "1", "cpu10": "1", "cpuidle": "0"} {
		if got := string(must(os.ReadFile(filepath.Join(dir, name, "online")))); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cpu0", "online")); !os.IsNotExist(err) {
		t.Error("created an online file for the boot CPU")
	}
}
