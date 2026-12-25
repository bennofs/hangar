package pasivnix

import (
	"os"
	"path/filepath"
	"time"
)

const (
	cpuSysfs       = "/sys/devices/system/cpu"
	cpuOnlineDelay = 2 * time.Second
)

// Includes CPUs that are still offline, unlike runtime.NumCPU.
func presentCPUs() int {
	return max(1, len(must(filepath.Glob(cpuSysfs+"/cpu[0-9]*"))))
}

// Best effort: a task can always finish on the CPUs it has.
func onlineCPUs(sysfs string) {
	for _, path := range must(filepath.Glob(sysfs + "/cpu[0-9]*/online")) {
		_ = os.WriteFile(path, []byte("1"), 0)
	}
}
