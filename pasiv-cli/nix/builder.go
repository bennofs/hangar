package pasivnix

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (c Config) Builder(argv []string) {
	require(len(argv) == 1, "expected one build argument")
	var job Job
	check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(argv[0])), &job))
	if job.Fetch != nil {
		c.fetchWorker(*job.Fetch, job.Nonce)
		return
	}
	// /proc/uptime gives a monotonic measurement from the guest kernel boot.
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(raw)); len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				fmt.Fprintf(os.Stderr, "Pasiv timing: builder_kernel_boot_to_view_install=%s generation=%d\n",
					time.Duration(seconds*float64(time.Second)).Round(time.Millisecond), job.View.Generation)
			}
		}
	}
	c.install(job.View)
	// Only the assigned output paths may be packed for the coordinator.
	built := strings.Fields(run(nil, "nix", "build", "--store", "local",
		"--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1",
		"--no-link", "--print-out-paths", "--print-build-logs", job.Drv+"^*"))
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	f := must(os.OpenFile(c.builderResultDevice(), os.O_RDWR, 0))
	defer f.Close()
	pack(f, job.Outputs)
	stampResultNonce(f, job.Nonce)
	// Flush the shared result device before handing it to the coordinator.
	check(f.Sync())
}
