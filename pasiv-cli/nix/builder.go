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
	require(len(argv) == 1, "expected one encoded build assignment")
	var job Job
	check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(argv[0])), &job))

	if job.Fetch != nil {
		c.fetchWorker(*job.Fetch)
		return
	}
	// /proc/uptime gives a monotonic measurement from the guest kernel boot,
	// which includes the VM boot and assignment wait before store installation.
	uptime := strings.Fields(string(must(os.ReadFile("/proc/uptime"))))
	require(len(uptime) > 0, "missing guest uptime")
	seconds, err := strconv.ParseFloat(uptime[0], 64)
	check(err)
	fmt.Fprintf(os.Stderr, "Pasiv timing: builder_kernel_boot_to_view_install=%s generation=%d\n",
		time.Duration(seconds*float64(time.Second)).Round(time.Millisecond), job.View.Generation)
	c.install(job.View)
	// Only the assigned output paths may be packed for the coordinator.
	built := strings.Fields(run(nil, "nix", "build", "--store", "local",
		"--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1",
		"--no-link", "--print-out-paths", "--print-build-logs", job.Drv+"^*"))
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	f := must(os.OpenFile(c.Result, os.O_RDWR, 0))
	defer f.Close()
	length := pack(f, job.Outputs)
	// Flush the shared result device before handing it to the coordinator.
	check(f.Sync())
	fmt.Println(length)
}
