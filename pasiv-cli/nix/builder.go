package pasivnix

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func readUptime() (float64, bool) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, false
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return seconds, true
}

func (c Config) Builder(argv []string) {
	if len(argv) == 1 && argv[0] == "supervisor" {
		c.TaskSupervisor()
		return
	}
	require(len(argv) == 0, "unexpected builder arguments")
	dev := c.builderResultDevice()
	hdr, input := readTaskHeaderAndInput(dev)
	var job Job
	check(json.Unmarshal(input, &job))
	if job.Fetch != nil {
		c.fetchWorker(*job.Fetch, hdr.OutputOffset, hdr.OutputLimit)
		return
	}
	var prebootToExec time.Duration
	if job.Timings {
		if raw := os.Getenv("PASIV_PREBOOT_UPTIME"); raw != "" {
			if start, err := strconv.ParseFloat(raw, 64); err == nil {
				if now, ok := readUptime(); ok && now >= start {
					prebootToExec = time.Duration((now - start) * float64(time.Second)).Round(time.Millisecond)
				}
			}
		}
		fmt.Fprintln(os.Stderr, "PASIV_TIMING_EVENT execute")
	}
	view := c.installPaths(job.View, job.Paths)
	if job.Timings {
		fmt.Fprintln(os.Stderr, "PASIV_TIMING_EVENT view", view)
	}
	// Only the assigned output paths may be packed for the coordinator.
	tBuild := time.Now()
	built := strings.Fields(run(nil, "nix", "build", "--store", "local",
		"--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1",
		// Nix would only count the CPUs that are online by now.
		"--cores", strconv.Itoa(presentCPUs()),
		"--no-link", "--print-out-paths", "--print-build-logs", job.Drv+"^*"))
	nixBuild := time.Since(tBuild)
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	tPack := time.Now()
	f := must(os.OpenFile(dev, os.O_RDWR, 0))
	total := packAt(f, hdr.OutputOffset, job.Outputs)
	require(total <= hdr.OutputLimit, "packed build output exceeds result PMEM limit")
	// Flush the shared result device before handing it to the coordinator.
	check(f.Sync())
	check(f.Close())
	packDur := time.Since(tPack)
	if job.Timings {
		fmt.Fprintf(os.Stderr, "PASIV_TIMING_EVENT done preboot_to_execute=%s nix_build=%s pack=%s generation=%d\n",
			prebootToExec, nixBuild.Round(10*time.Microsecond), packDur.Round(10*time.Microsecond), job.View.Generation)
	}
}
