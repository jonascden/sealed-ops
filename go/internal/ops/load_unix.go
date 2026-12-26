//go:build !windows

package ops

import (
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// Load1 returns the host 1-minute load average when available.
func Load1() (float64, bool) {
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				return math.Round(v*1000) / 1000, true
			}
		}
	}
	if runtime.GOOS == "darwin" || strings.HasSuffix(runtime.GOOS, "bsd") {
		if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
			s := strings.Trim(strings.TrimSpace(string(out)), "{}")
			fields := strings.Fields(s)
			if len(fields) > 0 {
				if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
					return math.Round(v*1000) / 1000, true
				}
			}
		}
	}
	return 0, false
}
