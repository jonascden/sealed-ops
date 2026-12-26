//go:build windows

package ops

// Load1 is unavailable via a standard-library syscall on Windows.
func Load1() (float64, bool) {
	return 0, false
}
