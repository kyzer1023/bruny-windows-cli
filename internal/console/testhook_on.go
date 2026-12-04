//go:build testhooks

package console

import "os"

// TestHook panics when BRUNY_TEST_PANIC names point. It exists only in
// builds with -tags testhooks (the ConPTY harness uses it to check that a
// panic in raw mode still restores the console).
func TestHook(point string) {
	if os.Getenv("BRUNY_TEST_PANIC") == point {
		panic("bruny test hook: " + point)
	}
}
