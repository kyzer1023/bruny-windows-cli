//go:build !testhooks

package console

// TestHook does nothing in normal builds; see testhook_on.go.
func TestHook(string) {}
