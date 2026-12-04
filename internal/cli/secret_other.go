//go:build !windows && !linux && !darwin

package cli

import (
	"context"
	"os"

	"golang.org/x/term"
)

// readSecretTerminal falls back to x/term on other systems (not shipped).
func readSecretTerminal(ctx context.Context, f *os.File) (string, error) {
	b, err := term.ReadPassword(int(f.Fd()))
	return string(b), err
}
