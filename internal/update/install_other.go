//go:build !windows

package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
)

func install(context.Context, string, os.FileInfo, releaseSource, string, [sha256.Size]byte) error {
	return errors.New("self-update is supported on Windows")
}

// Cleanup is a no-op outside Windows.
func Cleanup() {}
