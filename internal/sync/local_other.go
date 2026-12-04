//go:build !windows

package sync

import (
	"io/fs"
	"time"
)

func classifyLocal(_ string, info fs.FileInfo) (kind Kind, cloud bool, reason string) {
	kind, reason = localKind(info.Mode())
	return kind, false, reason
}

func volumePolicy(_ string) (caseSensitive bool, granularity time.Duration, err error) {
	return true, time.Second, nil
}
