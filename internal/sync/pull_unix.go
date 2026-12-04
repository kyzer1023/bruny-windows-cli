//go:build unix

package sync

import (
	"os"
	"syscall"
)

func pullSingleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
