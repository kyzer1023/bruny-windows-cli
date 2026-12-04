//go:build !windows && !unix

package sync

import "os"

func pullSingleLink(os.FileInfo) bool { return false }
