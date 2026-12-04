package sshcfg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// stableShimDirs are install locations whose path stays the same when the
// package manager updates bruny, while the resolved target (a versioned
// folder) changes. A ProxyCommand pointing at the stable path keeps working
// after "scoop update" or "winget upgrade".
var stableShimDirs = []string{
	"/scoop/shims/",
	"/winget/links/",
}

// ProxyPath returns the bruny executable to put in ProxyCommand:
// os.Executable with links resolved, except that a scoop shim, a
// "scoop/apps/<app>/current" junction path or a WinGet link is kept as is.
// The path uses forward slashes, which both Win32-OpenSSH (no shell) and
// Git for Windows ssh (bash) accept.
func ProxyPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return proxyPathFrom(exe, filepath.EvalSymlinks)
}

func proxyPathFrom(exe string, eval func(string) (string, error)) (string, error) {
	exe = strings.TrimPrefix(exe, `\\?\`)
	if !filepath.IsAbs(exe) {
		return "", errors.New("cannot find where bruny is installed (os.Executable is not absolute)")
	}
	if !stablePath(exe) {
		if r, err := eval(exe); err == nil && r != "" {
			exe = strings.TrimPrefix(r, `\\?\`)
		}
	}
	return filepath.ToSlash(filepath.Clean(exe)), nil
}

func stablePath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	for _, s := range stableShimDirs {
		if strings.Contains(l, s) {
			return true
		}
	}
	// scoop/apps/<app>/current/... is a junction to the current version.
	if i := strings.Index(l, "/scoop/apps/"); i >= 0 {
		rest := strings.SplitN(l[i+len("/scoop/apps/"):], "/", 3)
		if len(rest) == 3 && rest[1] == "current" {
			return true
		}
	}
	return false
}
