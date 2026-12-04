// Package update checks for and installs Bruny CLI releases.
package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	releaseURL  = "https://github.com/kyzer1023/bruny-windows-cli/releases"
	defaultBase = releaseURL + "/latest/download"
)

// Run reports the available release or installs it over the running executable.
func Run(ctx context.Context, current, base string, check, force bool) (string, error) {
	exe, managed, err := executable()
	if err != nil || managed != "" {
		return managed, err
	}
	currentIsRelease := isRelease(current)
	if !currentIsRelease && !force {
		return fmt.Sprintf("bruny %s is a development build. Run bruny update --force to replace it.", current), nil
	}

	var original os.FileInfo
	if !check && runtime.GOOS == "windows" {
		// File.Stat captures the file ID now, before another updater can replace it.
		f, err := os.Open(exe)
		if err != nil {
			return "", replaceError(exe, err)
		}
		original, err = f.Stat()
		_ = f.Close()
		if err != nil {
			return "", replaceError(exe, err)
		}
	}

	if base == "" {
		base = defaultBase
	}
	source, err := newSource(base)
	if err != nil {
		return "", err
	}
	data, err := source.read(ctx, "VERSION", 1024)
	if err != nil {
		return "", err
	}
	latest := strings.TrimSuffix(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if !isRelease(latest) {
		return "", fmt.Errorf("invalid release version in VERSION: %q", latest)
	}
	if (!force || check) && currentIsRelease && !releaseLess(current, latest) {
		return fmt.Sprintf("%s is up to date.", current), nil
	}
	if check {
		return fmt.Sprintf("Update available: bruny %s to %s.", current, latest), nil
	}
	if runtime.GOOS != "windows" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return "", fmt.Errorf("self-update is unavailable on %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	// Keep VERSION, SHA256SUMS and the binary on the same release if GitHub's
	// latest release changes during the download. The release workflow uses v tags.
	if strings.TrimSuffix(base, "/") == defaultBase {
		source.base = source.base.JoinPath("..", "..", "download", "v"+strings.TrimPrefix(latest, "v"))
	}
	manifest, err := source.read(ctx, "SHA256SUMS", 1<<20)
	if err != nil {
		return "", err
	}
	asset, sum, err := releaseChecksum(string(manifest), "bruny-windows-"+runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if err := install(ctx, exe, original, source, asset, sum); err != nil {
		return "", err
	}
	return fmt.Sprintf("Updated bruny %s to %s at %s.", current, latest, exe), nil
}

func executable() (path, managed string, err error) {
	path, err = os.Executable()
	if err != nil {
		return "", "", fmt.Errorf("locating bruny: %w", err)
	}
	if managed := managedCommand(path); managed != "" {
		return path, managed, nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", "", fmt.Errorf("resolving bruny executable: %w", err)
	}
	return resolved, managedCommand(resolved), nil
}

func managedCommand(path string) string {
	path = strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	switch {
	case strings.Contains(path, "/scoop/apps/"), strings.Contains(path, "/scoop/shims/"):
		return "scoop update bruny"
	case strings.Contains(path, "/winget/packages/"), strings.Contains(path, "/winget/links/"):
		return "winget upgrade Bruny.Bruny"
	default:
		return ""
	}
}

func replaceError(exe string, err error) error {
	return fmt.Errorf("%s cannot be replaced (%w). Run bruny with the rights to write there, or reinstall in PowerShell: irm %s/install.ps1 | iex", exe, err, defaultBase)
}
