//go:build !windows

package cli

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"runtime"
)

func enableVT(*os.File) bool { return true }

func openBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("refusing to open a non-web address")
	}
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return exec.Command(name, u.String()).Start()
}
