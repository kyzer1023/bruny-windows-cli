//go:build windows

package cli

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/console"
)

// enableVT turns on ENABLE_VIRTUAL_TERMINAL_PROCESSING for a console
// handle and reports whether ANSI sequences will be interpreted. The
// original mode is put back by console.RestoreAll when bruny exits.
func enableVT(f *os.File) bool { return console.EnableVT(f) }

// openBrowser opens an http(s) URL with the user's default browser through
// url.dll's FileProtocolHandler. rundll32 is run from System32 by full path
// so a planted rundll32.exe in the current folder or PATH is never used, and
// no shell parses the URL.
func openBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("refusing to open a non-web address")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(sys, "rundll32.exe"), "url.dll,FileProtocolHandler", u.String())
	return cmd.Start()
}
