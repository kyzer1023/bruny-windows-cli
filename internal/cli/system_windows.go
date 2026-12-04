//go:build windows

package cli

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// enableVT turns on ENABLE_VIRTUAL_TERMINAL_PROCESSING for a console
// handle and reports whether ANSI sequences will be interpreted. The mode
// change lasts for this process's use of the console only in Windows
// Terminal; conhost keeps it, which is harmless for output-only flags.
func enableVT(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT) == nil
}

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
