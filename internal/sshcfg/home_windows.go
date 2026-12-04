//go:build windows

package sshcfg

import "golang.org/x/sys/windows"

// sshHome is the folder OpenSSH expands "~" to: the user's profile folder
// (Win32-OpenSSH and Git for Windows ssh both ignore %USERPROFILE% and
// $HOME for this).
func sshHome() string {
	p, err := windows.KnownFolderPath(windows.FOLDERID_Profile, 0)
	if err != nil {
		return ""
	}
	return p
}
