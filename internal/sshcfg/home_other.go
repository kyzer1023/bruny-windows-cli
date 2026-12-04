//go:build !windows

package sshcfg

import "os/user"

// sshHome is the folder OpenSSH expands "~" to: the home directory in the
// password database, not $HOME.
func sshHome() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.HomeDir
}
