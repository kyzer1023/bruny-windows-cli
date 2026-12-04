//go:build !windows

package winsec

import (
	"errors"
	"os"
)

// Restrict sets mode 0600 on a file or 0700 on a directory.
func Restrict(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return os.Chmod(path, 0o700)
	}
	return os.Chmod(path, 0o600)
}

func createNew(path string, private bool) (*os.File, error) {
	mode := os.FileMode(0o644)
	if private {
		mode = 0o600
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func mkdirPrivate(dir string) error { return os.Mkdir(dir, 0o700) }

// ReplaceFile renames src over dst. rename(2) is atomic on POSIX systems.
func ReplaceFile(src, dst string) error { return os.Rename(src, dst) }

// Inspect is only meaningful on Windows.
func Inspect(path string) (*Security, error) {
	return nil, errors.New("winsec.Inspect is only available on Windows")
}

// CurrentUserSID is only meaningful on Windows.
func CurrentUserSID() (string, error) {
	return "", errors.New("winsec.CurrentUserSID is only available on Windows")
}

// CheckNotWritableByOthers rejects a path that group or others can write.
func CheckNotWritableByOthers(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return &UnsafeError{Path: path, Who: "group or others", Why: "can change it"}
	}
	return nil
}

// CheckPrivate reports whether path is private in the strict sense
// OpenSSH applies to private keys: a regular file (not a symlink) owned by
// the current user or root, with no group or other permission bits.
func CheckPrivate(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return &UnsafeError{Path: path, Who: "it", Why: "is not a regular file"}
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return &UnsafeError{Path: path, Who: "group or others", Why: "can read it"}
	}
	return checkOwner(fi, path)
}
