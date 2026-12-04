// Package winsec writes files that only the current user can read.
//
// On Windows a "private" file or directory has the current user as owner and
// a protected DACL (no inherited entries) granting full control to the
// current user, SYSTEM and the built-in Administrators group only. That is
// the rule ssh-keygen applies and the one Win32-OpenSSH accepts for keys and
// config files. On other systems it is mode 0600 (0700 for directories).
package winsec

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MaxPrivateFileBytes is the largest file ReadPrivateFile reads. A bigger
// file is an error, never silently truncated (a cut-off config would parse
// as empty and look signed out).
const MaxPrivateFileBytes = 1 << 20

// ErrTooLarge is returned for a file over MaxPrivateFileBytes.
var ErrTooLarge = errors.New("file is larger than 1 MiB")

// readLimited reads all of r, failing with ErrTooLarge past the limit.
func readLimited(r io.Reader, name string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxPrivateFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPrivateFileBytes {
		return nil, fmt.Errorf("%s: %w; bruny will not read it", name, ErrTooLarge)
	}
	return b, nil
}

// WriteFileAtomic writes data to path through a temporary file in the same
// directory, flushes it, and then replaces path in one step. When private is
// true the temporary file is created with the private security descriptor,
// so the data is never readable by anyone else, not even briefly.
func WriteFileAtomic(path string, data []byte, private bool) (err error) {
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+randHex(6))
	f, err := createNew(tmp, private)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return ReplaceFile(tmp, path)
}

// MkdirPrivate creates dir (and missing parents) if it does not exist. A
// directory it creates gets the private security descriptor. An existing
// directory is left as it is.
func MkdirPrivate(dir string) error {
	fi, err := os.Stat(dir)
	if err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if parent != dir {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
	}
	if err := mkdirPrivate(dir); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ACE is one access-allowed entry of a DACL, as returned by Inspect.
type ACE struct {
	SID   string // string form, e.g. S-1-5-18
	Mask  uint32
	Flags uint8
	Type  uint8
}

// Security describes a file's owner and DACL.
type Security struct {
	Owner     string
	Protected bool
	NullDACL  bool // no DACL: everyone has full access
	ACEs      []ACE
}

// ErrNoACLs means the file system cannot keep the file private (FAT, exFAT).
var ErrNoACLs = errors.New("this drive does not keep file permissions (FAT or exFAT), so the API key cannot be stored privately here; use a folder on an NTFS or ReFS drive")

// UnsafeError reports a file or folder other people can change.
type UnsafeError struct {
	Path, Who, Why string
}

func (e *UnsafeError) Error() string {
	return fmt.Sprintf("%s is not private: %s %s. Keep the bruny config in a folder only you can change, or remove that permission", e.Path, e.Who, e.Why)
}
