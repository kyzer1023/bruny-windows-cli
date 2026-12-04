//go:build !windows && !unix

package winsec

import (
	"errors"
	"os"
)

// SafeDir is not implemented on this system (not a shipped target), so the
// config file is never read or written here.
type SafeDir struct{}

var errNoSafeDir = errors.New("bruny cannot keep its config private on this system")

func OpenSafeDir(dir string) (*SafeDir, error)                 { return nil, errNoSafeDir }
func (d *SafeDir) Close() error                                { return nil }
func (d *SafeDir) ReadPrivateFile(name string) ([]byte, error) { return nil, errNoSafeDir }
func (d *SafeDir) CheckExisting(name string) error             { return errNoSafeDir }
func (d *SafeDir) WriteFileAtomic(name string, data []byte) error {
	return errNoSafeDir
}
func (d *SafeDir) WriteFileAtomicKeepACL(name string, data []byte) error {
	return errNoSafeDir
}
func (d *SafeDir) Exists(name string) (bool, error) { return false, errNoSafeDir }

func checkOwner(os.FileInfo, string) error { return nil }

const LockName = ".bruny.lock"

func (d *SafeDir) Lock() (func(), error)                              { return nil, errNoSafeDir }
func (d *SafeDir) CreateFileExclusive(name string, data []byte) error { return errNoSafeDir }
func (d *SafeDir) ReadKeyFile(name string) ([]byte, bool, error)      { return nil, false, errNoSafeDir }

func (d *SafeDir) RemoveFile(name string) error { return errNoSafeDir }
