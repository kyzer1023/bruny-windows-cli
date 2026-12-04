//go:build !windows && !unix

package winsec

import "errors"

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
