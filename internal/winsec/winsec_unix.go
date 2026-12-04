//go:build unix

package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// SafeDir is a verified, open directory (POSIX version). Every operation on
// its files goes through the directory descriptor (openat, fstatat,
// renameat, unlinkat), so renaming or swapping the folder's path after it
// was checked does not redirect reads or writes.
type SafeDir struct {
	fd   int
	path string
}

// OpenSafeDir opens dir without following a final symlink and checks the
// opened directory: owned by the current user (or root) and not writable
// by group or others. A missing directory wraps os.ErrNotExist.
func OpenSafeDir(dir string) (*SafeDir, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if isNoFollowErr(err) {
			if fi, lerr := os.Lstat(dir); lerr == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return nil, &UnsafeError{Path: dir, Who: "it", Why: "is a symlink, which bruny does not follow for its config"}
				}
				if !fi.IsDir() {
					return nil, fmt.Errorf("%s is not a folder", dir)
				}
			}
		}
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "fstat", Path: dir, Err: err}
	}
	if err := checkStat(&st, dir, true, os.Geteuid()); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &SafeDir{fd: fd, path: dir}, nil
}

// isNoFollowErr reports the errors open(2) gives for O_NOFOLLOW on a
// symlink (ELOOP on Linux and macOS, EMLINK on FreeBSD) or O_DIRECTORY on
// a non-directory.
func isNoFollowErr(err error) bool {
	return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) || errors.Is(err, unix.ENOTDIR)
}

// checkStat is the ownership and permission rule for an opened object:
// a directory (dir) or a regular file, owned by euid or root, with no group
// or other write bit.
func checkStat(st *unix.Stat_t, path string, dir bool, euid int) error {
	typ := uint32(st.Mode) & unix.S_IFMT
	if dir && typ != unix.S_IFDIR {
		return fmt.Errorf("%s is not a folder", path)
	}
	if !dir && typ != unix.S_IFREG {
		return &UnsafeError{Path: path, Who: "it", Why: "is not a regular file"}
	}
	if st.Uid != uint32(euid) && st.Uid != 0 {
		return &UnsafeError{Path: path, Who: fmt.Sprintf("user id %d", st.Uid), Why: "owns it"}
	}
	if uint32(st.Mode)&0o022 != 0 {
		return &UnsafeError{Path: path, Who: "group or others", Why: "can change it"}
	}
	return nil
}

// Close releases the directory descriptor.
func (d *SafeDir) Close() error {
	if d.fd < 0 {
		return nil
	}
	err := unix.Close(d.fd)
	d.fd = -1
	return err
}

func (d *SafeDir) child(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%q is not a plain file name", name)
	}
	return filepath.Join(d.path, name), nil
}

// ReadPrivateFile opens name relative to the directory descriptor without
// following symlinks (and without blocking on a FIFO), checks the opened
// file with fstat, and reads that same descriptor.
func (d *SafeDir) ReadPrivateFile(name string) ([]byte, error) {
	p, err := d.child(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, &UnsafeError{Path: p, Who: "it", Why: "is a symlink, which bruny does not follow for its config"}
		}
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "fstat", Path: p, Err: err}
	}
	if err := checkStat(&st, p, false, os.Geteuid()); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	return readLimited(f, p)
}

// CheckExisting accepts a missing name, or a regular file that passes the
// ownership and permission rule; a symlink or anything else is refused.
func (d *SafeDir) CheckExisting(name string) error {
	p, err := d.child(name)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "stat", Path: p, Err: err}
	}
	return checkStat(&st, p, false, os.Geteuid())
}

// WriteFileAtomic writes name in d: a new 0600 temporary file is created
// relative to the directory descriptor (O_EXCL, no symlink following),
// flushed, and renamed over name with renameat on the same descriptor.
func (d *SafeDir) WriteFileAtomic(name string, data []byte) (err error) {
	p, err := d.child(name)
	if err != nil {
		return err
	}
	tmp := "." + name + ".tmp-" + randHex(6)
	fd, err := unix.Openat(d.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &os.PathError{Op: "create", Path: filepath.Join(d.path, tmp), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, tmp))
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = unix.Unlinkat(d.fd, tmp, 0)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Renameat(d.fd, tmp, d.fd, name); err != nil {
		return &os.PathError{Op: "rename", Path: p, Err: err}
	}
	_ = unix.Fsync(d.fd) // make the rename durable; best effort
	return nil
}
