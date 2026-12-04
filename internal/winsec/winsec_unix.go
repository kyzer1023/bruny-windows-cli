//go:build unix

package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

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
func (d *SafeDir) WriteFileAtomic(name string, data []byte) error {
	return d.writeAtomic(name, data, 0o600)
}

// WriteFileAtomicKeepACL is WriteFileAtomic that keeps the permission bits
// of the file it replaces (never group or other write). The old file must
// pass the ownership and permission rule. A new file is 0600.
func (d *SafeDir) WriteFileAtomicKeepACL(name string, data []byte) error {
	p, err := d.child(name)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return d.writeAtomic(name, data, 0o600)
		}
		return &os.PathError{Op: "stat", Path: p, Err: err}
	}
	if err := checkStat(&st, p, false, os.Geteuid()); err != nil {
		return err
	}
	return d.writeAtomic(name, data, os.FileMode(st.Mode&0o755))
}

// Exists reports whether name exists in d (a symlink counts; it is not
// followed).
func (d *SafeDir) Exists(name string) (bool, error) {
	p, err := d.child(name)
	if err != nil {
		return false, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, &os.PathError{Op: "stat", Path: p, Err: err}
	}
	return true, nil
}

func (d *SafeDir) writeAtomic(name string, data []byte, mode os.FileMode) (err error) {
	p, err := d.child(name)
	if err != nil {
		return err
	}
	tmp := "." + name + ".tmp-" + randHex(6)
	fd, err := unix.Openat(d.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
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
	if err = f.Chmod(mode); err != nil {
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

// checkOwner refuses a file owned by anyone but the current user or root.
func checkOwner(fi os.FileInfo, path string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Geteuid() && st.Uid != 0 {
		return &UnsafeError{Path: path, Who: fmt.Sprintf("user id %d", st.Uid), Why: "owns it"}
	}
	return nil
}

// LockName is the lock file SafeDir.Lock uses.
const LockName = ".bruny.lock"

// Lock takes an exclusive flock on LockName inside d, waiting for other
// processes that hold it, and returns the function that releases it.
func (d *SafeDir) Lock() (func(), error) {
	p := filepath.Join(d.path, LockName)
	fd, err := unix.Openat(d.fd, LockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, &UnsafeError{Path: p, Who: "it", Why: "is not a plain file"}
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, &os.PathError{Op: "flock", Path: p, Err: err}
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		unix.Close(fd)
	}, nil
}

// CreateFileExclusive publishes name in d with data only if name does not
// exist yet: a private temporary file is written and flushed, then linked
// into place with linkat (which fails with EEXIST rather than replacing).
// If name exists the result wraps os.ErrExist.
func (d *SafeDir) CreateFileExclusive(name string, data []byte) (err error) {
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
	defer func() { _ = unix.Unlinkat(d.fd, tmp, 0) }()
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Linkat(d.fd, tmp, d.fd, name, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return &os.PathError{Op: "create", Path: p, Err: os.ErrExist}
		}
		return &os.PathError{Op: "link", Path: p, Err: err}
	}
	_ = unix.Fsync(d.fd)
	return nil
}

// ReadKeyFile reads a private key through one descriptor opened without
// following symlinks. The file must be a regular file owned by the user
// that group and others cannot write; if group or others can read it, it
// is made 0600 with fchmod on the same descriptor (repaired).
func (d *SafeDir) ReadKeyFile(name string) (data []byte, repaired bool, err error) {
	p, err := d.child(name)
	if err != nil {
		return nil, false, err
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, false, &UnsafeError{Path: p, Who: "it", Why: "is a symlink, which bruny does not follow"}
		}
		return nil, false, &os.PathError{Op: "open", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, false, &os.PathError{Op: "fstat", Path: p, Err: err}
	}
	if err := checkStat(&st, p, false, os.Geteuid()); err != nil {
		return nil, false, err
	}
	if uint32(st.Mode)&0o077 != 0 {
		if int(st.Uid) != os.Geteuid() {
			return nil, false, &UnsafeError{Path: p, Who: "group or others", Why: "can read it, and it is not yours to fix"}
		}
		if err := unix.Fchmod(fd, 0o600); err != nil {
			return nil, false, &os.PathError{Op: "fchmod", Path: p, Err: err}
		}
		repaired = true
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return nil, repaired, err
	}
	data, err = readLimited(f, p)
	return data, repaired, err
}

// RemoveFile deletes name from d (unlinkat, so a symlink itself is
// removed, never its target). A missing file is not an error.
func (d *SafeDir) RemoveFile(name string) error {
	p, err := d.child(name)
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(d.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlink", Path: p, Err: err}
	}
	return nil
}
