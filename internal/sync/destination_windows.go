package sync

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type pullDestination struct {
	paths []string
	dirs  []pullDirectory
}

type pullDirectory struct {
	handle windows.Handle
	name   string
}

type pullParent struct {
	dest *pullDestination
	dirs []pullDirectory
}

// Deny delete sharing so each held directory keeps its name and parent.
const (
	destinationAccess = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES
	destinationShare  = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
)

func openPullDestination(base string) (*pullDestination, error) {
	base, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(base, `\\.\`) {
		return nil, fmt.Errorf("cannot use Windows device path %q as a destination folder", base)
	}
	d := &pullDestination{paths: pullAncestors(base)}
	for _, dir := range d.paths[1:] {
		if err := validRel(filepath.Base(dir), true); err != nil {
			return nil, fmt.Errorf("invalid destination folder %q: %w", dir, err)
		}
	}
	volume := d.paths[0]
	p, err := windows.UTF16PtrFromString(pullLongPath(volume))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, destinationAccess, destinationShare, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open destination volume", Path: volume, Err: err}
	}
	d.dirs = append(d.dirs, pullDirectory{h, volume})
	if err := d.last().check(); err != nil {
		d.close()
		return nil, err
	}
	for _, name := range d.paths[1:] {
		dir, err := d.last().openDirectory(filepath.Base(name), windows.FILE_OPEN, 0)
		if errors.Is(err, os.ErrNotExist) {
			return d, nil
		}
		if err != nil {
			d.close()
			return nil, err
		}
		d.dirs = append(d.dirs, dir)
	}
	return d, nil
}

func (d *pullDestination) exists() bool { return len(d.dirs) == len(d.paths) }

func (d *pullDestination) last() pullDirectory { return d.dirs[len(d.dirs)-1] }

func (d *pullDestination) existingPath() string { return d.last().name }

func (d *pullDestination) create() error {
	if err := checkPullDirectories(d.dirs); err != nil {
		return err
	}
	for _, name := range d.paths[len(d.dirs):] {
		// The planner saw this component as absent. Refuse an entry that
		// appeared meanwhile, including an ordinary directory.
		dir, err := d.last().openDirectory(filepath.Base(name), windows.FILE_CREATE, 0)
		if err != nil {
			return err
		}
		d.dirs = append(d.dirs, dir)
	}
	return nil
}

func (d *pullDestination) openParent(rel string, create bool) (*pullParent, error) {
	if err := validRel(rel, true); err != nil {
		return nil, err
	}
	if !d.exists() {
		return nil, os.ErrNotExist
	}
	p := &pullParent{dest: d}
	if err := p.check(); err != nil {
		return nil, err
	}
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_OPEN_IF
	}
	if directory := path.Dir(rel); directory != "." {
		for component := range strings.SplitSeq(directory, "/") {
			dir, err := p.last().openDirectory(component, disposition, 0)
			if err != nil {
				p.close()
				return nil, err
			}
			p.dirs = append(p.dirs, dir)
		}
	}
	return p, nil
}

func (p *pullParent) last() pullDirectory {
	if len(p.dirs) == 0 {
		return p.dest.last()
	}
	return p.dirs[len(p.dirs)-1]
}

func (p *pullParent) check() error {
	if err := checkPullDirectories(p.dest.dirs); err != nil {
		return err
	}
	return checkPullDirectories(p.dirs)
}

func (d *pullDestination) close() { closePullDirectories(d.dirs) }

func (p *pullParent) close() { closePullDirectories(p.dirs) }

func checkPullDirectories(dirs []pullDirectory) error {
	for _, dir := range dirs {
		if err := dir.check(); err != nil {
			return err
		}
	}
	return nil
}

func closePullDirectories(dirs []pullDirectory) {
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = windows.CloseHandle(dirs[i].handle)
	}
}

func (dir pullDirectory) check() error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dir.handle, &info); err != nil {
		return &os.PathError{Op: "inspect destination folder", Path: dir.name, Err: err}
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return unsafeDestinationDir(dir.name)
	}
	return nil
}

func unsafeDestinationDir(name string) error {
	return fmt.Errorf("cannot use %q as a parent folder: it is not an ordinary folder", name)
}

func (dir pullDirectory) openDirectory(component string, disposition, access uint32) (pullDirectory, error) {
	name := filepath.Join(dir.name, component)
	if err := dir.check(); err != nil {
		return pullDirectory{}, err
	}
	h, err := dir.open(component, destinationAccess|access, destinationShare, disposition, windows.FILE_DIRECTORY_FILE)
	switch err {
	case windows.STATUS_NOT_A_DIRECTORY, windows.STATUS_REPARSE_POINT_ENCOUNTERED:
		return pullDirectory{}, unsafeDestinationDir(name)
	case nil:
		child := pullDirectory{h, name}
		if err := child.check(); err != nil {
			_ = windows.CloseHandle(h)
			return pullDirectory{}, err
		}
		return child, nil
	default:
		return pullDirectory{}, &os.PathError{Op: "open destination folder", Path: name, Err: pullWindowsError(err)}
	}
}

// Each NT lookup consumes one validated component under an already-open directory.
func (dir pullDirectory) open(component string, access, share, disposition, options uint32) (windows.Handle, error) {
	if strings.ContainsRune(component, '/') || validRel(component, true) != nil {
		return windows.InvalidHandle, fmt.Errorf("invalid destination component %q", component)
	}
	return openWindowsChild(dir.handle, component, access, share, disposition, options)
}

func openWindowsChild(parent windows.Handle, component string, access, share, disposition, options uint32) (windows.Handle, error) {
	name, err := windows.NewNTUnicodeString(component)
	if err != nil {
		return windows.InvalidHandle, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: parent,
		ObjectName:    name,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h windows.Handle
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &attrs, &windows.IO_STATUS_BLOCK{}, nil,
		windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		options|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	return h, err
}

func pullWindowsError(err error) error {
	if status, ok := err.(windows.NTStatus); ok {
		return status.Errno()
	}
	return err
}

func pullLongPath(name string) string {
	if strings.HasPrefix(name, `\\?\`) || strings.HasPrefix(name, `\\.\`) {
		return name
	}
	if strings.HasPrefix(name, `\\`) {
		return `\\?\UNC\` + name[2:]
	}
	return `\\?\` + name
}
