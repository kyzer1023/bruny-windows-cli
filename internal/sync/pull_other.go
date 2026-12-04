//go:build !windows

package sync

import (
	"errors"
	"fmt"
	"os"
)

func pullReparse(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }

func (p *pullParent) inspectPart(rel string) (os.FileInfo, error) {
	return p.root.Lstat(rel)
}

func (p *pullParent) openStage(rel string, create, readOnly bool) (*os.File, error) {
	flags := os.O_RDWR
	if readOnly {
		flags = os.O_RDONLY
	}
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	info, err := p.root.Lstat(rel)
	if !create {
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("unsafe staging file %q", rel)
		}
	}
	f, err := p.root.OpenFile(rel, flags, 0600)
	if err != nil {
		return nil, err
	}
	if !create {
		opened, err := f.Stat()
		if err == nil && (!os.SameFile(info, opened) || !pullSingleLink(opened)) {
			err = fmt.Errorf("unsafe staging file %q: expected an ordinary file with one link", rel)
		}
		if err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func (p *pullParent) publishStage(part string, f *os.File, e Entry) error {
	if err := checkParents(p.root.Name(), e.Rel); err != nil {
		return err
	}
	if err := p.root.Chtimes(part, e.MTime, e.MTime); err != nil {
		return err
	}
	if err := f.Chmod(os.FileMode(e.Mode) & 0777); err != nil {
		return err
	}
	if err := p.root.Rename(part, e.Rel); err != nil {
		return errors.Join(err, f.Chmod(0600))
	}
	return nil
}

func (p *pullParent) discardStage(rel string, f *os.File) error {
	return errors.Join(f.Close(), p.root.Remove(rel))
}

func (p *pullParent) publishLink(target, part, rel string, _ bool) (bool, error) {
	if err := p.root.Symlink(target, part); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, os.ErrExist
		}
		return false, err
	}
	if err := p.root.Rename(part, rel); err != nil {
		return false, errors.Join(err, p.root.Remove(part))
	}
	return false, nil
}
