//go:build !windows

package sync

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type pullDestination struct {
	base string
	root *os.Root
}

type pullParent struct {
	root *os.Root
}

func openPullDestination(base string) (*pullDestination, error) {
	if err := checkParents(base, ".bruny-base-check"); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return &pullDestination{base: base, root: root}, nil
}

func (d *pullDestination) existingPath() string { return d.base }

func (d *pullDestination) exists() bool { return d.root != nil }

func (d *pullDestination) create() error {
	if d.root != nil {
		return nil
	}
	if err := checkParents(d.base, ".bruny-base-check"); err != nil {
		return err
	}
	if err := os.MkdirAll(d.base, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(d.base)
	d.root = root
	return err
}

func (d *pullDestination) openParent(rel string, create bool) (*pullParent, error) {
	if !d.exists() {
		return nil, os.ErrNotExist
	}
	if err := checkParents(d.base, rel); err != nil {
		return nil, err
	}
	if create {
		if err := d.root.MkdirAll(path.Dir(rel), 0755); err != nil {
			return nil, err
		}
	}
	return &pullParent{root: d.root}, nil
}

func (p *pullParent) close() {}

func (p *pullParent) mkdir(rel string) error {
	if err := checkPullDir(localPath(p.root.Name(), rel)); err != nil {
		return err
	}
	return p.root.MkdirAll(rel, 0755)
}

func (p *pullParent) setDirMetadata(e Entry) error {
	if err := checkParents(p.root.Name(), e.Rel+"/child"); err != nil {
		return err
	}
	if err := p.root.Chtimes(e.Rel, e.MTime, e.MTime); err != nil {
		return err
	}
	return p.root.Chmod(e.Rel, os.FileMode(e.Mode)&0777)
}

func (p *pullParent) remove(e Entry) error {
	name := filepath.FromSlash(e.Rel)
	info, err := p.root.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() != (e.Kind == KindDir) {
		return fmt.Errorf("%q changed before deletion", e.Rel)
	}
	return p.root.Remove(name)
}

func (d *pullDestination) close() {
	if d.root != nil {
		_ = d.root.Close()
	}
}

func checkParents(base, rel string) error {
	if err := validRel(rel, false); err != nil {
		return err
	}
	for _, dir := range pullAncestors(base) {
		if err := checkPullDir(dir); err != nil {
			return err
		}
	}
	if dir := path.Dir(rel); dir != "." {
		parent := base
		for component := range strings.SplitSeq(dir, "/") {
			parent = localPath(parent, component)
			if err := checkPullDir(parent); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkPullDir(name string) error {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("cannot use %q as a parent folder: it is not an ordinary folder", name)
	}
	return nil
}
