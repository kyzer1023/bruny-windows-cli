//go:build !windows

package sync

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"
)

type pushSource struct {
	base string
	root *os.Root
}

func openPushSource(base string) (*pushSource, error) { return &pushSource{base: base}, nil }

func (s *pushSource) close() {
	if s.root != nil {
		s.root.Close()
	}
}

func (s *pushSource) list(name string, m *matcher, warn io.Writer) (*Listing, error) {
	return listLocal(s.base, name, m, warn, true)
}

func (s *pushSource) precision() (time.Duration, error) { return time.Second, nil }
func (s *pushSource) verify(_ []Entry) error            { return nil }
func (s *pushSource) verifyRemovals(_ []Entry) error    { return nil }

func (s *pushSource) prepare(hasEntries bool) error {
	if !hasEntries || s.root != nil {
		return nil
	}
	root, err := os.OpenRoot(s.base)
	if err == nil {
		s.root = root
	}
	return err
}

func (s *pushSource) openFile(e Entry) (*os.File, error) {
	if err := validRel(e.Rel, false); err != nil {
		return nil, err
	}
	if err := checkPushDir(localPath(s.base, path.Dir(e.Rel))); err != nil {
		return nil, err
	}
	info, err := s.root.Lstat(e.Rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is no longer a regular file", e.Rel)
	}
	f, err := s.root.Open(e.Rel)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !os.SameFile(info, opened) || !pushFileUnchanged(opened, e) {
		f.Close()
		return nil, fmt.Errorf("%q changed while preparing the push", e.Rel)
	}
	return f, nil
}

func checkPushDir(dir string) error {
	if parent := filepath.Dir(dir); parent != dir {
		if err := checkPushDir(parent); err != nil {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	kind, _, reason := classifyLocal(dir, info)
	if kind == KindDir {
		return nil
	}
	if reason == "" {
		reason = "it is a " + kind.String()
	}
	return fmt.Errorf("cannot use %q as a parent folder: %s", dir, reason)
}
