package sync

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// listLocal lists name relative to base, or the contents of base when name is empty.
// KindOther entries protect skipped files and entire skipped subtrees in the plan.
func listLocal(base, name string, m *matcher, warn io.Writer, pushing bool) (*Listing, error) {
	if pushing && runtime.GOOS == "windows" {
		source, err := openPushSource(base)
		if errors.Is(err, fs.ErrNotExist) {
			return &Listing{Root: 'N', Parts: map[string]int64{}}, nil
		}
		if err != nil {
			return nil, err
		}
		defer source.close()
		return source.list(name, m, warn)
	}
	base = filepath.Clean(base)
	root := localPath(base, name)
	inventory := newLocalInventory(warn)
	l := inventory.listing
	classify := func(p string, info fs.FileInfo) (Kind, string) {
		kind, cloud, reason := classifyLocal(p, info)
		if cloud {
			return KindOther, "it is a cloud file placeholder"
		}
		return kind, reason
	}
	if name != "" {
		info, err := os.Lstat(base)
		if errors.Is(err, fs.ErrNotExist) {
			return l, nil
		}
		if err != nil {
			return nil, err
		}
		if kind, _ := classify(base, info); kind != KindDir {
			return nil, fmt.Errorf("%q is not a folder", base)
		}
	}

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root && d == nil && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		rel := name
		if p != root {
			r, err := filepath.Rel(base, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(r)
		}
		if p == root {
			l.Root = 'F'
			if d.IsDir() {
				l.Root = 'D'
			}
		}
		if rel != "" && m.excluded(rel) {
			// Keep the boundary in the plan so --delete preserves the
			// directories leading to an excluded subtree.
			l.Excluded = append(l.Excluded, rel)
			return skipLocalDir(d)
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		kind, reason := classify(p, info)
		if p == root && kind != KindDir {
			l.Root = 'F'
		}
		if rel == "" {
			if kind != KindDir {
				return fmt.Errorf("%q is not a folder", p)
			}
			return nil
		}
		mode, readOnly := localMode(info.Mode(), kind)
		e := Entry{Rel: rel, Kind: kind, Size: info.Size(), MTime: info.ModTime(), Mode: mode, ReadOnly: readOnly}
		if kind == KindLink {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			e.Target = filepath.ToSlash(target)
		}
		inventory.add(e, reason)
		if e.Kind == KindOther {
			return skipLocalDir(d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

type localInventory struct {
	listing  *Listing
	warn     io.Writer
	hasFiles bool
}

func newLocalInventory(warn io.Writer) *localInventory {
	return &localInventory{listing: &Listing{Root: 'N', Parts: map[string]int64{}}, warn: warn}
}

func (i *localInventory) add(e Entry, reason string) {
	if e.Kind == KindFile && strings.HasSuffix(e.Rel, partSuffix) {
		i.listing.Parts[e.Rel] = e.Size
		return
	}
	i.listing.Entries = append(i.listing.Entries, e)
	i.hasFiles = i.hasFiles || e.Kind == KindFile
	if e.Kind == KindOther && i.warn != nil {
		fmt.Fprintf(i.warn, "warning: skipping %q because %s\n", e.Rel, reason)
	}
}

func skipLocalDir(d fs.DirEntry) error {
	if d.IsDir() {
		return filepath.SkipDir
	}
	return nil
}

func localKind(mode fs.FileMode) (Kind, string) {
	switch {
	case mode&fs.ModeSymlink != 0:
		return KindLink, ""
	case mode.IsDir():
		return KindDir, ""
	case mode.IsRegular():
		return KindFile, ""
	default:
		return KindOther, "it is a special file"
	}
}

func localMode(mode fs.FileMode, kind Kind) (perm uint32, readOnly bool) {
	if runtime.GOOS == "windows" {
		switch kind {
		case KindFile:
			if mode.Perm()&0200 == 0 {
				return 0444, true
			}
			return 0644, false
		case KindDir:
			return 0755, false
		case KindLink:
			return 0777, false
		}
		return 0, false
	}
	perm = uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		perm |= 04000
	}
	if mode&fs.ModeSetgid != 0 {
		perm |= 02000
	}
	if mode&fs.ModeSticky != 0 {
		perm |= 01000
	}
	return perm, false
}
