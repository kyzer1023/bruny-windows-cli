package sync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pushShare           = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	pushDirectoryAccess = windows.FILE_LIST_DIRECTORY | windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES
)

type pushSource struct {
	cloudWarning io.Writer // cleared after the first placeholder in each listing
	base         string    // diagnostic path only
	ancestors    []windows.Handle
	name         string
	named        windows.Handle
	nodes        map[string]pushNode
}

type pushIdentity struct {
	volume uint64
	id     [16]byte
}

type pushNode struct {
	data   windows.ByHandleFileInformation
	id     pushIdentity
	kind   Kind
	cloud  bool
	reason string
}

func openPushSource(base string) (*pushSource, error) {
	base, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(base, `\\.\`) {
		return nil, fmt.Errorf("cannot use Windows device path %q as a source folder", base)
	}
	paths := pullAncestors(base)
	volume, err := windows.UTF16PtrFromString(pullLongPath(paths[0]))
	if err != nil {
		return nil, err
	}
	source := &pushSource{base: base}
	for i, name := range paths {
		access := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES)
		if i == len(paths)-1 {
			access = pushDirectoryAccess
		}
		var h windows.Handle
		if i == 0 {
			h, err = windows.CreateFile(volume, access, pushShare, nil, windows.OPEN_EXISTING,
				windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err != nil {
				err = &os.PathError{Op: "open source volume", Path: name, Err: err}
			}
		} else {
			h, err = openPushChild(source.root(), filepath.Base(name), name, access)
		}
		if err != nil {
			source.close()
			return nil, err
		}
		source.ancestors = append(source.ancestors, h)
		if _, err := inspectPushDirectory(h, name); err != nil {
			source.close()
			return nil, err
		}
	}
	return source, nil
}

func (s *pushSource) close() {
	s.closeNamed()
	for i := len(s.ancestors) - 1; i >= 0; i-- {
		windows.CloseHandle(s.ancestors[i])
	}
	s.ancestors = nil
}

func (s *pushSource) closeNamed() {
	if s.named != 0 {
		windows.CloseHandle(s.named)
		s.named = 0
	}
}

func (s *pushSource) root() windows.Handle { return s.ancestors[len(s.ancestors)-1] }

func (s *pushSource) precision() (time.Duration, error) {
	return windowsVolumePrecision(s.root(), s.base)
}

func (s *pushSource) prepare(_ bool) error { return s.check() }

func (s *pushSource) check() error {
	for _, dir := range s.ancestors {
		if _, err := inspectPushDirectory(dir, s.base); err != nil {
			return err
		}
	}
	if s.named != 0 {
		_, err := inspectPushDirectory(s.named, localPath(s.base, s.name))
		return err
	}
	return nil
}

func inspectPushDirectory(h windows.Handle, name string) (pushNode, error) {
	info, err := inspectPushNode(h, name)
	if err != nil {
		return info, err
	}
	if err := info.checkDirectory(name); err != nil {
		return info, err
	}
	var standard struct {
		allocationSize, endOfFile int64
		numberOfLinks             uint32
		deletePending, directory  byte
		_                         [2]byte
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo,
		(*byte)(unsafe.Pointer(&standard)), uint32(unsafe.Sizeof(standard))); err != nil {
		return info, &os.PathError{Op: "inspect retained source directory", Path: name, Err: err}
	}
	if standard.deletePending != 0 {
		return info, changedPushEntry(name)
	}
	return info, nil
}

func (n pushNode) checkDirectory(name string) error {
	if n.kind == KindDir {
		return nil
	}
	reason := n.reason
	if reason == "" {
		reason = "it is a " + n.kind.String()
	}
	return fmt.Errorf("cannot use %q as a parent folder: %s", name, reason)
}

func openPushChild(parent windows.Handle, component, name string, access uint32) (windows.Handle, error) {
	if structuralRel(component) != "" || strings.ContainsAny(component, `/\:`) {
		return windows.InvalidHandle, fmt.Errorf("invalid source component %q", component)
	}
	h, err := openWindowsChild(parent, component, access, pushShare, windows.FILE_OPEN, 0)
	if err != nil {
		return windows.InvalidHandle, &os.PathError{Op: "open source entry", Path: name, Err: pullWindowsError(err)}
	}
	return h, nil
}

func inspectPushNode(h windows.Handle, name string) (pushNode, error) {
	var node pushNode
	if err := windows.GetFileInformationByHandle(h, &node.data); err != nil {
		return node, &os.PathError{Op: "inspect source entry", Path: name, Err: err}
	}
	attrs := node.data.FileAttributes
	switch {
	case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		tag, err := localReparseTagHandle(h)
		if err != nil {
			node.kind, node.reason = KindOther, fmt.Sprintf("its reparse point could not be inspected (%v)", err)
		} else {
			node.kind, node.cloud, node.reason = classifyWindowsReparse(attrs, tag)
		}
	case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		node.kind = KindDir
	default:
		node.kind = KindFile
	}
	err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&node.id)), uint32(unsafe.Sizeof(node.id)))
	switch err {
	case windows.ERROR_INVALID_PARAMETER, windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_LEVEL:
		// Filesystems without FileIdInfo provide the legacy file index.
		node.id = pushIdentity{volume: uint64(node.data.VolumeSerialNumber)}
		binary.LittleEndian.PutUint32(node.id.id[:4], node.data.FileIndexLow)
		binary.LittleEndian.PutUint32(node.id.id[4:8], node.data.FileIndexHigh)
	case nil:
	default:
		return node, &os.PathError{Op: "identify source entry", Path: name, Err: err}
	}
	return node, nil
}

func (n pushNode) sameObject(other pushNode) bool {
	return n.kind == other.kind && n.id == other.id && n.data.CreationTime == other.data.CreationTime
}

func (n pushNode) size() int64 {
	return int64(n.data.FileSizeHigh)<<32 | int64(n.data.FileSizeLow)
}

func (n pushNode) mtime() time.Time { return time.Unix(0, n.data.LastWriteTime.Nanoseconds()) }

func (s *pushSource) list(name string, m *matcher, warn io.Writer) (*Listing, error) {
	s.cloudWarning = warn
	s.closeNamed()
	s.name = name
	s.nodes = make(map[string]pushNode)
	if err := s.check(); err != nil {
		return nil, err
	}
	inventory := newLocalInventory(warn)
	l := inventory.listing
	root, err := inspectPushDirectory(s.root(), s.base)
	if err != nil {
		return nil, err
	}
	if root.cloud {
		s.warnCloud(s.base)
	}
	if name == "" {
		l.Root = 'D'
		if err := s.listChildren(s.root(), "", m, inventory); err != nil {
			return nil, err
		}
		if inventory.hasFiles {
			s.inferExecutableModes(l, s.root(), "", ".")
		}
		return l, nil
	}
	fileName := localPath(s.base, name)
	h, err := openPushChild(s.root(), name, fileName, windows.FILE_READ_ATTRIBUTES)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	info, err := inspectPushNode(h, fileName)
	if err != nil {
		return nil, err
	}
	l.Root = 'F'
	if info.kind == KindDir {
		l.Root = 'D'
	}
	if m.excluded(name) {
		l.Excluded = append(l.Excluded, name)
		return l, nil
	}
	if !utf8.ValidString(name) {
		l.Root = 'F'
	}
	if err := s.listEntry(s.root(), h, name, name, info, m, inventory); err != nil {
		s.closeNamed()
		return nil, err
	}
	if inventory.hasFiles {
		if l.Root == 'D' {
			s.inferExecutableModes(l, s.named, name+"/", ".")
		} else {
			scope := name
			if p, err := pushHandlePath(h); err == nil {
				scope = filepath.Base(p)
			}
			s.inferExecutableModes(l, s.root(), "", scope)
		}
	}
	return l, nil
}

func (s *pushSource) listChildren(parent windows.Handle, rel string, m *matcher, inventory *localInventory) error {
	var duplicate windows.Handle
	process := windows.CurrentProcess()
	if err := windows.DuplicateHandle(process, parent, process, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return &os.PathError{Op: "open source directory for listing", Path: localPath(s.base, rel), Err: err}
	}
	dir := os.NewFile(uintptr(duplicate), localPath(s.base, rel))
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, component := range names {
		child := component
		if rel != "" {
			child = rel + "/" + component
		}
		if m.excluded(child) {
			inventory.listing.Excluded = append(inventory.listing.Excluded, child)
			continue
		}
		if !utf8.ValidString(child) {
			inventory.add(Entry{Rel: child, Kind: KindOther}, "its name contains an unpaired UTF-16 surrogate")
			continue
		}
		name := localPath(s.base, child)
		h, err := openPushChild(parent, component, name, windows.FILE_READ_ATTRIBUTES)
		if err != nil {
			return err
		}
		info, err := inspectPushNode(h, name)
		if err == nil {
			err = s.listEntry(parent, h, component, child, info, m, inventory)
		}
		windows.CloseHandle(h)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *pushSource) listEntry(parent, h windows.Handle, component, rel string, info pushNode, m *matcher, inventory *localInventory) error {
	name := localPath(s.base, rel)
	e := Entry{Rel: rel, Kind: info.kind, Size: info.size(), MTime: info.mtime()}
	reason := info.reason
	switch {
	case !utf8.ValidString(rel):
		e.Kind, reason = KindOther, "its name contains an unpaired UTF-16 surrogate"
	case e.Kind == KindLink:
		target, relative, err := readPushLink(h)
		if err != nil {
			return &os.PathError{Op: "read source symbolic link", Path: name, Err: err}
		}
		target = filepath.ToSlash(target)
		switch {
		case !relative || filepath.VolumeName(target) != "" || strings.HasPrefix(target, "/"):
			e.Kind, reason = KindOther, "its symbolic link target is an absolute or drive-relative Windows path"
		case !utf8.ValidString(target):
			e.Kind, reason = KindOther, "its symbolic link target contains an unpaired UTF-16 surrogate"
		default:
			e.Target = target
		}
	}
	if info.cloud {
		s.warnCloud(name)
	}
	mode := os.FileMode(0666)
	if info.data.FileAttributes&windows.FILE_ATTRIBUTE_READONLY != 0 {
		mode = 0444
	}
	e.Mode, e.ReadOnly = localMode(mode, e.Kind)
	inventory.add(e, reason)
	if e.Kind != KindOther {
		s.nodes[rel] = info
	}
	if e.Kind != KindDir {
		return nil
	}
	dir, err := openPushChild(parent, component, name, pushDirectoryAccess)
	if err != nil {
		return err
	}
	reopened, err := inspectPushNode(dir, name)
	if err != nil || !info.sameObject(reopened) {
		windows.CloseHandle(dir)
		if err != nil {
			return err
		}
		return changedPushEntry(rel)
	}
	if rel == s.name {
		s.named = dir
	} else {
		defer windows.CloseHandle(dir)
	}
	return s.listChildren(dir, rel, m, inventory)
}

func (s *pushSource) warnCloud(name string) {
	if s.cloudWarning != nil {
		fmt.Fprintf(s.cloudWarning, "warning: reading cloud file placeholders can download their contents (%q)\n", name)
		s.cloudWarning = nil
	}
}

func readPushLink(h windows.Handle) (string, bool, error) {
	var data [windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE]byte
	var n uint32
	err := windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &data[0], uint32(len(data)), &n, nil)
	if err != nil {
		return "", false, err
	}
	const pathBuffer = 20
	if n < pathBuffer || n > uint32(len(data)) || binary.LittleEndian.Uint32(data[:4]) != windows.IO_REPARSE_TAG_SYMLINK {
		return "", false, windows.ERROR_INVALID_REPARSE_DATA
	}
	end := 8 + int(binary.LittleEndian.Uint16(data[4:6]))
	offset := pathBuffer + int(binary.LittleEndian.Uint16(data[8:10]))
	size := int(binary.LittleEndian.Uint16(data[10:12]))
	if size == 0 || end > int(n) || offset+size > end || offset%2 != 0 || size%2 != 0 {
		return "", false, windows.ERROR_INVALID_REPARSE_DATA
	}
	target := make([]uint16, size/2)
	for i := range target {
		target[i] = binary.LittleEndian.Uint16(data[offset+2*i:])
	}
	relative := binary.LittleEndian.Uint32(data[16:20])&1 != 0
	return windows.UTF16ToString(target), relative, nil
}

func changedPushEntry(rel string) error {
	return fmt.Errorf("%q changed while preparing the push", rel)
}

func (s *pushSource) openEntry(rel string, access uint32) (windows.Handle, pushNode, error) {
	if err := validRel(rel, true); err != nil {
		return windows.InvalidHandle, pushNode{}, err
	}
	parent := s.root()
	components := strings.Split(rel, "/")
	var parents []windows.Handle
	defer func() {
		for i := len(parents) - 1; i >= 0; i-- {
			windows.CloseHandle(parents[i])
		}
	}()
	prefix := ""
	for i, component := range components {
		if i == 0 {
			prefix = component
		} else {
			prefix += "/" + component
		}
		last := i == len(components)-1
		wanted, listed := s.nodes[prefix]
		if !listed {
			return windows.InvalidHandle, pushNode{}, changedPushEntry(prefix)
		}
		if !last && i == 0 && prefix == s.name && s.named != 0 {
			parent = s.named
			continue
		}
		rights := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES)
		if last {
			rights = access
		}
		name := localPath(s.base, prefix)
		h, err := openPushChild(parent, component, name, rights)
		if err != nil {
			return windows.InvalidHandle, pushNode{}, err
		}
		info, err := inspectPushNode(h, name)
		if err == nil && !last {
			err = info.checkDirectory(name)
		}
		if err == nil && !wanted.sameObject(info) {
			err = changedPushEntry(prefix)
		}
		if err != nil {
			windows.CloseHandle(h)
			return windows.InvalidHandle, pushNode{}, err
		}
		if last {
			return h, info, nil
		}
		parents = append(parents, h)
		parent = h
	}
	panic("valid relative path has no components")
}

func (s *pushSource) openFile(e Entry) (*os.File, error) {
	h, info, err := s.openEntry(e.Rel, windows.GENERIC_READ)
	if err != nil {
		return nil, err
	}
	if info.kind != KindFile || info.size() != e.Size || !info.mtime().Equal(e.MTime) {
		windows.CloseHandle(h)
		return nil, changedPushEntry(e.Rel)
	}
	return os.NewFile(uintptr(h), localPath(s.base, e.Rel)), nil
}

func (s *pushSource) verify(entries []Entry) error {
	if err := s.check(); err != nil {
		return err
	}
	for _, e := range entries {
		if e.Kind == KindOther {
			continue
		}
		h, info, err := s.openEntry(e.Rel, windows.FILE_READ_ATTRIBUTES)
		if err != nil {
			return err
		}
		windows.CloseHandle(h)
		if e.Kind == KindFile && (info.size() != e.Size || !info.mtime().Equal(e.MTime)) {
			return changedPushEntry(e.Rel)
		}
	}
	return nil
}

// A destination-only path was absent at its first unlisted component. Check
// that boundary again under its inventoried parent before sending a removal.
func (s *pushSource) verifyRemovals(entries []Entry) error {
	if err := s.check(); err != nil {
		return err
	}
	for _, e := range entries {
		if err := s.verifyRemoval(e.Rel); err != nil {
			return err
		}
	}
	return nil
}

func (s *pushSource) verifyRemoval(rel string) error {
	parentRel := ""
	for component := range strings.SplitSeq(rel, "/") {
		prefix := component
		if parentRel != "" {
			prefix = parentRel + "/" + component
		}
		if node, listed := s.nodes[prefix]; listed {
			if node.kind != KindDir || prefix == rel {
				// A planned type replacement, or a remote child below it.
				h, _, err := s.openEntry(prefix, windows.FILE_READ_ATTRIBUTES)
				if err == nil {
					windows.CloseHandle(h)
				}
				return err
			}
			parentRel = prefix
			continue
		}
		parent := s.root()
		if parentRel != "" {
			h, _, err := s.openEntry(parentRel, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES)
			if err != nil {
				return err
			}
			defer windows.CloseHandle(h)
			parent = h
		}
		// A POSIX component containing a Windows separator or ADS delimiter
		// cannot be a single local entry. Never pass it to an NT lookup.
		if strings.ContainsAny(component, `\:`) {
			return nil
		}
		h, err := openPushChild(parent, component, localPath(s.base, prefix), windows.FILE_READ_ATTRIBUTES)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		windows.CloseHandle(h)
		return fmt.Errorf("source entry %q appeared while preparing to delete %q", prefix, rel)
	}
	return nil
}

func pushHandlePath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}

func (s *pushSource) inferExecutableModes(l *Listing, dir windows.Handle, prefix, scope string) {
	executable := s.gitExecutableModes(dir, prefix, scope)
	for i := range l.Entries {
		e := &l.Entries[i]
		if e.Kind == KindFile && (executable[e.Rel] || e.Size >= 2 && s.hasShebang(*e)) {
			e.Mode |= 0111
		}
	}
}

func (s *pushSource) gitExecutableModes(dir windows.Handle, prefix, scope string) map[string]bool {
	cwd, err := pushHandlePath(dir)
	if err != nil {
		return nil
	}
	// Git takes a pathname. Confirm that the path Windows reported for the
	// retained handle still names that directory before passing it to Git.
	h, err := openLocalMetadata(cwd)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	actual, actualErr := inspectPushNode(h, cwd)
	expected, expectedErr := inspectPushNode(dir, cwd)
	if actualErr != nil || expectedErr != nil || actual.kind != KindDir || !actual.sameObject(expected) {
		return nil
	}
	if path, ok := strings.CutPrefix(cwd, `\\?\UNC\`); ok {
		cwd = `\\` + path
	} else if len(cwd) >= 7 && cwd[5:7] == `:\` {
		cwd = strings.TrimPrefix(cwd, `\\?\`)
	}
	cmd := exec.Command("git", "--literal-pathspecs", "ls-files", "-s", "-z", "--", scope)
	cmd.Dir = cwd
	index, err := cmd.Output()
	if err != nil {
		return nil
	}
	executable := make(map[string]bool)
	for record := range bytes.SplitSeq(index, []byte{0}) {
		meta, rel, ok := bytes.Cut(record, []byte{'\t'})
		if ok && bytes.HasPrefix(meta, []byte("100755 ")) && bytes.HasSuffix(meta, []byte(" 0")) {
			entryRel := prefix + string(rel)
			if prefix == "" && s.name != "" && string(rel) == scope {
				entryRel = s.name
			}
			executable[entryRel] = true
		}
	}
	return executable
}

func (s *pushSource) hasShebang(e Entry) bool {
	f, err := s.openFile(e)
	if err != nil {
		return false
	}
	defer f.Close()
	var b [2]byte
	_, err = io.ReadFull(f, b[:])
	return err == nil && b == [2]byte{'#', '!'}
}
