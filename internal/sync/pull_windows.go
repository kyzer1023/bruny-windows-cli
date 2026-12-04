package sync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const pullShareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func pullReparse(info os.FileInfo) bool {
	a, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func (p *pullParent) openLeaf(rel, op string, access, share, disposition, options uint32) (windows.Handle, error) {
	if err := p.check(); err != nil {
		return windows.InvalidHandle, err
	}
	h, err := p.last().open(path.Base(rel), access, share, disposition, options)
	if err != nil {
		return windows.InvalidHandle, &os.PathError{Op: op, Path: p.leafName(rel), Err: pullWindowsError(err)}
	}
	return h, nil
}

func (p *pullParent) leafName(rel string) string {
	return filepath.Join(p.last().name, path.Base(rel))
}

func (p *pullParent) mkdir(rel string) error {
	if err := p.check(); err != nil {
		return err
	}
	dir, err := p.last().openDirectory(path.Base(rel), windows.FILE_OPEN_IF, 0)
	if err != nil {
		return err
	}
	return windows.CloseHandle(dir.handle)
}

func (p *pullParent) setDirMetadata(e Entry) error {
	if err := p.check(); err != nil {
		return err
	}
	dir, err := p.last().openDirectory(path.Base(e.Rel), windows.FILE_OPEN, windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dir.handle)
	stamp := windows.NsecToFiletime(e.MTime.UnixNano())
	if err := windows.SetFileTime(dir.handle, nil, &stamp, &stamp); err != nil {
		return &os.PathError{Op: "set directory timestamps", Path: dir.name, Err: err}
	}
	return nil
}

func (p *pullParent) inspectPart(rel string) (os.FileInfo, error) {
	h, err := p.openLeaf(rel, "inspect staging file", windows.FILE_READ_ATTRIBUTES, pullShareAll, windows.FILE_OPEN, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), p.leafName(rel))
	defer f.Close()
	return f.Stat()
}

func (p *pullParent) openStage(rel string, create, readOnly bool) (*os.File, error) {
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_CREATE
	}
	access := uint32(windows.GENERIC_READ | windows.DELETE | windows.FILE_WRITE_ATTRIBUTES)
	// A fully verified part can be read-only after interrupted publication.
	if !readOnly {
		access |= windows.GENERIC_WRITE
	}
	h, err := p.openLeaf(rel, "open staging file", access, 0, disposition, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), p.leafName(rel))
	if err := checkWindowsStage(f); err != nil {
		if create {
			return nil, errors.Join(err, p.discardStage(rel, f))
		}
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkWindowsStage(f *os.File) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return &os.PathError{Op: "inspect staging file", Path: f.Name(), Err: err}
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("unsafe staging file %q: expected an ordinary file with one link", f.Name())
	}
	return nil
}

func setWindowsStageMetadata(f *os.File, mtime time.Time, readOnly bool) error {
	attr := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if readOnly {
		attr = windows.FILE_ATTRIBUTE_READONLY
	}
	info := struct {
		CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
		FileAttributes, Padding                                 uint32
	}{FileAttributes: attr}
	if !mtime.IsZero() {
		tf := windows.NsecToFiletime(mtime.UnixNano())
		ticks := int64(tf.HighDateTime)<<32 | int64(tf.LowDateTime)
		info.LastAccessTime, info.LastWriteTime = ticks, ticks
	}
	if err := windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return &os.PathError{Op: "set staging metadata", Path: f.Name(), Err: err}
	}
	return nil
}

func (p *pullParent) publishStage(_ string, f *os.File, e Entry) error {
	if err := p.check(); err != nil {
		return err
	}
	if err := checkWindowsStage(f); err != nil {
		return err
	}
	readOnly := e.Mode&0200 == 0
	if err := setWindowsStageMetadata(f, e.MTime, readOnly); err != nil {
		return err
	}
	if err := p.replace(windows.Handle(f.Fd()), f.Name(), e.Rel); err != nil {
		if readOnly {
			return errors.Join(err, setWindowsStageMetadata(f, time.Time{}, false))
		}
		return err
	}
	return nil
}

func (p *pullParent) discardStage(_ string, f *os.File) error {
	return errors.Join(markPullDeleted(windows.Handle(f.Fd()), f.Name()), f.Close())
}

func markPullDeleted(h windows.Handle, name string) error {
	deleteFile := byte(1)
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &deleteFile, 1); err != nil {
		return &os.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}

func (p *pullParent) publishLink(target, part, rel string, dir bool) (bool, error) {
	// POSIX link targets do not encode Windows drives, devices or UNC paths.
	if target == "" || !utf8.ValidString(target) || strings.ContainsAny(target, `\:`) || strings.HasPrefix(target, "//") {
		return false, fmt.Errorf("symbolic link target %q cannot be represented on Windows", target)
	}
	to, err := windows.UTF16FromString(filepath.FromSlash(target))
	if err != nil {
		return false, err
	}
	data, err := pullSymlinkBuffer(to[:len(to)-1])
	if err != nil {
		return false, err
	}
	options := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if dir {
		options = windows.FILE_DIRECTORY_FILE
	}
	h, err := p.openLeaf(part, "create staging symbolic link", windows.FILE_WRITE_ATTRIBUTES|windows.DELETE, 0, windows.FILE_CREATE, options)
	if errors.Is(err, os.ErrExist) {
		return false, os.ErrExist
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	name := p.leafName(part)
	if err := setPullSymlink(h, data); err != nil {
		cleanErr := markPullDeleted(h, name)
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			return true, cleanErr
		}
		return false, errors.Join(&os.LinkError{Op: "symlink", Old: target, New: name, Err: err}, cleanErr)
	}
	if err := p.replace(h, name, rel); err != nil {
		return false, errors.Join(err, markPullDeleted(h, name))
	}
	return false, nil
}

func pullSymlinkBuffer(target []uint16) ([]byte, error) {
	// Both the substitute name and the print name reference the same UTF-16
	// bytes. A target without a volume name uses SYMLINK_FLAG_RELATIVE.
	const headerSize = 20
	nameBytes := len(target) * 2
	if nameBytes > windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE-headerSize {
		return nil, windows.ERROR_FILENAME_EXCED_RANGE
	}
	data := make([]byte, headerSize+nameBytes)
	binary.LittleEndian.PutUint32(data[0:], windows.IO_REPARSE_TAG_SYMLINK)
	binary.LittleEndian.PutUint16(data[4:], uint16(len(data)-8))
	binary.LittleEndian.PutUint16(data[10:], uint16(nameBytes))
	binary.LittleEndian.PutUint16(data[14:], uint16(nameBytes))
	binary.LittleEndian.PutUint32(data[16:], 1) // SYMLINK_FLAG_RELATIVE
	for i, unit := range target {
		binary.LittleEndian.PutUint16(data[headerSize+i*2:], unit)
	}
	return data, nil
}

var setPullSymlink = func(h windows.Handle, data []byte) error {
	set := func() error {
		var returned uint32
		return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &data[0], uint32(len(data)), nil, 0, &returned, nil)
	}
	err := set()
	if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		return err
	}
	// Like CreateSymbolicLinkW, enable an available privilege on this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if windows.ImpersonateSelf(windows.SecurityImpersonation) != nil {
		return err
	}
	defer windows.RevertToSelf()
	var token windows.Token
	if windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, false, &token) != nil {
		return err
	}
	defer token.Close()
	priv := windows.Tokenprivileges{PrivilegeCount: 1}
	name, _ := windows.UTF16PtrFromString("SeCreateSymbolicLinkPrivilege")
	if windows.LookupPrivilegeValue(nil, name, &priv.Privileges[0].Luid) != nil {
		return err
	}
	priv.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if windows.AdjustTokenPrivileges(token, false, &priv, 0, nil, nil) != nil {
		return err
	}
	return set()
}

type pullLeafInfo struct {
	attributes, tag uint32
}

func queryPullLeaf(h windows.Handle, name string) (pullLeafInfo, error) {
	var data windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &data); err != nil {
		return pullLeafInfo{}, &os.PathError{Op: "inspect destination entry", Path: name, Err: err}
	}
	info := pullLeafInfo{attributes: data.FileAttributes}
	if info.attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			return pullLeafInfo{}, &os.PathError{Op: "inspect destination reparse tag", Path: name, Err: err}
		}
	}
	return info, nil
}

func (info pullLeafInfo) kind() Kind {
	if info.attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if info.tag == windows.IO_REPARSE_TAG_SYMLINK {
			return KindLink
		}
		return KindOther
	}
	if info.attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return KindDir
	}
	return KindFile
}

func (p *pullParent) remove(e Entry) error {
	h, err := p.openLeaf(e.Rel, "open for removal", windows.DELETE|windows.FILE_READ_ATTRIBUTES, pullShareAll, windows.FILE_OPEN, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	name := p.leafName(e.Rel)
	info, err := queryPullLeaf(h, name)
	if err != nil {
		return err
	}
	if info.kind() != e.Kind || e.Kind == KindOther {
		return fmt.Errorf("%q changed before deletion", e.Rel)
	}
	flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS |
		windows.FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	err = windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&flags)),
		uint32(unsafe.Sizeof(flags)), windows.FileDispositionInformationEx)
	switch err {
	case nil:
		return nil
	case windows.STATUS_INVALID_INFO_CLASS, windows.STATUS_INVALID_PARAMETER, windows.STATUS_NOT_SUPPORTED:
		// Clearing read-only would also change any other hard links to the file.
		if info.attributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
			return markPullDeleted(h, name)
		}
	}
	return &os.PathError{Op: "remove", Path: name, Err: pullWindowsError(err)}
}

func (p *pullParent) replace(h windows.Handle, source, rel string) error {
	data, err := pullRenameBuffer(p.last().handle, path.Base(rel))
	if err != nil {
		return err
	}
	err = retryPullRename(func() error {
		flags, err := p.targetRenameFlags(rel)
		if err != nil {
			return err
		}
		return setPullRename(h, data, flags)
	})
	if err != nil {
		return &os.LinkError{Op: "replace file", Old: source, New: p.leafName(rel), Err: err}
	}
	return nil
}

func (p *pullParent) targetRenameFlags(rel string) (uint32, error) {
	h, err := p.openLeaf(rel, "open replace target", windows.FILE_READ_ATTRIBUTES, pullShareAll, windows.FILE_OPEN, 0)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	info, err := queryPullLeaf(h, p.leafName(rel))
	if err != nil {
		return 0, err
	}
	kind := info.kind()
	if kind != KindFile && kind != KindLink {
		return 0, fmt.Errorf("cannot replace %q: expected an ordinary file or a symbolic link", p.leafName(rel))
	}
	var flags uint32
	if kind == KindLink && info.attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		flags |= windows.FILE_RENAME_POSIX_SEMANTICS
	}
	if info.attributes&windows.FILE_ATTRIBUTE_READONLY != 0 {
		flags |= windows.FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
	}
	return flags, nil
}

type pullRenameInfo struct {
	Flags         uint32
	RootDirectory windows.Handle
	FileNameBytes uint32
	FileName      [1]uint16
}

func pullRenameBuffer(parent windows.Handle, component string) ([]byte, error) {
	target, err := windows.UTF16FromString(component)
	if err != nil {
		return nil, err
	}
	offset := unsafe.Offsetof(pullRenameInfo{}.FileName)
	data := make([]byte, offset+uintptr(len(target))*2)
	info := (*pullRenameInfo)(unsafe.Pointer(&data[0]))
	info.RootDirectory = parent
	info.FileNameBytes = uint32((len(target) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&data[offset])), len(target)), target)
	return data, nil
}

func setPullRename(h windows.Handle, data []byte, flags uint32) error {
	info := (*pullRenameInfo)(unsafe.Pointer(&data[0]))
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | flags
	class := uint32(windows.FileRenameInformation)
	if flags != 0 {
		const fileRenameInformationEx = 65
		class = fileRenameInformationEx
	}
	return pullWindowsError(windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, &data[0], uint32(len(data)), class))
}

func retryPullRename(rename func() error) error {
	delays := [...]time.Duration{50 * time.Millisecond, 150 * time.Millisecond, 300 * time.Millisecond, 600 * time.Millisecond, 900 * time.Millisecond}
	for i := 0; ; i++ {
		err := rename()
		if err == nil {
			return nil
		}
		if i == len(delays) || !(errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
			errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)) {
			return err
		}
		time.Sleep(delays[i])
	}
}
