package sync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func classifyLocal(path string, info fs.FileInfo) (kind Kind, cloud bool, reason string) {
	attrs := info.Sys().(*syscall.Win32FileAttributeData).FileAttributes
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		kind, reason = localKind(info.Mode())
		return kind, false, reason
	}
	tag, err := localReparseTag(path)
	if err != nil {
		return KindOther, false, fmt.Sprintf("its reparse point could not be inspected (%v)", err)
	}
	return classifyWindowsReparse(attrs, tag)
}

func classifyWindowsReparse(attrs, tag uint32) (kind Kind, cloud bool, reason string) {
	switch {
	case tag == windows.IO_REPARSE_TAG_SYMLINK:
		return KindLink, false, ""
	case tag == windows.IO_REPARSE_TAG_MOUNT_POINT:
		return KindOther, false, "it is a junction or mount point"
	case tag&0xFFFF0FFF == 0x9000001A: // IO_REPARSE_TAG_CLOUD and CLOUD_1 through CLOUD_F
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return KindDir, true, ""
		}
		return KindFile, true, ""
	default:
		return KindOther, false, "it is an unsupported reparse point"
	}
}

func localReparseTag(path string) (uint32, error) {
	h, err := openLocalMetadata(path)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	return localReparseTagHandle(h)
}

func localReparseTagHandle(h windows.Handle) (uint32, error) {
	var info struct{ Attributes, Tag uint32 }
	err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return info.Tag, err
}

func localMetadataPath(path string) (*uint16, error) {
	if len(path) >= 248 {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		path = abs
		switch {
		case strings.HasPrefix(path, `\\?\`), strings.HasPrefix(path, `\\.\`), strings.HasPrefix(path, `\??\`):
		case strings.HasPrefix(path, `\\`):
			path = `\\?\UNC\` + path[2:]
		default:
			path = `\\?\` + path
		}
	}
	return windows.UTF16PtrFromString(path)
}

func openLocalMetadata(path string) (windows.Handle, error) {
	p, err := localMetadataPath(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// volumePolicy queries the containing volume and the closest existing directory
// when the destination has yet to be created.
func volumePolicy(base string) (caseSensitive bool, granularity time.Duration, err error) {
	dir := filepath.Clean(base)
	var h windows.Handle
	for {
		h, err = openLocalMetadata(dir)
		if err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, fs.ErrNotExist) || parent == dir {
			return false, 0, &os.PathError{Op: "opening folder to check filesystem policy", Path: dir, Err: err}
		}
		dir = parent
	}
	defer windows.CloseHandle(h)
	granularity, err = windowsVolumePrecision(h, dir)
	if err != nil {
		return false, 0, err
	}
	var flags uint32
	err = windows.GetFileInformationByHandleEx(h, windows.FileCaseSensitiveInfo, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
	switch err {
	case windows.ERROR_INVALID_PARAMETER, windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_LEVEL:
		return false, granularity, nil
	case nil:
		return flags&windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0, granularity, nil
	default:
		return false, 0, &os.PathError{Op: "checking folder case sensitivity", Path: dir, Err: err}
	}
}

func windowsVolumePrecision(h windows.Handle, dir string) (time.Duration, error) {
	var filesystem [windows.MAX_PATH + 1]uint16
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil {
		return 0, &os.PathError{Op: "checking filesystem type", Path: dir, Err: err}
	}
	return windowsMTimeGranularity(windows.UTF16ToString(filesystem[:])), nil
}

func windowsMTimeGranularity(filesystem string) time.Duration {
	switch strings.ToUpper(filesystem) {
	case "FAT", "FAT32", "EXFAT":
		return 2 * time.Second
	default:
		return time.Second
	}
}
