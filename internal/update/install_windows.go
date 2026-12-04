package update

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
	"golang.org/x/sys/windows"
)

const (
	maxExecutableSize  = 128 << 20
	backupOwnerSuffix  = ".bruny-owner"
	backupOwnerMaxSize = 24 + 1 + 19 + 1 + sha256.Size*2 // file ID, int64 byte count, and digest
)

func install(ctx context.Context, exe string, original os.FileInfo, source releaseSource, asset string, want [sha256.Size]byte) error {
	dir, err := openInstallDir(filepath.Dir(exe))
	if err != nil {
		return replaceError(exe, err)
	}
	defer dir.Close()

	tmp := filepath.Join(dir.path, ".bruny-update-"+rand.Text()+".exe")
	f, err := openUpdateFile(tmp, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, windows.CREATE_NEW)
	if err != nil {
		return replaceError(exe, err)
	}
	staged := windows.Handle(f.Fd())
	published := false
	defer func() {
		if !published {
			_ = deleteUpdateFile(staged)
			_ = f.Close()
		}
	}()

	h := sha256.New()
	if err := source.download(ctx, asset, io.MultiWriter(f, h), maxExecutableSize); err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			return replaceError(exe, err)
		}
		return err
	}
	if [sha256.Size]byte(h.Sum(nil)) != want {
		return errors.New("the download did not match its checksum; try again")
	}
	if err := f.Sync(); err != nil {
		return replaceError(exe, err)
	}
	unlock, err := lockInstall(2500)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	currentPath := filepath.Join(dir.path, filepath.Base(exe))
	current, err := openUpdateFile(currentPath, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("bruny changed while the update was downloading; run bruny update again")
	}
	if err != nil {
		return replaceError(exe, err)
	}
	defer current.Close()
	if info, err := current.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(original, info) {
		return errors.New("bruny changed while the update was downloading; run bruny update again")
	}
	currentHandle := windows.Handle(current.Fd())
	metadata, err := regularUpdateFileMetadata(currentHandle)
	if err != nil {
		return replaceError(exe, err)
	}
	if err := verifyReplacement(current, f); err != nil {
		return err
	}
	digest, err := updateFileDigest(current, metadata.size)
	if err != nil {
		return replaceError(exe, err)
	}
	owner := fmt.Sprintf("%s %d %x", metadata.id, metadata.size, digest)
	if err := swap(currentPath, currentHandle, staged, owner, renameUpdateFile); err != nil {
		return replaceError(exe, err)
	}
	published = true
	_ = f.Close()
	return nil
}

func openUpdateFile(path string, access, disposition uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, nil, disposition,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "CreateFile", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

type updateRenameInfo struct {
	_              uint32 // ReplaceIfExists stays false for every rename.
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func renameUpdateFile(handle windows.Handle, path string) error {
	name, err := windows.UTF16FromString(path)
	if err != nil {
		return err
	}
	offset := unsafe.Offsetof(updateRenameInfo{}.FileName)
	buffer := make([]byte, offset+uintptr(len(name))*2)
	info := (*updateRenameInfo)(unsafe.Pointer(&buffer[0]))
	info.FileNameLength = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[offset])), len(name)), name)
	return windows.SetFileInformationByHandle(handle, windows.FileRenameInfo, &buffer[0], uint32(len(buffer)))
}

func deleteUpdateFile(handle windows.Handle) error {
	deleteFile := byte(1)
	return windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &deleteFile, 1)
}

type updateFileMetadata struct {
	id   string
	size int64
}

func regularUpdateFileMetadata(handle windows.Handle) (updateFileMetadata, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return updateFileMetadata{}, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return updateFileMetadata{}, errors.New("expected an ordinary file")
	}
	return updateFileMetadata{
		id:   fmt.Sprintf("%08x%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow),
		size: int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow),
	}, nil
}

func updateFileDigest(file *os.File, size int64) ([sha256.Size]byte, error) {
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, size))
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if n != size {
		return [sha256.Size]byte{}, io.ErrUnexpectedEOF
	}
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// swap runs under the install mutex and retains the previous executable for
// rollback until the verified replacement is published.
func swap(exe string, current, staged windows.Handle, owner string, publish func(windows.Handle, string) error) error {
	var random [16]byte
	rand.Read(random[:])
	backup := fmt.Sprintf("%s.old-%x", exe, random)
	marker, err := openUpdateFile(backup+backupOwnerSuffix, windows.GENERIC_WRITE|windows.DELETE, windows.CREATE_NEW)
	if err != nil {
		return fmt.Errorf("creating the backup ownership marker: %w", err)
	}
	defer marker.Close()
	recorded := false
	defer func() {
		if !recorded {
			_ = deleteUpdateFile(windows.Handle(marker.Fd()))
		}
	}()

	if err := renameUpdateFile(current, backup); err != nil {
		return fmt.Errorf("saving the previous executable: %w", err)
	}
	if err := publish(staged, exe); err != nil {
		if rollbackErr := renameUpdateFile(current, exe); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("rollback failed; the previous executable is at %s: %w", backup, rollbackErr))
		}
		return fmt.Errorf("installing the new executable: %w", err)
	}
	// A failed marker write leaves the backup available for manual recovery.
	// A valid marker is written only once rollback is no longer needed.
	_, err = marker.WriteString(owner)
	recorded = err == nil
	return nil
}

var (
	backupSuffix = regexp.MustCompile(`^[0-9a-f]{32}$`)
	backupOwner  = regexp.MustCompile(`^[0-9a-f]{24} (0|[1-9][0-9]{0,18}) [0-9a-f]{64}$`)
)

// Cleanup removes recorded backups from completed updates when their
// executables are no longer running.
func Cleanup() {
	exe, managed, err := executable()
	if err != nil || managed != "" {
		return
	}
	dir, err := openInstallDir(filepath.Dir(exe))
	if err != nil {
		return
	}
	defer dir.Close()
	entries, err := dir.Open(".")
	if err != nil {
		return
	}
	defer entries.Close()
	name := filepath.Base(exe)
	prefix := strings.ToLower(name) + ".old-"
	var backups []string
	for {
		batch, err := entries.ReadDir(64)
		for _, entry := range batch {
			backup, isMarker := strings.CutSuffix(entry.Name(), backupOwnerSuffix)
			suffix, matchesExe := strings.CutPrefix(strings.ToLower(backup), prefix)
			if isMarker && matchesExe && entry.Type().IsRegular() && backupSuffix.MatchString(suffix) {
				backups = append(backups, backup)
			}
		}
		if err != nil {
			break
		}
	}
	if len(backups) == 0 {
		return
	}
	if info, err := dir.Lstat(name); err != nil || !info.Mode().IsRegular() {
		return
	}
	for _, backup := range backups {
		cleanupBackup(filepath.Join(dir.path, backup))
	}
}

func cleanupBackup(path string) {
	// An active installer holds its marker without sharing DELETE access.
	marker, err := openUpdateFile(path+backupOwnerSuffix, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING)
	if err != nil {
		return
	}
	defer marker.Close()
	markerHandle := windows.Handle(marker.Fd())
	markerInfo, err := regularUpdateFileMetadata(markerHandle)
	if err != nil || markerInfo.size > backupOwnerMaxSize {
		return
	}
	owner, err := io.ReadAll(io.LimitReader(marker, backupOwnerMaxSize+1))
	if err != nil || !backupOwner.Match(owner) {
		return
	}
	wantID, sizeAndDigest, _ := strings.Cut(string(owner), " ")
	wantSize, wantDigest, _ := strings.Cut(sizeAndDigest, " ")

	backup, err := openUpdateFile(path, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING)
	if err != nil {
		return
	}
	defer backup.Close()
	handle := windows.Handle(backup.Fd())
	metadata, err := regularUpdateFileMetadata(handle)
	if err != nil || metadata.id != wantID || strconv.FormatInt(metadata.size, 10) != wantSize {
		return
	}
	digest, err := updateFileDigest(backup, metadata.size)
	if err != nil || fmt.Sprintf("%x", digest) != wantDigest {
		return
	}
	if err := deleteUpdateFile(handle); err == nil {
		_ = deleteUpdateFile(markerHandle)
	}
}

type installDir struct {
	*os.Root
	path string
}

// os.OpenRoot holds a Windows directory handle without FILE_SHARE_DELETE.
// Resolve the path of that handle for CreateFile and handle-based renames.
func openInstallDir(path string) (*installDir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	defer dir.Close()
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(dir.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("resolving the install directory %s: %w", path, err)
	}
	if n >= uint32(len(buf)) {
		root.Close()
		return nil, fmt.Errorf("the install directory path is too long: %s", path)
	}
	final := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(filepath.Clean(dosPath(path)), filepath.Clean(dosPath(final))) {
		root.Close()
		return nil, fmt.Errorf("the install directory %s moved or became a link", path)
	}
	return &installDir{Root: root, path: final}, nil
}

func dosPath(path string) string {
	if strings.HasPrefix(path, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(path, `\\?\UNC\`)
	}
	return strings.TrimPrefix(path, `\\?\`)
}

// lockInstall also excludes the PowerShell installer's swap and rollback.
func lockInstall(waitMillis uint32) (func(), error) {
	sid, err := winsec.CurrentUserSID()
	if err != nil {
		return nil, fmt.Errorf("reading the current Windows user's SID: %w", err)
	}
	name, err := windows.UTF16PtrFromString(`Global\Bruny.WindowsCli.Install.` + sid)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutexEx(nil, name, 0, windows.SYNCHRONIZE|windows.MUTEX_MODIFY_STATE)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, fmt.Errorf("opening the bruny update lock: %w", err)
	}
	// Windows mutex ownership belongs to the calling OS thread.
	runtime.LockOSThread()
	status, err := windows.WaitForSingleObject(h, waitMillis)
	if err == nil && (status == windows.WAIT_OBJECT_0 || status == windows.WAIT_ABANDONED) {
		return func() {
			_ = windows.ReleaseMutex(h)
			_ = windows.CloseHandle(h)
			runtime.UnlockOSThread()
		}, nil
	}
	_ = windows.CloseHandle(h)
	runtime.UnlockOSThread()
	if err != nil {
		return nil, fmt.Errorf("acquiring the bruny update lock: %w", err)
	}
	return nil, errors.New("another bruny installation or update is running; try again")
}
