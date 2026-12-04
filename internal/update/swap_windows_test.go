package update

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestStageHandleProtectsVerifiedBytesThroughPublish(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, ".bruny-update-test.exe")
	exe := filepath.Join(dir, "bruny.exe")
	replacement := []byte("replacement executable")
	f := writeStage(t, stage, replacement)
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(f, 0, int64(len(replacement)))); err != nil {
		t.Fatal(err)
	}
	if got, want := [sha256.Size]byte(hash.Sum(nil)), sha256.Sum256(replacement); got != want {
		t.Fatalf("staged SHA-256 = %x, want %x", got, want)
	}

	name, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		t.Fatal(err)
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	for _, access := range []uint32{windows.GENERIC_WRITE, windows.DELETE} {
		h, err := windows.CreateFile(name, access, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			windows.CloseHandle(h)
			t.Fatalf("opened protected staging file with access %#x", access)
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Errorf("open with access %#x: got %v, want a sharing violation", access, err)
		}
	}
	if err := os.Remove(stage); err == nil {
		t.Fatal("deleted protected staging file by path")
	}
	if err := os.Rename(stage, filepath.Join(dir, "moved.exe")); err == nil {
		t.Fatal("renamed protected staging file by path")
	}
	occupied := []byte("existing destination")
	if err := os.WriteFile(exe, occupied, 0600); err != nil {
		t.Fatal(err)
	}
	if err := renameUpdateFile(windows.Handle(f.Fd()), exe); !errors.Is(err, os.ErrExist) {
		t.Fatalf("publishing at an occupied path: got %v, want a file-exists error", err)
	}
	assertFileBytes(t, exe, occupied)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := renameUpdateFile(windows.Handle(f.Fd()), exe); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	assertFileBytes(t, exe, replacement)
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staging path after publication: %v", err)
	}
}

func TestSwapRestoresOriginalOnFinalMoveFailure(t *testing.T) {
	for _, competing := range []bool{false, true} {
		name := "restored original"
		if competing {
			name = "preserved original backup and competing executable"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			original := []byte("original executable")
			other := []byte("competing executable")
			exe := installBruny(t, dir, original)
			owner := testBackupOwner(t, exe, original)
			current, err := openUpdateFile(exe, windows.GENERIC_READ|windows.DELETE, windows.OPEN_EXISTING)
			if err != nil {
				t.Fatal(err)
			}
			defer current.Close()
			currentHandle := windows.Handle(current.Fd())
			tmp := filepath.Join(dir, ".bruny-update-test.exe")
			staged := writeStage(t, tmp, []byte("replacement executable"))
			injectedErr := errors.New("final move failed")
			var backup string
			err = swap(exe, currentHandle, windows.Handle(staged.Fd()), owner, func(handle windows.Handle, to string) error {
				if to != exe {
					t.Fatalf("publish target = %s, want %s", to, exe)
				}
				if _, err := os.Stat(exe); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("original path should be vacant before publication: %v", err)
				}
				backup = onlyUpdateBackup(t, exe)
				if competing {
					if err := os.WriteFile(exe, other, 0600); err != nil {
						t.Fatal(err)
					}
					return renameUpdateFile(handle, to)
				}
				return injectedErr
			})
			if err := current.Close(); err != nil {
				t.Fatal(err)
			}
			if competing {
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("swap error = %v, want a file-exists error", err)
				}
				if !strings.Contains(err.Error(), "rollback failed") {
					t.Errorf("missing rollback error: %v", err)
				}
				assertFileBytes(t, exe, other)
				assertFileBytes(t, backup, original)
				if _, err := os.Stat(backup + backupOwnerSuffix); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("rollback backup marker: %v", err)
				}
				return
			}
			if !errors.Is(err, injectedErr) {
				t.Fatalf("swap error = %v, want %v", err, injectedErr)
			}
			assertFileBytes(t, exe, original)
			if leftovers, err := filepath.Glob(exe + ".old*"); err != nil || len(leftovers) != 0 {
				t.Errorf("backup after rollback = %v, err = %v", leftovers, err)
			}
		})
	}
}

func TestCleanupBackupKeepsDifferentFileWithIdenticalBytes(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "bruny.exe.old-"+strings.Repeat("a", 32))
	previous := []byte("previous executable")
	if err := os.WriteFile(backup, previous, 0600); err != nil {
		t.Fatal(err)
	}
	owner := testBackupOwner(t, backup, previous)
	marker := backup + backupOwnerSuffix
	if err := os.WriteFile(marker, []byte(owner), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, filepath.Join(dir, "original-backup")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, previous, 0600); err != nil {
		t.Fatal(err)
	}
	cleanupBackup(backup)
	assertFileBytes(t, backup, previous)
	assertFileBytes(t, marker, []byte(owner))
}

func TestCleanupBackupKeepsInPlaceChangeOfSameSize(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "bruny.exe.old-"+strings.Repeat("a", 32))
	previous := []byte("previous executable")
	changed := []byte("modified executable")
	if err := os.WriteFile(backup, previous, 0600); err != nil {
		t.Fatal(err)
	}
	owner := testBackupOwner(t, backup, previous)
	marker := backup + backupOwnerSuffix
	if err := os.WriteFile(marker, []byte(owner), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Fields(testBackupOwner(t, backup, changed))[:2], strings.Fields(owner)[:2]; got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("changed backup identity and size = %v, want %v", got, want)
	}
	cleanupBackup(backup)
	assertFileBytes(t, backup, changed)
	assertFileBytes(t, marker, []byte(owner))
}

func TestCleanupBackupKeepsInvalidOrOldOwnerMarkers(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "bruny.exe.old-"+strings.Repeat("a", 32))
	previous := []byte("previous executable")
	if err := os.WriteFile(backup, previous, 0600); err != nil {
		t.Fatal(err)
	}
	owner := testBackupOwner(t, backup, previous)
	parts := strings.Fields(owner)
	marker := backup + backupOwnerSuffix
	for _, tc := range []struct{ name, record string }{
		{"old file ID only", parts[0]},
		{"wrong size", fmt.Sprintf("%s %d %s", parts[0], len(previous)+1, parts[2])},
		{"noncanonical size", parts[0] + " 0" + parts[1] + " " + parts[2]},
		{"uppercase digest", parts[0] + " " + parts[1] + " " + strings.ToUpper(parts[2])},
		{"trailing newline", owner + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(marker, []byte(tc.record), 0600); err != nil {
				t.Fatal(err)
			}
			cleanupBackup(backup)
			assertFileBytes(t, backup, previous)
			assertFileBytes(t, marker, []byte(tc.record))
		})
	}
}

func TestCleanupBackupSkipsOpenOwnerMarker(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "bruny.exe.old-"+strings.Repeat("a", 32))
	previous := []byte("previous executable")
	if err := os.WriteFile(backup, previous, 0600); err != nil {
		t.Fatal(err)
	}
	marker := writeStage(t, backup+backupOwnerSuffix, []byte(testBackupOwner(t, backup, previous)))
	cleanupBackup(backup)
	assertFileBytes(t, backup, previous)
	if err := marker.Close(); err != nil {
		t.Fatal(err)
	}
	cleanupBackup(backup)
	for _, path := range []string{backup, marker.Name()} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("owned file survived cleanup %s: %v", path, err)
		}
	}
}

func writeStage(t *testing.T, path string, data []byte) *os.File {
	t.Helper()
	f, err := openUpdateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, windows.CREATE_NEW)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	return f
}

func onlyUpdateBackup(t *testing.T, exe string) string {
	t.Helper()
	matches, err := filepath.Glob(exe + ".old-*")
	if err != nil {
		t.Fatal(err)
	}
	var backups []string
	for _, match := range matches {
		if backupSuffix.MatchString(strings.TrimPrefix(match, exe+".old-")) {
			backups = append(backups, match)
		}
	}
	if len(backups) != 1 {
		t.Fatalf("expected one Bruny backup, got %v", backups)
	}
	return backups[0]
}

func assertOwnedUpdateBackup(t *testing.T, exe string, want []byte) string {
	t.Helper()
	backup := onlyUpdateBackup(t, exe)
	assertFileBytes(t, backup, want)
	assertFileBytes(t, backup+backupOwnerSuffix, []byte(testBackupOwner(t, backup, want)))
	return backup
}

func testBackupOwner(t *testing.T, path string, data []byte) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("%08x%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	return fmt.Sprintf("%s %d %x", id, len(data), sha256.Sum256(data))
}
