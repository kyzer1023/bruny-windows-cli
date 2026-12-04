package update

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPublisherForReplacement(t *testing.T) {
	installed := sha256.Sum256([]byte("installed publisher DER subject"))
	pinned := sha256.Sum256([]byte("configured publisher DER subject"))
	for _, tc := range []struct {
		name     string
		signed   bool
		pin      string
		release  bool
		want     [sha256.Size]byte
		required bool
		wantErr  string
	}{
		{name: "signed local build", signed: true, want: installed, required: true},
		{name: "signed release", signed: true, release: true, want: installed, required: true},
		{name: "unsigned local build", want: installed},
		{name: "unsigned release", release: true, wantErr: "no embedded Authenticode signature"},
		{name: "pin overrides installed signer", signed: true, pin: fmt.Sprintf("%X", pinned), want: pinned, required: true},
		{name: "pin without installed signer", pin: fmt.Sprintf("%x", pinned), want: pinned, required: true},
		{name: "non-hex pin", signed: true, pin: strings.Repeat("z", 64), wantErr: "64-character SHA-256 hex digest"},
		{name: "short pin", signed: true, pin: "abcd", wantErr: "64-character SHA-256 hex digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, required, err := publisherForReplacement(installed, tc.signed, tc.pin, tc.release)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("publisher policy error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want || required != tc.required {
				t.Fatalf("publisher policy = (%x, %v, %v), want (%x, %v, nil)", got, required, err, tc.want, tc.required)
			}
		})
	}
}

func TestVerifyReplacementAuthenticode(t *testing.T) {
	// x/sys ships this timestamped, publicly trusted executable for its own
	// WinVerifyTrust tests. The test never runs the fixture.
	module, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/sys").Output()
	if err != nil {
		t.Fatalf("locate x/sys Authenticode fixture: %v", err)
	}
	signed, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(module)), "windows", "testdata", "ev-signed-file.exe"))
	if err != nil {
		t.Fatal(err)
	}
	// SHA-256 over the fixture signer's DER SubjectName.RawData.
	const pin = "cd49f9647d6ad7170f73d6f4a866d7ad5edabb8bf3792578aa88e5a3338649c3"
	image, err := pe.NewFile(bytes.NewReader(signed))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(signed)
	tampered[image.Section(".text").Offset] ^= 1
	malformed := bytes.Clone(signed)
	security := image.OptionalHeader.(*pe.OptionalHeader32).DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
	// The WIN_CERTIFICATE's wCertificateType follows its length and revision.
	clear(malformed[security.VirtualAddress+6 : security.VirtualAddress+8])
	if err := image.Close(); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("publisher belongs to the open file", func(t *testing.T) {
		dir := t.TempDir()
		file := openAuthenticodeTestFile(t, filepath.Join(dir, "signed.exe"), signed, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE)
		hint := filepath.Join(dir, "unsigned.exe")
		if err := os.WriteFile(hint, unsigned, 0600); err != nil {
			t.Fatal(err)
		}
		process := windows.CurrentProcess()
		var duplicate windows.Handle
		if err := windows.DuplicateHandle(process, windows.Handle(file.Fd()), process, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Fatal(err)
		}
		withHint := os.NewFile(uintptr(duplicate), hint)
		defer withHint.Close()
		got, err := authenticodePublisher(withHint)
		if err != nil || fmt.Sprintf("%x", got) != pin {
			t.Fatalf("publisher of the open file = %x (%v), want %s", got, err, pin)
		}
	})

	previousPin, previousRequirement := expectedPublisherSHA256, requireUpdateSignature
	t.Cleanup(func() { expectedPublisherSHA256, requireUpdateSignature = previousPin, previousRequirement })
	for _, tc := range []struct {
		name     string
		current  []byte
		staged   []byte
		pin      string
		release  string
		wantErr  string
		unsigned bool
	}{
		{name: "matching installed publisher", current: signed, staged: signed},
		{name: "matching pinned publisher", current: unsigned, staged: signed, pin: pin},
		{name: "wrong publisher", current: signed, staged: signed, pin: strings.Repeat("0", 64), wantErr: "does not match the expected publisher"},
		{name: "unsigned replacement of signed executable", current: signed, staged: unsigned, wantErr: "downloaded executable", unsigned: true},
		{name: "unsigned replacement with pin", current: unsigned, staged: unsigned, pin: pin, wantErr: "downloaded executable", unsigned: true},
		{name: "unsigned local development executables", current: unsigned, staged: unsigned},
		{name: "unsigned installed release", current: unsigned, staged: signed, release: "true", wantErr: "installed executable", unsigned: true},
		{name: "tampered replacement", current: unsigned, staged: tampered, wantErr: "downloaded executable"},
		{name: "malformed embedded signature", current: unsigned, staged: malformed, wantErr: "downloaded executable"},
		{name: "tampered installed executable", current: tampered, staged: unsigned, wantErr: "installed executable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectedPublisherSHA256, requireUpdateSignature = tc.pin, tc.release
			dir := t.TempDir()
			current := openAuthenticodeTestFile(t, filepath.Join(dir, "current.exe"), tc.current, windows.GENERIC_READ|windows.DELETE)
			staged := openAuthenticodeTestFile(t, filepath.Join(dir, "staged.exe"), tc.staged, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE)
			if _, err := staged.Seek(0, io.SeekEnd); err != nil {
				t.Fatal(err)
			}
			err := verifyReplacement(current, staged)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errors.Is(err, errUnsignedExecutable) != tc.unsigned {
				t.Fatalf("replacement error = %v, want %q (unsigned: %v)", err, tc.wantErr, tc.unsigned)
			}
		})
	}
}

func openAuthenticodeTestFile(t *testing.T, path string, contents []byte, access uint32) *os.File {
	t.Helper()
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	path = `\\?\` + path
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(handle), path)
	t.Cleanup(func() { _ = file.Close() })
	return file
}
