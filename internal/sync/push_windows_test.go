package sync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

func TestPlanWindowsSchedulesDirectoryMetadata(t *testing.T) {
	stamp := time.Unix(1740000000, 0)
	local := Entry{Rel: "private", Kind: KindDir, Mode: 0755, MTime: stamp}
	remote := local
	remote.Mode = 0700
	child := Entry{Rel: "private/child.txt", Kind: KindFile, Mode: 0644, MTime: stamp, Size: 3}
	oldChild := child
	oldChild.Size = 1
	oldChild.Mode = 0750
	updatedChild := child
	updatedChild.Mode = oldChild.Mode
	staleParent := remote
	staleParent.MTime = stamp.Add(-time.Hour)

	for _, tc := range []struct {
		name        string
		src, dst    []Entry
		wantCopy    []Entry
		wantRestore []Entry
	}{
		{"child update", []Entry{local, child}, []Entry{remote, oldChild}, []Entry{local, updatedChild}, nil},
		{"child deletion", []Entry{local}, []Entry{remote, oldChild}, nil, []Entry{local}},
		{"metadata repair", []Entry{local}, []Entry{staleParent}, []Entry{local}, nil},
		{"new directory", []Entry{local}, nil, []Entry{local}, nil},
		{"file replaced by directory", []Entry{local}, []Entry{{Rel: local.Rel, Kind: KindFile, Mode: 0600}}, []Entry{local}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := makePlan(&Listing{Entries: tc.src}, &Listing{Entries: tc.dst}, nil, func(s string) string { return s }, time.Second, true, true)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p.copy, tc.wantCopy) || !slices.Equal(p.restore, tc.wantRestore) {
				t.Fatalf("copy = %+v, want %+v; restore = %+v, want %+v", p.copy, tc.wantCopy, p.restore, tc.wantRestore)
			}
		})
	}
}

func TestPushWindowsRejectsJunctionBeforeListing(t *testing.T) {
	target := t.TempDir()
	junction := filepath.Join(t.TempDir(), "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Skipf("cannot create junction: %v (%s)", err, out)
	}
	for _, rel := range []string{"empty", "directory-only/child"} {
		if err := os.MkdirAll(localPath(target, rel), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{"empty", "directory-only"} {
		t.Run(rel, func(t *testing.T) {
			var calls atomic.Int32
			dialer, vm := destinationTestMachine(t, func(script string, _ []byte) fakebruny.ExecResult {
				calls.Add(1)
				if strings.Contains(script, "exec find") {
					return fakebruny.ExecResult{Stdout: []byte(magic + "D\x00f\t3\t1740000000\t644\x00./keep.txt\x00\x00")}
				}
				return fakebruny.ExecResult{Exit: 1}
			})
			source := localPath(junction, rel) + string(filepath.Separator)
			err := Run(t.Context(), dialer, vm, true, source, "~/destination", Options{Delete: true})
			if n := calls.Load(); n != 0 {
				t.Errorf("push contacted the remote %d times before rejecting the source", n)
			}
			if err == nil || !strings.Contains(err.Error(), "junction or mount point") {
				t.Fatalf("push under a junction: %v", err)
			}
		})
	}
}

func TestPushWindowsAllowsNamedLeafLink(t *testing.T) {
	local := t.TempDir()
	name := filepath.Join(local, "link")
	if err := os.Symlink("target", name); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			t.Skipf("cannot create symlinks here: %v", err)
		}
		t.Fatal(err)
	}
	dialer, vm := destinationTestMachine(t, func(string, []byte) fakebruny.ExecResult {
		return fakebruny.ExecResult{Stdout: []byte(magic + "N\x00")}
	})
	var out bytes.Buffer
	if err := Run(t.Context(), dialer, vm, true, name, "~/destination", Options{DryRun: true, Machine: "box", Out: &out}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "copy   link\nWould copy 1 file (0 B) to box:~/destination and delete 0 paths; 0 paths already match.\n" {
		t.Errorf("named symbolic link plan = %q", got)
	}
}

func TestPushWindowsDirectoryMetadata(t *testing.T) {
	s, dest := pushTestSession(t)
	stamp := time.Unix(1740000000, 0)
	rels := []string{"existing/new", "existing"}
	for _, rel := range rels {
		dir := localPath(s.local, rel)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(localPath(dest, "existing"), 0755); err != nil {
		t.Fatal(err)
	}
	dialer, vm := destinationTestMachine(t, func(script string, stdin []byte) fakebruny.ExecResult {
		var out bytes.Buffer
		if strings.Contains(script, "exec find") {
			// Report a snapshot from before the existing directory's mode
			// changed to the fixture's current 0755.
			return fakebruny.ExecResult{Stdout: []byte(magic + "D\x00d\t0\t1739996400\t700\x00./existing\x00\x00")}
		}
		const prelude = `umask 022
chmod() { printf 'unexpected directory chmod: %s\n' "$*" >&2; return 1; }
mkdir() {
	[ "$#" -eq 4 ] && [ "$1" = -m ] && [ "$2" = 0755 ] && [ "$3" = -- ] ||
		{ printf 'missing explicit directory mode: %s\n' "$*" >&2; return 1; }
	command mkdir "$@"
}
`
		if err := s.run(t.Context(), prelude+script, bytes.NewReader(stdin), &out); err != nil {
			return fakebruny.ExecResult{Exit: 1, Stderr: []byte(err.Error())}
		}
		return fakebruny.ExecResult{Stdout: out.Bytes()}
	})
	var warn bytes.Buffer
	if err := Run(t.Context(), dialer, vm, true, s.local+"/", s.remote.String(), Options{Warn: &warn}); err != nil {
		t.Fatalf("push directory metadata: %v\n%s", err, &warn)
	}
	for _, rel := range rels {
		info, err := os.Stat(localPath(dest, rel))
		if err != nil || !info.IsDir() || !info.ModTime().Equal(stamp) {
			t.Errorf("destination %q: %v, %v, want directory mtime %v", rel, info, err, stamp)
		}
	}
	var modes bytes.Buffer
	script := "umask 022\ncd " + s.remote.Shell() + "\nstat -c %a -- existing existing/new\n"
	if err := s.run(t.Context(), script, nil, &modes); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(modes.String()); !slices.Equal(got, []string{"755", "755"}) {
		t.Errorf("existing and new directory modes = %v, want [755 755]", got)
	}
}

func TestPushWindowsCloudDirectory(t *testing.T) {
	s, dest := pushTestSession(t)
	s.opts.ChunkSize = s.opts.BigThreshold
	cloud := filepath.Join(s.local, "cloud")
	small := pushTestFile(t, s.local, "cloud/small.txt", "short")
	large := pushTestFile(t, s.local, "cloud/nested/big.txt", "over the chunk threshold")
	makeCloudDirectory(t, s.local, cloud)

	// Windows can hide cloud reparse tags by default for compatibility.
	setMode := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlSetThreadPlaceholderCompatibilityMode")
	if err := setMode.Find(); err != nil {
		t.Skipf("cannot expose Cloud Files tags: %v", err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const exposePlaceholders = 2 // PHCM_EXPOSE_PLACEHOLDERS
	previous, _, _ := setMode.Call(exposePlaceholders)
	if int8(previous) < 0 {
		t.Fatalf("exposing Cloud Files tags: status %d", int8(previous))
	}
	defer setMode.Call(uintptr(uint8(previous)))
	if tag, err := localReparseTag(cloud); tag&0xFFFF0FFF != 0x9000001A || err != nil {
		t.Fatalf("cloud folder did not receive a Cloud Files tag: %#x, %v", tag, err)
	}

	var warnings bytes.Buffer
	source, err := openPushSource(s.local)
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	s.pushSource = source
	list, err := source.list("", nil, &warnings)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 4 || list.Entries[0].Rel != "cloud" || list.Entries[0].Kind != KindDir ||
		!strings.Contains(warnings.String(), "cloud file placeholders") {
		t.Fatalf("cloud source listing = %+v, warnings = %q", list.Entries, warnings.String())
	}
	if err := s.push(t.Context(), list.Entries, nil); err != nil {
		t.Fatal(err)
	}
	checkPushedFile(t, dest, small, "short")
	checkPushedFile(t, dest, large, "over the chunk threshold")
}

func TestPushWindowsRejectsUnsupportedAncestor(t *testing.T) {
	for _, name := range []string{"junction", "symlink", "unknown tag"} {
		t.Run(name, func(t *testing.T) {
			s := session{local: t.TempDir()}
			target := t.TempDir()
			pushTestFile(t, target, "child.txt", "outside data")
			ancestor := filepath.Join(s.local, "parent")
			switch name {
			case "junction":
				if out, err := exec.Command("cmd", "/c", "mklink", "/J", ancestor, target).CombinedOutput(); err != nil {
					t.Skipf("cannot create junction: %v (%s)", err, out)
				}
			case "symlink":
				if err := os.Symlink(target, ancestor); err != nil {
					if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
						t.Skipf("cannot create symlinks here: %v", err)
					}
					t.Fatal(err)
				}
			case "unknown tag":
				if err := os.Mkdir(ancestor, 0755); err != nil {
					t.Fatal(err)
				}
				setUnknownDirectoryReparseTag(t, ancestor)
			}
			source, err := openPushSource(ancestor)
			if source != nil {
				source.close()
			}
			if err == nil || !strings.Contains(err.Error(), "parent folder") {
				t.Fatalf("opening child under %s: %v", name, err)
			}
		})
	}
}

func makeCloudDirectory(t *testing.T, root, dir string) {
	t.Helper()
	var registration struct {
		Size                          uint32
		ProviderName, ProviderVersion *uint16
		SyncRootIdentity              *byte
		SyncRootIdentityLength        uint32
		FileIdentity                  *byte
		FileIdentityLength            uint32
		ProviderID                    windows.GUID
	}
	var policies struct {
		Size, Hydration, Population, InSync, HardLink, PlaceholderManagement uint32
	}
	registration.Size = uint32(unsafe.Sizeof(registration))
	registration.ProviderName, _ = windows.UTF16PtrFromString("Bruny tests")
	registration.ProviderVersion, _ = windows.UTF16PtrFromString("1")
	policies.Size = uint32(unsafe.Sizeof(policies))
	policies.Hydration = 2             // CF_HYDRATION_POLICY_FULL
	policies.Population = 3            // CF_POPULATION_POLICY_ALWAYS_FULL
	policies.PlaceholderManagement = 2 // CF_PLACEHOLDER_MANAGEMENT_POLICY_CONVERT_TO_UNRESTRICTED
	dll := windows.NewLazySystemDLL("cldapi.dll")
	register := dll.NewProc("CfRegisterSyncRoot")
	unregister := dll.NewProc("CfUnregisterSyncRoot")
	convert := dll.NewProc("CfConvertToPlaceholder")
	for _, proc := range []*windows.LazyProc{register, unregister, convert} {
		if err := proc.Find(); err != nil {
			t.Skipf("Cloud Files API unavailable: %v", err)
		}
	}
	p, err := localMetadataPath(root)
	if err != nil {
		t.Fatal(err)
	}
	hr, _, _ := register.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&registration)), uintptr(unsafe.Pointer(&policies)), 0)
	switch uint32(hr) {
	case 0:
	case 0x80070032, 0x8007017b: // ERROR_NOT_SUPPORTED, ERROR_CLOUD_FILE_NOT_SUPPORTED
		t.Skipf("Cloud Files API is unavailable on the test volume (HRESULT %#x)", uint32(hr))
	default:
		t.Fatalf("CfRegisterSyncRoot: HRESULT %#x", uint32(hr))
	}
	t.Cleanup(func() {
		if hr, _, _ := unregister.Call(uintptr(unsafe.Pointer(p))); hr != 0 {
			t.Errorf("CfUnregisterSyncRoot: HRESULT %#x", uint32(hr))
		}
	})

	pDir, err := localMetadataPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(pDir, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	identity := byte(1)
	if hr, _, _ := convert.Call(uintptr(h), uintptr(unsafe.Pointer(&identity)), 1, 0, 0, 0); hr != 0 {
		t.Fatalf("CfConvertToPlaceholder: HRESULT %#x", uint32(hr))
	}
}

func setUnknownDirectoryReparseTag(t *testing.T, dir string) {
	t.Helper()
	p, err := localMetadataPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// REPARSE_GUID_DATA_BUFFER with a private tag, GUID and a single data byte.
	var buffer [25]byte
	binary.LittleEndian.PutUint32(buffer[:], 0x0042)
	binary.LittleEndian.PutUint16(buffer[4:], 1)
	copy(buffer[8:24], "Bruny test tag!!")
	var count uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buffer[0], uint32(len(buffer)), nil, 0, &count, nil); err != nil {
		if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			t.Skipf("reparse points unsupported on the test volume: %v", err)
		}
		t.Fatal(err)
	}
}
