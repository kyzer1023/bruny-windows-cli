package sync

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestListLocalWindowsModes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is unavailable")
	}
	base := t.TempDir()
	repo := filepath.Join(base, "checkout")
	if err := os.MkdirAll(filepath.Join(repo, "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	writeLocalFixture(t, repo, "nested/[index name]", "marked executable in git")
	writeLocalFixture(t, repo, "shebang", "#!/bin/sh\r\n")
	writeLocalFixture(t, repo, "plain", "text")
	git("add", "--", "nested/[index name]", "shebang")
	git("update-index", "--chmod=+x", "--", "nested/[index name]")
	readonly := filepath.Join(repo, "shebang")
	if err := os.Chmod(readonly, 0444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonly, 0644) })

	m, err := newMatcher([]string{".git"}, "checkout", true, true)
	if err != nil {
		t.Fatal(err)
	}
	l, err := listLocal(base, "checkout", m, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{
		"checkout":                     0755,
		"checkout/nested":              0755,
		"checkout/nested/[index name]": 0755,
		"checkout/plain":               0644,
		"checkout/shebang":             0555,
	}
	if len(l.Entries) != len(want) {
		t.Fatalf("entries: %+v", l.Entries)
	}
	for _, e := range l.Entries {
		if e.Mode != want[e.Rel] || e.ReadOnly != (e.Rel == "checkout/shebang") {
			t.Errorf("wrong mode or read-only attribute: %+v", e)
		}
	}
	for _, tc := range []struct {
		base, name string
		push       bool
		mode       uint32
	}{
		{filepath.Join(repo, "nested"), "[index name]", true, 0755},
		{filepath.Join(repo, "nested"), "[INDEX NAME]", true, 0755},
		{filepath.Join(repo, "nested"), "[index name]", false, 0644},
		{repo, "shebang", false, 0444},
	} {
		l, err := listLocal(tc.base, tc.name, nil, nil, tc.push)
		if err != nil || len(l.Entries) != 1 || l.Entries[0].Mode != tc.mode {
			t.Errorf("listLocal(%q, %q, pushing=%t) = %+v, %v", tc.base, tc.name, tc.push, l, err)
		}
	}
}

func TestListLocalWindowsSymlinks(t *testing.T) {
	base := t.TempDir()
	relTarget := filepath.Join("nested", "target")
	absoluteTarget := filepath.Join(base, relTarget)
	if err := os.Mkdir(filepath.Dir(absoluteTarget), 0755); err != nil {
		t.Fatal(err)
	}
	writeLocalFixture(t, base, filepath.ToSlash(relTarget), "content")
	for _, link := range []struct{ name, target string }{{"relative", relTarget}, {"absolute", absoluteTarget}} {
		if err := os.Symlink(link.target, filepath.Join(base, link.name)); err != nil {
			if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
				t.Skipf("cannot create symlinks here: %v", err)
			}
			t.Fatal(err)
		}
	}
	var warn bytes.Buffer
	l, err := listLocal(base, "", nil, &warn, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 4 || l.Entries[0].Rel != "absolute" || l.Entries[0].Kind != KindOther || !strings.Contains(warn.String(), "absolute") {
		t.Fatalf("absolute link listing: %+v, warning: %s", l, &warn)
	}
	if e := l.Entries[3]; e.Rel != "relative" || e.Kind != KindLink || e.Target != "nested/target" {
		t.Fatalf("relative link listing: %+v", e)
	}
	l, err = listLocal(base, "absolute", nil, nil, false)
	if err != nil || l.Root != 'F' || len(l.Entries) != 1 || l.Entries[0].Kind != KindLink {
		t.Fatalf("pull destination listing: %+v, %v", l, err)
	}
}

func TestListLocalWindowsJunction(t *testing.T) {
	// Even with legacy Go symlink reporting, a junction must never be copied.
	t.Setenv("GODEBUG", "winsymlink=0")
	base, target := t.TempDir(), t.TempDir()
	writeLocalFixture(t, target, "outside", "must not appear")
	link := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	for _, push := range []bool{true, false} {
		var warn bytes.Buffer
		l, err := listLocal(base, "", nil, &warn, push)
		if err != nil {
			t.Fatal(err)
		}
		if len(l.Entries) != 1 || l.Entries[0].Rel != "junction" || l.Entries[0].Kind != KindOther || !strings.Contains(warn.String(), "junction or mount point") {
			t.Errorf("listing with pushing=%t: %+v, warning: %s", push, l, &warn)
		}
	}
	if _, err := listLocal(link, "", nil, nil, true); err == nil {
		t.Error("accepted a junction as the contents base")
	}
}

func TestListLocalWindowsUnpairedSurrogate(t *testing.T) {
	base := t.TempDir()
	name := syscall.UTF16ToString([]uint16{0xD800})
	dir := filepath.Join(base, name)
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Skipf("cannot create a filename with an unpaired surrogate: %v", err)
	}
	writeLocalFixture(t, dir, "child", "must not appear")
	var warn bytes.Buffer
	l, err := listLocal(base, "", nil, &warn, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 1 || l.Entries[0].Rel != name || l.Entries[0].Kind != KindOther || !strings.Contains(warn.String(), "surrogate") {
		t.Fatalf("entries: %+v, warning: %s", l.Entries, &warn)
	}
}

func TestVolumePolicyWindows(t *testing.T) {
	base := t.TempDir()
	sensitive, precision, err := volumePolicy(base)
	if err != nil || precision != time.Second && precision != 2*time.Second {
		t.Fatalf("volumePolicy(%q) = %t, %s, %v", base, sensitive, precision, err)
	}
	longBase := filepath.Join(base, strings.Repeat("a", 115), strings.Repeat("b", 115), strings.Repeat("c", 30))
	if err := os.MkdirAll(longBase, 0755); err != nil {
		t.Fatal(err)
	}
	tests := []string{filepath.Join(base, "missing", "child"), longBase}
	for _, dir := range tests {
		gotSensitive, gotPrecision, err := volumePolicy(dir)
		if err != nil || gotSensitive != sensitive || gotPrecision != precision {
			t.Errorf("volumePolicy(%q) = %t, %s, %v", dir, gotSensitive, gotPrecision, err)
		}
	}
	for _, format := range []string{"FAT", "FAT32", "exFAT"} {
		if got := windowsMTimeGranularity(format); got != 2*time.Second {
			t.Errorf("%s granularity: %s", format, got)
		}
	}
}

func TestVolumePolicyWindowsCaseSensitive(t *testing.T) {
	base := t.TempDir()
	p, err := windows.UTF16PtrFromString(base)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Skipf("opening the folder to enable case sensitivity: %v", err)
	}
	flags := uint32(windows.FILE_CS_FLAG_CASE_SENSITIVE_DIR)
	err = windows.SetFileInformationByHandle(h, windows.FileCaseSensitiveInfo, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
	windows.CloseHandle(h)
	if err != nil {
		t.Skipf("enabling case sensitivity: %v", err)
	}
	if sensitive, _, err := volumePolicy(base); err != nil || !sensitive {
		t.Fatalf("volumePolicy(%q) case sensitive = %t, %v", base, sensitive, err)
	}
}
