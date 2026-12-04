//go:build windows

package winsec

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func wantPrivate(t *testing.T, path string, dir bool) {
	t.Helper()
	user, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	wantPrivateWithOwner(t, path, dir, user, user)
}

func wantPrivateWithOwner(t *testing.T, path string, dir bool, user, owner string) {
	t.Helper()
	sec, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Owner != owner {
		t.Errorf("owner = %s, want %s", sec.Owner, owner)
	}
	if !sec.Protected {
		t.Error("DACL is not protected; inherited entries could apply")
	}
	var got []string
	for _, a := range sec.ACEs {
		if a.Type != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("unexpected ACE type %d for %s", a.Type, a.SID)
		}
		if a.Flags&windows.INHERITED_ACE != 0 {
			t.Errorf("ACE for %s is inherited", a.SID)
		}
		if a.Mask != fileAllAccess {
			t.Errorf("ACE for %s has mask %#x, want %#x", a.SID, a.Mask, fileAllAccess)
		}
		if dir && a.Flags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) == 0 {
			t.Errorf("directory ACE for %s does not propagate to children", a.SID)
		}
		got = append(got, a.SID)
	}
	want := []string{user, "S-1-5-18", "S-1-5-32-544"}
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("ACE SIDs = %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("ACE SIDs = %v, want %v", got, want)
		}
	}
}

func TestWriteFileAtomicPrivate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := WriteFileAtomic(p, []byte(`{"a":1}`), true); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, p, false)
	// Replacing keeps the private descriptor and the new content.
	if err := WriteFileAtomic(p, []byte(`{"a":2}`), true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != `{"a":2}` {
		t.Fatalf("content = %q", b)
	}
	wantPrivate(t, p, false)
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestMkdirPrivateAndRestrict(t *testing.T) {
	base := t.TempDir()
	d := filepath.Join(base, "nested", ".bruny")
	if err := MkdirPrivate(d); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, d, true)
	if err := MkdirPrivate(d); err != nil {
		t.Fatalf("second MkdirPrivate: %v", err)
	}
	// A plain file made later and then restricted.
	f := filepath.Join(base, "plain.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(f); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, f, false)
}

func TestReplaceFileRetriesWhileTargetIsOpen(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Hold dst open without FILE_SHARE_DELETE, like a scanner would, and
	// release it shortly after the first attempt fails.
	p, _ := windows.UTF16PtrFromString(dst)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		windows.SleepEx(120, false)
		windows.CloseHandle(h)
	}()
	if err := ReplaceFile(src, dst); err != nil {
		t.Fatalf("ReplaceFile: %v", err)
	}
	<-done
	b, _ := os.ReadFile(dst)
	if string(b) != "new" {
		t.Fatalf("dst = %q", b)
	}
}

func TestReplaceFileGivesUp(t *testing.T) {
	old := replaceRetryDelays
	replaceRetryDelays = replaceRetryDelays[:1]
	defer func() { replaceRetryDelays = old }()
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	src := filepath.Join(dir, "src")
	os.WriteFile(dst, []byte("old"), 0o644)
	os.WriteFile(src, []byte("new"), 0o644)
	p, _ := windows.UTF16PtrFromString(dst)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := ReplaceFile(src, dst); err == nil {
		t.Fatal("ReplaceFile succeeded while the target was locked")
	}
}

// Win32-OpenSSH refuses config files with permissive ACLs ("Bad owner or
// permissions"). A file written private by WriteFileAtomic must pass.
func TestOpenSSHAcceptsPrivateFile(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(sys, "OpenSSH", "ssh.exe")
	if _, err := os.Stat(ssh); err != nil {
		t.Skip("inbox OpenSSH client is not installed")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ssh_config")
	if err := WriteFileAtomic(cfg, []byte("Host wincli-test\n  User user\n  Port 2222\n"), true); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ssh, "-F", cfg, "-G", "wincli-test").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G rejected the private config: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "port 2222") {
		t.Fatalf("ssh did not read the config:\n%s", out)
	}
}

// Regression (re-review #2): only a plain ACCESS_ALLOWED entry can be judged;
// any other entry that may grant access (callback/conditional, object,
// unknown) must fail closed. Deny and inherit-only entries are harmless.
func TestCheckSecurityACETypes(t *testing.T) {
	u, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	base := "O:" + u + "D:P(A;;FA;;;" + u + ")(A;;FA;;;SY)(A;;FA;;;BA)"
	cases := []struct {
		name, sddl string
		safe       bool
	}{
		{"private", base, true},
		{"everyone read", base + "(A;;FR;;;WD)", true},
		{"everyone deny", base + "(D;;FA;;;WD)", true},
		{"inherit-only grant", base + "(A;OICIIO;FA;;;WD)", true},
		{"everyone write-data", base + "(A;;0x2;;;WD)", false},
		{"users generic write", base + "(A;;GW;;;BU)", false},
		{"everyone delete", base + "(A;;SD;;;WD)", false},
		{"everyone write-dac", base + "(A;;WD;;;WD)", false},
		{"conditional callback allow", base + "(XA;;FA;;;WD;(Member_of {SID(BA)}))", false},
		{"conditional allow for self", base + "(XA;;FR;;;" + u + ";(Member_of {SID(BA)}))", false},
		{"object allow", base + "(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)", false},
		{"conditional deny", base + "(XD;;FA;;;WD;(Member_of {SID(BA)}))", true},
		{"owner everyone", "O:WD" + base[len("O:"+u):], false},
		{"null dacl", "O:" + u + "D:NO_ACCESS_CONTROL", false},
	}
	for _, c := range cases {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: SDDL %q: %v", c.name, c.sddl, err)
		}
		err = checkDescriptor(sd, c.name)
		if c.safe && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.safe && err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func icacls(t *testing.T, args ...string) {
	t.Helper()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if out, err := exec.Command(exe, args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

// Regression (re-review #1): the config folder is opened without following
// junctions and held so it cannot be swapped; reads go through the checked
// handle.
func TestSafeDir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, ".bruny")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CheckExisting("config.json"); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if err := d.WriteFileAtomic("config.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.ReadPrivateFile("config.json"); err != nil || string(b) != "{}" {
		t.Fatalf("read: %q %v", b, err)
	}
	// While held, the folder cannot be renamed away and replaced.
	if err := os.Rename(dir, dir+".moved"); err == nil {
		t.Fatal("the held folder was renamed")
	}
	// A file others can change is refused by both read and replace checks.
	icacls(t, filepath.Join(dir, "config.json"), "/grant", "*S-1-1-0:M")
	if _, err := d.ReadPrivateFile("config.json"); err == nil {
		t.Fatal("read a file everyone can modify")
	}
	if err := d.CheckExisting("config.json"); err == nil {
		t.Fatal("accepted an existing destination everyone can modify")
	}
	for _, bad := range []string{"..", `a\b`, "c:x", ""} {
		if _, err := d.ReadPrivateFile(bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	d.Close()

	// A junction in place of the folder is refused, even to a private target.
	link := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := OpenSafeDir(link); err == nil || !strings.Contains(err.Error(), "junction") {
		t.Fatalf("junction accepted: %v", err)
	}
	if _, err := OpenSafeDir(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing folder: %v", err)
	}
}

// A symlinked config file is refused (skipped without symlink rights).
func TestSafeDirRefusesSymlinkedFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".bruny")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "real.json")
	if err := WriteFileAtomic(target, []byte("{}"), true); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "config.json")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ReadPrivateFile("config.json"); err == nil {
		t.Fatal("read through a symlink")
	}
	if err := d.CheckExisting("config.json"); err == nil {
		t.Fatal("accepted a symlink destination")
	}
}

// Regression (re-review #5, Windows): a file over the limit is an error,
// not silently truncated; a file exactly at the limit still reads.
func TestReadPrivateFileTooLarge(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".bruny")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "big.json"), make([]byte, MaxPrivateFileBytes+1), true); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "exact.json"), make([]byte, MaxPrivateFileBytes), true); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ReadPrivateFile("big.json"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("big: %v", err)
	}
	if b, err := d.ReadPrivateFile("exact.json"); err != nil || len(b) != MaxPrivateFileBytes {
		t.Fatalf("exact: %d bytes, %v", len(b), err)
	}
}

// WriteFileAtomicKeepACL keeps the replaced file's DACL: an explicit
// protected DACL with an extra read-only entry stays exactly as it was,
// and an inherited (unprotected) DACL stays inherited.
func TestWriteFileAtomicKeepACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// A new file is private.
	if err := d.WriteFileAtomicKeepACL("config", []byte("a\n")); err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, filepath.Join(dir, "config"), false)

	// Inherited from the folder: stays inherited.
	p := filepath.Join(dir, "inherited")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := Inspect(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomicKeepACL("inherited", []byte("y")); err != nil {
		t.Fatal(err)
	}
	after, err := Inspect(p)
	if err != nil {
		t.Fatal(err)
	}
	if after.Protected || len(after.ACEs) != len(before.ACEs) {
		t.Fatalf("inherited DACL changed: before %+v after %+v", before, after)
	}
	for _, a := range after.ACEs {
		if a.Flags&windows.INHERITED_ACE == 0 {
			t.Fatalf("ACE for %s is no longer inherited: %+v", a.SID, after)
		}
	}

	// Protected with an extra read-only entry for Users: kept as is.
	p = filepath.Join(dir, "custom")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, _ := CurrentUserSID()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user + ")(A;;FA;;;SY)(A;;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	before, _ = Inspect(p)
	if err := d.WriteFileAtomicKeepACL("custom", []byte("y")); err != nil {
		t.Fatal(err)
	}
	after, _ = Inspect(p)
	if !after.Protected || len(after.ACEs) != 3 {
		t.Fatalf("custom DACL not kept: %+v", after)
	}
	for i := range before.ACEs {
		if before.ACEs[i] != after.ACEs[i] {
			t.Fatalf("ACE %d changed: %+v -> %+v", i, before.ACEs[i], after.ACEs[i])
		}
	}
	if b, _ := os.ReadFile(p); string(b) != "y" {
		t.Fatalf("content %q", b)
	}
	if err := CheckPrivate(p); err == nil {
		t.Fatal("CheckPrivate accepted a file Users can read")
	}

	// A file others can change is refused, and left alone.
	icacls(t, p, "/grant", "*S-1-1-0:M")
	if err := d.WriteFileAtomicKeepACL("custom", []byte("z")); err == nil {
		t.Fatal("replaced a file everyone can modify")
	}
	if b, _ := os.ReadFile(p); string(b) != "y" {
		t.Fatalf("content changed to %q", b)
	}
	if ok, err := d.Exists("custom"); !ok || err != nil {
		t.Fatalf("Exists = %v, %v", ok, err)
	}
	if ok, err := d.Exists("nope"); ok || err != nil {
		t.Fatalf("Exists(missing) = %v, %v", ok, err)
	}
}

func TestCheckPrivate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	if err := WriteFileAtomic(p, []byte("k"), true); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(p); err != nil {
		t.Fatalf("private file refused: %v", err)
	}
	icacls(t, p, "/grant", "*S-1-5-32-545:R")
	if err := CheckPrivate(p); err == nil {
		t.Fatal("accepted a key Users can read")
	}
	if err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(p); err != nil {
		t.Fatalf("after Restrict: %v", err)
	}
	if err := CheckPrivate(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

// Regression (review #2): a key whose DACL is not protected (inherited
// entries apply) or grants others read access is repaired through the
// handle it is read from: afterwards its DACL is protected and private.
func TestReadKeyFileRepairsDACL(t *testing.T) {
	d, dir := openTestDir(t)
	key := filepath.Join(dir, "id_ed25519")
	// os.WriteFile gives the file only the folder's inherited entries.
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sec, err := Inspect(key)
	if err != nil || sec.Protected {
		t.Fatalf("setup: protected=%v %v", sec != nil && sec.Protected, err)
	}
	user, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	// An elevated process can create files owned by BUILTIN\Administrators.
	if sec.Owner != user && sec.Owner != "S-1-5-32-544" {
		t.Fatalf("setup: owner = %s, want %s or BUILTIN\\Administrators", sec.Owner, user)
	}
	if err := CheckPrivate(key); err == nil {
		t.Fatal("CheckPrivate accepted an unprotected (inherited) DACL")
	}
	b, repaired, err := d.ReadKeyFile("id_ed25519")
	if err != nil || !repaired || string(b) != "secret" {
		t.Fatalf("ReadKeyFile = %q, %v, %v", b, repaired, err)
	}
	wantPrivateWithOwner(t, key, false, user, sec.Owner)
	if err := CheckPrivate(key); err != nil {
		t.Fatal(err)
	}
	// Already private: nothing to repair.
	if _, repaired, err := d.ReadKeyFile("id_ed25519"); err != nil || repaired {
		t.Fatalf("second read: repaired=%v %v", repaired, err)
	}
	// Inheritance turned back on, plus a read grant for Users.
	icacls(t, key, "/inheritance:e")
	icacls(t, key, "/grant", "*S-1-5-32-545:R")
	if _, repaired, err := d.ReadKeyFile("id_ed25519"); err != nil || !repaired {
		t.Fatalf("after grant: repaired=%v %v", repaired, err)
	}
	wantPrivateWithOwner(t, key, false, user, sec.Owner)
	// A key others can change is refused, not repaired: its content cannot
	// be trusted.
	icacls(t, key, "/grant", "*S-1-1-0:M")
	if _, _, err := d.ReadKeyFile("id_ed25519"); err == nil {
		t.Fatal("read a key everyone can modify")
	}
	if _, _, err := d.ReadKeyFile("missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

// Regression (review #2 re-review): a key that is already private is read
// without asking for WRITE_DAC, so a read-only key whose access list the
// user may not change (owned by Administrators, say) still reads. Only a
// repair opens a second handle with WRITE_DAC. The hook refuses WRITE_DAC
// the way Windows does for such a file.
func TestReadKeyFileNeedsWriteDACOnlyToRepair(t *testing.T) {
	d, dir := openTestDir(t)
	if err := d.WriteFileAtomic("id_ed25519", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	var requests []uint32
	testOpenChild = func(name string, access uint32) error {
		requests = append(requests, access)
		if access&windows.WRITE_DAC != 0 {
			return windows.ERROR_ACCESS_DENIED
		}
		return nil
	}
	t.Cleanup(func() { testOpenChild = nil })

	b, repaired, err := d.ReadKeyFile("id_ed25519")
	if err != nil || repaired || string(b) != "secret" {
		t.Fatalf("private key without WRITE_DAC: %q %v %v", b, repaired, err)
	}
	if len(requests) != 1 || requests[0]&windows.WRITE_DAC != 0 {
		t.Fatalf("access requested: %#x", requests)
	}

	// A key that needs a repair, and WRITE_DAC is refused: an error, and
	// the key is not read.
	key := filepath.Join(dir, "id_ed25519")
	icacls(t, key, "/grant", "*S-1-5-32-545:R")
	requests = nil
	if b, _, err := d.ReadKeyFile("id_ed25519"); err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) || b != nil {
		t.Fatalf("repair without WRITE_DAC: %q %v", b, err)
	}
	if len(requests) != 2 || requests[1]&windows.WRITE_DAC == 0 {
		t.Fatalf("access requested: %#x", requests)
	}

	// WRITE_DAC allowed: repaired through the second handle.
	testOpenChild = func(string, uint32) error { return nil }
	b, repaired, err = d.ReadKeyFile("id_ed25519")
	if err != nil || !repaired || string(b) != "secret" {
		t.Fatalf("repair: %q %v %v", b, repaired, err)
	}
	wantPrivate(t, key, false)
}
