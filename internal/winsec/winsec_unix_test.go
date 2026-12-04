//go:build unix

package winsec

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "cfg")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func isUnsafe(err error) bool {
	var ue *UnsafeError
	return errors.As(err, &ue)
}

// Regression (re-review #1, POSIX): the folder is anchored by an open
// descriptor. After it is checked, moving it away and planting another
// folder at the same path must not redirect reads or writes.
func TestSafeDirPOSIXAnchorsDescriptor(t *testing.T) {
	dir := privateDir(t)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	moved := dir + "-moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := d.ReadPrivateFile("config.json")
	if err != nil || string(b) != "original" {
		t.Fatalf("read %q, %v; want the original folder's file", b, err)
	}
	if err := d.CheckExisting("config.json"); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomic("config.json", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(moved, "config.json")); string(b) != "new" {
		t.Fatalf("write did not land in the anchored folder: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "config.json")); string(b) != "planted" {
		t.Fatalf("write followed the path to the planted folder: %q", b)
	}
	fi, err := os.Stat(filepath.Join(moved, "config.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("written file mode %v, %v", fi.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(moved, ".config.json.tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestSafeDirPOSIXRefusals(t *testing.T) {
	t.Run("missing folder", func(t *testing.T) {
		_, err := OpenSafeDir(filepath.Join(t.TempDir(), "nope"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("symlinked folder", func(t *testing.T) {
		real := privateDir(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSafeDir(link); !isUnsafe(err) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not a folder", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSafeDir(f); err == nil {
			t.Fatal("a file opened as a folder")
		}
	})
	t.Run("group-writable folder", func(t *testing.T) {
		dir := privateDir(t)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSafeDir(dir); !isUnsafe(err) {
			t.Fatalf("got %v", err)
		}
	})

	dir := privateDir(t)
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	t.Run("symlinked file", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.WriteFile(target, []byte(`{"api_key":"x"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "link.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadPrivateFile("link.json"); !isUnsafe(err) {
			t.Fatalf("read: %v", err)
		}
		if err := d.CheckExisting("link.json"); !isUnsafe(err) {
			t.Fatalf("check: %v", err)
		}
	})
	t.Run("other-writable file", func(t *testing.T) {
		p := filepath.Join(dir, "open.json")
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o602); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadPrivateFile("open.json"); !isUnsafe(err) {
			t.Fatalf("read: %v", err)
		}
		if err := d.CheckExisting("open.json"); !isUnsafe(err) {
			t.Fatalf("check: %v", err)
		}
	})
	t.Run("fifo does not hang", func(t *testing.T) {
		if err := unix.Mkfifo(filepath.Join(dir, "fifo.json"), 0o600); err != nil {
			t.Skip("mkfifo:", err)
		}
		if _, err := d.ReadPrivateFile("fifo.json"); !isUnsafe(err) {
			t.Fatalf("read: %v", err)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		if _, err := d.ReadPrivateFile("absent.json"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read: %v", err)
		}
		if err := d.CheckExisting("absent.json"); err != nil {
			t.Fatalf("check: %v", err)
		}
	})
	t.Run("bad names", func(t *testing.T) {
		for _, n := range []string{"", ".", "..", "../x", "a/b"} {
			if _, err := d.ReadPrivateFile(n); err == nil {
				t.Errorf("read %q accepted", n)
			}
			if err := d.WriteFileAtomic(n, nil); err == nil {
				t.Errorf("write %q accepted", n)
			}
		}
	})
}

// Ownership: the rule itself, independent of who runs the test.
func TestCheckStatOwner(t *testing.T) {
	const me = 1000
	file := func(uid uint32, perm uint32) *unix.Stat_t {
		st := &unix.Stat_t{Uid: uid}
		st.Mode = asMode(st.Mode, unix.S_IFREG|perm)
		return st
	}
	dir := func(uid uint32, perm uint32) *unix.Stat_t {
		st := &unix.Stat_t{Uid: uid}
		st.Mode = asMode(st.Mode, unix.S_IFDIR|perm)
		return st
	}
	cases := []struct {
		name string
		st   *unix.Stat_t
		dir  bool
		ok   bool
	}{
		{"own file", file(me, 0o600), false, true},
		{"root file", file(0, 0o600), false, true},
		{"other user's file", file(4242, 0o600), false, false},
		{"own group-writable file", file(me, 0o620), false, false},
		{"own dir", dir(me, 0o700), true, true},
		{"root dir", dir(0, 0o755), true, true},
		{"other user's dir", dir(4242, 0o700), true, false},
		{"own world-writable dir", dir(me, 0o777), true, false},
		{"dir where file expected", dir(me, 0o700), false, false},
		{"file where dir expected", file(me, 0o600), true, false},
	}
	for _, c := range cases {
		err := checkStat(c.st, "/x", c.dir, me)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// When the tests run as root they can also prove the check on real files
// owned by another user.
func TestSafeDirPOSIXForeignOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	dir := privateDir(t)
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadPrivateFile("config.json"); !isUnsafe(err) || !strings.Contains(err.Error(), "4242") {
		t.Fatalf("read: %v", err)
	}
	if err := d.CheckExisting("config.json"); !isUnsafe(err) {
		t.Fatalf("check: %v", err)
	}
	d.Close()
	if err := os.Chown(dir, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSafeDir(dir); !isUnsafe(err) {
		t.Fatalf("open: %v", err)
	}
}

// Regression (re-review #5, POSIX): a config over the limit is an error,
// not a silently truncated (and so empty, signed-out) file.
func TestReadPrivateFileTooLargePOSIX(t *testing.T) {
	dir := privateDir(t)
	big := bytes.Repeat([]byte(" "), MaxPrivateFileBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "big.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	exact := bytes.Repeat([]byte(" "), MaxPrivateFileBytes)
	if err := os.WriteFile(filepath.Join(dir, "exact.json"), exact, 0o600); err != nil {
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

// asMode converts to Stat_t.Mode's type (uint32 on Linux, uint16 on macOS).
func asMode[T ~uint16 | ~uint32](_ T, m uint32) T { return T(m) }

func TestWriteFileAtomicKeepACLUnix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.WriteFileAtomicKeepACL("config", []byte("a")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config")
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("new file mode %v", fi.Mode())
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomicKeepACL("config", []byte("b")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode not kept: %v", fi.Mode())
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomicKeepACL("config", []byte("c")); err == nil {
		t.Fatal("replaced a world-writable file")
	}
	if ok, err := d.Exists("config"); !ok || err != nil {
		t.Fatalf("Exists: %v %v", ok, err)
	}
	if err := CheckPrivate(p); err == nil {
		t.Fatal("CheckPrivate accepted 0666")
	}
	_ = os.Chmod(p, 0o600)
	if err := CheckPrivate(p); err != nil {
		t.Fatal(err)
	}
}

// Regression (review #2, POSIX): a group- or world-readable key is made
// 0600 with fchmod on the descriptor it is read from.
func TestReadKeyFileRepairsModeUnix(t *testing.T) {
	d, dir := openTestDir(t)
	key := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	b, repaired, err := d.ReadKeyFile("id_ed25519")
	if err != nil || !repaired || string(b) != "secret" {
		t.Fatalf("ReadKeyFile = %q, %v, %v", b, repaired, err)
	}
	if fi, err := os.Stat(key); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", fi.Mode(), err)
	}
	if _, repaired, err := d.ReadKeyFile("id_ed25519"); err != nil || repaired {
		t.Fatalf("second read: %v %v", repaired, err)
	}
	if err := os.Chmod(key, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.ReadKeyFile("id_ed25519"); err == nil {
		t.Fatal("read a world-writable key")
	}
}
