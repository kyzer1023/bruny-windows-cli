//go:build windows || unix

package winsec

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestDir(t *testing.T) (*SafeDir, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".bruny")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	d, err := OpenSafeDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, dir
}

// Regression (review #3): Lock is exclusive across handles, so
// read-merge-replace updates cannot interleave.
func TestLockIsExclusive(t *testing.T) {
	d, dir := openTestDir(t)
	unlock, err := d.Lock()
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		// Another handle on the same lock file (as another process has).
		d2, err := OpenSafeDir(dir)
		if err != nil {
			t.Error(err)
			close(got)
			return
		}
		defer d2.Close()
		u2, err := d2.Lock()
		if err != nil {
			t.Error(err)
			close(got)
			return
		}
		close(got)
		u2()
	}()
	select {
	case <-got:
		t.Fatal("second Lock did not wait for the first")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("second Lock never got the lock")
	}
}

// Regression (review #3): N concurrent read-modify-write cycles under the
// lock lose nothing.
func TestLockSerializesUpdates(t *testing.T) {
	d, dir := openTestDir(t)
	if err := d.WriteFileAtomic("count", []byte{}); err != nil {
		t.Fatal(err)
	}
	const n = 12
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d2, err := OpenSafeDir(dir)
			if err != nil {
				t.Error(err)
				return
			}
			defer d2.Close()
			unlock, err := d2.Lock()
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			b, err := d2.ReadPrivateFile("count")
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(5 * time.Millisecond)
			if err := d2.WriteFileAtomic("count", append(b, 'x')); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	b, err := d.ReadPrivateFile("count")
	if err != nil || len(b) != n {
		t.Fatalf("count = %d (%v), want %d", len(b), err, n)
	}
}

// Regression (reviews #1, #7): CreateFileExclusive never replaces an
// existing file, even an empty one, and reports os.ErrExist.
func TestCreateFileExclusive(t *testing.T) {
	d, dir := openTestDir(t)
	if err := d.CreateFileExclusive("f", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateFileExclusive("f", []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second create: %v", err)
	}
	if b, err := d.ReadPrivateFile("f"); err != nil || string(b) != "first" {
		t.Fatalf("f = %q %v", b, err)
	}
	if err := d.CreateFileExclusive("empty", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateFileExclusive("empty", []byte("x")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("empty: %v", err)
	}
	if b, err := d.ReadPrivateFile("empty"); err != nil || len(b) != 0 {
		t.Fatalf("empty = %q %v", b, err)
	}
	// Racing creators: exactly one wins, and no temporary files remain.
	const n = 10
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := d.CreateFileExclusive("race", []byte{byte('a' + i)})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case !errors.Is(err, os.ErrExist):
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d winners", wins)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		switch e.Name() {
		case "f", "empty", "race":
		default:
			t.Errorf("left behind %s", e.Name())
		}
	}
	if err := d.CreateFileExclusive("../x", nil); err == nil {
		t.Error("path name accepted")
	}
}

// RemoveFile (used to roll back Apply) deletes a file; a missing one is
// fine, and path names are refused.
func TestRemoveFile(t *testing.T) {
	d, dir := openTestDir(t)
	if err := d.WriteFileAtomic("f", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveFile("f"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f")); !os.IsNotExist(err) {
		t.Fatalf("still there: %v", err)
	}
	if err := d.RemoveFile("f"); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	for _, bad := range []string{"", "..", "a/b"} {
		if err := d.RemoveFile(bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
}
