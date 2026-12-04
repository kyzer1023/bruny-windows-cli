package sync

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestListLocalEntries(t *testing.T) {
	base := t.TempDir()
	proj := filepath.Join(base, "project")
	if err := os.MkdirAll(filepath.Join(proj, "skip"), 0755); err != nil {
		t.Fatal(err)
	}
	writeLocalFixture(t, proj, "copy.txt", "abc")
	writeLocalFixture(t, proj, "copy.txt"+partSuffix, "ab")
	writeLocalFixture(t, proj, "skip/child", "excluded")
	mtime := time.Unix(1700000000, 0)
	if err := os.Chtimes(filepath.Join(proj, "copy.txt"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	m, err := newMatcher([]string{"skip"}, "project", runtime.GOOS == "windows", false)
	if err != nil {
		t.Fatal(err)
	}
	l, err := listLocal(base, "project", m, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if l.Root != 'D' || len(l.Entries) != 2 || l.Entries[0].Rel != "project" || l.Entries[0].Kind != KindDir {
		t.Fatalf("named directory listing: %+v", l)
	}
	e := l.Entries[1]
	if e.Rel != "project/copy.txt" || e.Kind != KindFile || e.Size != 3 || !e.MTime.Equal(mtime) {
		t.Fatalf("file entry: %+v", e)
	}
	if !reflect.DeepEqual(l.Parts, map[string]int64{"project/copy.txt" + partSuffix: 2}) {
		t.Fatalf("parts: %v", l.Parts)
	}
	for _, tc := range []struct {
		base, name string
		root       byte
		count      int
	}{
		{proj, "", 'D', 3},
		{proj, "copy.txt", 'F', 1},
		{proj, "missing", 'N', 0},
		{filepath.Join(proj, "missing"), "", 'N', 0},
		{filepath.Join(proj, "missing"), "child", 'N', 0},
	} {
		l, err := listLocal(tc.base, tc.name, nil, nil, false)
		if err != nil || l.Root != tc.root || len(l.Entries) != tc.count {
			t.Errorf("listLocal(%q, %q) = %+v, %v", tc.base, tc.name, l, err)
		}
	}
	if _, err := listLocal(filepath.Join(proj, "copy.txt"), "", nil, nil, false); err == nil {
		t.Error("accepted a file as the contents base")
	}
}

func writeLocalFixture(t *testing.T, base, rel, content string) {
	t.Helper()
	if err := os.WriteFile(localPath(base, rel), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}
