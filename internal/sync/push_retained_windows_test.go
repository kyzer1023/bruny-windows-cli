package sync

import (
	"io"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPushWindowsRetainedSource(t *testing.T) {
	const script = "#!/bin/sh\necho ready\n"
	base, unrelated := t.TempDir(), t.TempDir()
	original := pushTestFile(t, base, "nested/start", script)
	pushTestFile(t, unrelated, original.Rel, "plain text\n")
	stale := pushTestFile(t, unrelated, "nested/stale.txt", "old data")

	for _, tc := range []struct {
		name, diagnostic string
	}{
		{"missing diagnostic path", filepath.Join(base, "missing")},
		{"unrelated diagnostic path", unrelated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := openPushSource(base)
			if err != nil {
				t.Fatal(err)
			}
			defer source.close()
			source.base = tc.diagnostic

			listing, err := source.list("", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if listing.Root != 'D' || len(listing.Entries) != 2 {
				t.Fatalf("source inventory = %+v, want nested directory and script", listing)
			}
			dir, file := listing.Entries[0], listing.Entries[1]
			if dir.Rel != "nested" || dir.Kind != KindDir {
				t.Fatalf("directory = %+v, want nested", dir)
			}
			if file.Rel != original.Rel || file.Kind != KindFile || file.Size != original.Size || file.Mode != 0755 {
				t.Fatalf("file = %+v, want %q with %d bytes and mode 0755", file, original.Rel, original.Size)
			}

			f, err := source.openFile(file)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			data, err := io.ReadAll(f)
			if err != nil || string(data) != script {
				t.Fatalf("reading %q = %q, %v, want %q", file.Rel, data, err, script)
			}

			// The remote still has the original script and an extra file.
			remote := &Listing{Root: 'D', Entries: []Entry{dir, original, stale}}
			p, err := makePlan(listing, remote, nil, func(rel string) string { return rel }, time.Second, true, true)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.before) != 0 || len(p.copy) != 0 || !slices.Equal(p.after, []Entry{stale}) {
				t.Fatalf("--delete plan: before = %+v, copy = %+v, after = %+v, want only deletion of %q", p.before, p.copy, p.after, stale.Rel)
			}
		})
	}
}

func TestPushWindowsUploadsFromRetainedSource(t *testing.T) {
	s, dest := pushTestSession(t)
	s.opts.BigThreshold = 8
	s.opts.ChunkSize = 8
	base := t.TempDir()
	const short = "short"
	const long = "large enough for several chunks"
	small := pushTestFile(t, base, "nested/small.txt", short)
	large := pushTestFile(t, base, "nested/large.txt", long)

	source, err := openPushSource(base)
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	source.base = s.local
	listing, err := source.list("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.pushSource = source
	if err := s.push(t.Context(), listing.Entries, nil); err != nil {
		t.Fatal(err)
	}
	checkPushedFile(t, dest, small, short)
	checkPushedFile(t, dest, large, long)
}
