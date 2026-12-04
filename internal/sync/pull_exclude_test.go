package sync_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	filesync "github.com/kyzer1023/bruny-windows-cli/internal/sync"
)

func TestSyncPullPreservesExcludedParts(t *testing.T) {
	h := newSyncHarness(t)
	dst, src := t.TempDir(), fixturePath(h.home, "project")
	const primary = "nested/primary.bruny-part"
	const fallbackFile = "project/nested/fallback"
	sum := sha256.Sum256([]byte(fallbackFile + "\x001"))
	fallback := fmt.Sprintf("nested/.bruny-%x.bruny-part", sum[:16])
	stamp := fixtureTime.Add(-time.Hour)
	writeFixture(t, dst, "project/"+primary, nil, 0644, stamp)
	writeFixture(t, dst, fallbackFile+".bruny-part", []byte("x"), 0644, stamp)
	writeFixture(t, dst, "project/"+fallback, []byte("ab"), 0644, stamp)
	primaryBefore := statFixture(t, dst, "project/"+primary)
	fallbackBefore := statFixture(t, dst, "project/"+fallback)
	writeFixture(t, src, "nested/primary", []byte("data"), 0644, fixtureTime)
	writeFixture(t, src, "nested/fallback", []byte("abcd"), 0644, fixtureTime)
	writeFixture(t, src, "small", []byte("hi"), 0644, fixtureTime)
	primaryPattern := "primary.bruny-part"
	fallbackPattern := "./" + fallback
	if runtime.GOOS == "windows" {
		primaryPattern = strings.ToUpper(primaryPattern)
		fallbackPattern = strings.ToUpper(strings.ReplaceAll(fallbackPattern, "/", `\`))
	}
	h.mustTransfer(false, "project", dst, filesync.Options{
		Exclude: []string{primaryPattern, fallbackPattern}, Delete: true, BigThreshold: 4, ChunkSize: 4,
	})
	requireFixture(t, dst, "project/nested/primary", []byte("data"))
	requireFixture(t, dst, fallbackFile, []byte("abcd"))
	requireFixture(t, dst, "project/small", []byte("hi"))
	requireFixture(t, dst, fallbackFile+".bruny-part", []byte("x"))
	for _, protected := range []struct {
		rel     string
		before  os.FileInfo
		content []byte
	}{
		{"project/" + primary, primaryBefore, nil},
		{"project/" + fallback, fallbackBefore, []byte("ab")},
	} {
		after, err := os.Lstat(fixturePath(dst, protected.rel))
		if err != nil {
			t.Errorf("protected part %q is unavailable after pull: %v", protected.rel, err)
			continue
		}
		if !os.SameFile(protected.before, after) || after.Mode() != protected.before.Mode() ||
			!after.ModTime().Equal(protected.before.ModTime()) {
			t.Errorf("protected part %q was replaced or its metadata changed", protected.rel)
		}
		requireFixture(t, dst, protected.rel, protected.content)
	}
}

func TestSyncPullReportsExclusionOfEveryStagingName(t *testing.T) {
	h := newSyncHarness(t)
	const file = "data"
	const part = file + ".bruny-part"
	writeFixture(t, h.home, file, []byte("new contents"), 0644, fixtureTime)
	stamp := fixtureTime.Add(-time.Hour)
	for _, tc := range []struct {
		name, exclude string
		threshold     int64
	}{
		{"archive", "*.bruny-part", 64},
		{"resumable part", "*.bruny-part", 1},
		{"chunk scratch", ".bruny-*.bruny-part", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			writeFixture(t, dst, file, []byte("old"), 0644, stamp)
			writeFixture(t, dst, part, nil, 0644, stamp)
			before := statFixture(t, dst, part)
			_, _, err := h.transfer(false, file, dst, filesync.Options{
				Exclude: []string{tc.exclude}, BigThreshold: tc.threshold, ChunkSize: 4,
			})
			if err == nil || !strings.Contains(err.Error(), "no available .bruny-part staging path") ||
				!strings.Contains(err.Error(), "--exclude") {
				t.Fatalf("pull error = %v, want a staging error identifying --exclude", err)
			}
			requireFixture(t, dst, file, []byte("old"))
			requireFixture(t, dst, part, nil)
			after := statFixture(t, dst, part)
			if !os.SameFile(before, after) || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
				t.Error("protected part was replaced or its metadata changed")
			}
			entries, err := os.ReadDir(dst)
			if err != nil || len(entries) != 2 {
				t.Fatalf("staging files were left behind: %v, %v", entries, err)
			}
		})
	}
}
