package sync

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPullWindowsUsesRetainedParentWithUnusableDiagnosticPath(t *testing.T) {
	base := t.TempDir()
	nested := filepath.Join(base, "nested")
	if err := os.Mkdir(nested, 0755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"resume": "old!", "resume" + partSuffix: "data", "remove": "extra"} {
		if err := os.WriteFile(filepath.Join(nested, name), []byte(content), 0444); err != nil {
			t.Fatal(err)
		}
	}
	kept := filepath.Join(base, "kept")
	linked := os.Link(filepath.Join(nested, "remove"), kept) == nil
	dest, err := openPullDestination(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.close()
	bogus := filepath.Join(base, "unusable diagnostic path")
	dest.dirs[len(dest.dirs)-1].name = bogus

	if err := dest.removeEntry(Entry{Rel: "nested/remove", Kind: KindFile}); err != nil {
		t.Fatal(err)
	}
	if linked {
		pullTestFile(t, base, "kept", "extra")
		info, err := os.Stat(kept)
		if err != nil || info.Mode().Perm()&0200 != 0 {
			t.Fatalf("remaining hard link lost its read-only attribute: %v, %v", info, err)
		}
	}
	stamp := time.Unix(1740000000, 0)
	s := &session{dest: dest, opts: Options{BigThreshold: 4, ChunkSize: 4}}
	s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
		switch {
		case strings.Contains(script, "exec sha256sum"):
			return pullFixtureDigest(out, "data")
		case strings.Contains(script, "exec tar"):
			_, err := out.Write(pullFixtureGzip(pullTarBytes(
				pullTarItem{header: tar.Header{Name: "./nested/created/", Typeflag: tar.TypeDir}},
				pullTarItem{header: tar.Header{Name: "./nested/created/new", Typeflag: tar.TypeReg, Size: 3}, data: "new"},
			)))
			return err
		default:
			return fmt.Errorf("unexpected request %q", script)
		}
	}
	err = s.pull(t.Context(), []Entry{
		{Rel: "nested/created", Kind: KindDir, Mode: 0755, MTime: stamp},
		{Rel: "nested/created/new", Kind: KindFile, Size: 3, Mode: 0644, MTime: stamp},
		{Rel: "nested/resume", Kind: KindFile, Size: 4, Mode: 0444, MTime: stamp},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, base, "nested/created/new", "new")
	pullTestFile(t, base, "nested/resume", "data")
	info, err := os.Stat(filepath.Join(nested, "created"))
	if err != nil || !info.ModTime().Equal(stamp) {
		t.Fatalf("directory timestamp = %v, %v", info, err)
	}
	for _, name := range []string{bogus, filepath.Join(nested, "remove"), filepath.Join(nested, "resume"+partSuffix)} {
		assertDestinationAbsent(t, name)
	}
}

func TestPullWindowsPublishesLinkFromRetainedParent(t *testing.T) {
	base := t.TempDir()
	dest, err := openPullDestination(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.close()
	dest.dirs[len(dest.dirs)-1].name = filepath.Join(base, "unusable diagnostic path")
	parent, err := dest.openParent("nested/ref", true)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.close()
	for _, target := range []string{"first", "../other"} {
		skipped, err := parent.publishLink(target, "nested/stage"+partSuffix, "nested/ref", true)
		if err != nil {
			t.Fatal(err)
		}
		if skipped {
			t.Skip("Windows symbolic link creation is unavailable")
		}
		got, err := os.Readlink(filepath.Join(base, "nested", "ref"))
		if err != nil || filepath.ToSlash(got) != target {
			t.Fatalf("link target = %q, %v, want %q", got, err, target)
		}
	}
	assertDestinationAbsent(t, filepath.Join(base, "nested", "stage"+partSuffix))
}
