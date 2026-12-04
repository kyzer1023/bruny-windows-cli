package sync

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"golang.org/x/sys/windows"
)

func TestPullWindowsSummaryExcludesSkippedSymlink(t *testing.T) {
	savedSetPullSymlink := setPullSymlink
	t.Cleanup(func() { setPullSymlink = savedSetPullSymlink })
	setPullSymlink = func(windows.Handle, []byte) error { return windows.ERROR_PRIVILEGE_NOT_HELD }
	dialer, vm := destinationTestMachine(t, func(script string, _ []byte) fakebruny.ExecResult {
		if strings.Contains(script, "exec find") {
			return fakebruny.ExecResult{Stdout: []byte(magic + "F\x00l\t6\t0\t777\x00./link\x00target\x00")}
		}
		return fakebruny.ExecResult{Stdout: pullFixtureGzip(pullTarBytes(pullTarItem{
			header: tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "target"},
		}))}
	})
	dst := t.TempDir()
	var out, warn bytes.Buffer
	if err := Run(t.Context(), dialer, vm, false, "~/link", dst, Options{Out: &out, Warn: &warn}); err != nil {
		t.Fatal(err)
	}
	assertDestinationAbsent(t, localPath(dst, "link"))
	if !strings.Contains(warn.String(), "skipped symbolic links") {
		t.Errorf("missing symlink privilege warning: %q", &warn)
	}
	if !strings.HasPrefix(out.String(), "Pulled 0 files (0 B)") {
		t.Errorf("skipped link counted as copied: %q", &out)
	}
}

func TestPullWindowsHoldsStageDuringRenameRetry(t *testing.T) {
	for _, size := range []struct {
		name       string
		threshold  int64
		targetMode os.FileMode
	}{{"archive", 50, 0444}, {"ranges", 1, 0644}} {
		t.Run(size.name, func(t *testing.T) {
			dir := t.TempDir()
			e := Entry{Rel: "file", Kind: KindFile, Size: 4, Mode: 0644, MTime: time.Unix(1728000001, 0)}
			dst := localPath(dir, e.Rel)
			if err := os.WriteFile(dst, []byte("old"), size.targetMode); err != nil {
				t.Fatal(err)
			}
			lock, err := os.Open(dst) // Windows Go opens files without sharing DELETE.
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			checked := make(chan error, 1)
			go func() {
				err := checkPullStageDuringRetry(ctx, dir, e.MTime)
				checked <- errors.Join(err, lock.Close())
			}()
			s := &session{local: dir, opts: Options{BigThreshold: size.threshold, ChunkSize: 4}}
			s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
				switch {
				case strings.Contains(script, "exec sha256sum"):
					return pullFixtureDigest(out, "data")
				case strings.Contains(script, "tail -c +1 "):
					_, err := out.Write(pullFixtureGzip([]byte("data")))
					return err
				case strings.Contains(script, "exec tar"):
					_, err := out.Write(pullFixtureGzip(pullTarBytes(pullTarItem{
						header: tar.Header{Name: e.Rel, Typeflag: tar.TypeReg, Size: e.Size}, data: "data",
					})))
					return err
				default:
					return errors.New("unexpected request: " + script)
				}
			}
			pullErr := s.pull(ctx, []Entry{e}, nil)
			cancel()
			if err := errors.Join(pullErr, <-checked); err != nil {
				t.Fatal(err)
			}
			pullTestFile(t, dir, e.Rel, "data")
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 || files[0].Name() != e.Rel {
				t.Fatalf("unexpected files after publication: %v, %v", files, err)
			}
		})
	}
}

func checkPullStageDuringRetry(ctx context.Context, dir string, mtime time.Time) error {
	for {
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, file := range files {
			if !strings.HasSuffix(file.Name(), partSuffix) {
				continue
			}
			name, err := windows.UTF16PtrFromString(localPath(dir, file.Name()))
			if err != nil {
				return err
			}
			const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
			h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, shareAll,
				nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err != nil {
				continue
			}
			var info windows.ByHandleFileInformation
			err = windows.GetFileInformationByHandle(h, &info)
			_ = windows.CloseHandle(h)
			if err != nil || info.LastWriteTime.Nanoseconds() != mtime.UnixNano() {
				continue
			}
			// Keep the destination locked past the initial rename attempt.
			for range 10 {
				h, err := windows.CreateFile(name, windows.DELETE, shareAll,
					nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
				if err == nil {
					_ = windows.CloseHandle(h)
				}
				if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
					return fmt.Errorf("expected stage to deny a DELETE open while publication is pending, got %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("waiting for the stage timestamp: %w", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPullWindowsReplacesReadOnlyHardLink(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	dst, original := localPath(dir, "one"), localPath(outside, "original")
	if err := os.WriteFile(original, []byte("old"), 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, dst); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	e := Entry{Rel: "one", Kind: KindFile, Size: 3, Mode: 0444, MTime: time.Unix(1728000001, 123400)}
	s := &session{local: dir, opts: Options{BigThreshold: 50}}
	s.run = func(_ context.Context, _ string, _ io.Reader, out io.Writer) error {
		_, err := out.Write(pullFixtureGzip(pullTarBytes(pullTarItem{
			header: tar.Header{Name: "one", Typeflag: tar.TypeReg, Size: 3},
			data:   "new",
		})))
		return err
	}
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, dir, "one", "new")
	pullTestFile(t, outside, "original", "old")
	for _, name := range []string{dst, original} {
		st, err := os.Stat(name)
		if err != nil || st.Mode().Perm()&0200 != 0 {
			t.Fatalf("%s: read-only not preserved: %v, %v", name, st, err)
		}
	}
}

func TestPullWindowsResumesReadOnlyPartReadyToPublish(t *testing.T) {
	dir := t.TempDir()
	const name = "complete"
	if err := os.WriteFile(localPath(dir, name+partSuffix), []byte("data"), 0444); err != nil {
		t.Fatal(err)
	}
	s := &session{local: dir, opts: Options{BigThreshold: 1, ChunkSize: 4}}
	s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
		if !strings.Contains(script, "exec sha256sum") {
			return errors.New("unexpected request: " + script)
		}
		return pullFixtureDigest(out, "data")
	}
	e := Entry{Rel: name, Kind: KindFile, Size: 4, Mode: 0444, MTime: time.Now()}
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, dir, name, "data")
}

func TestPullWindowsLeavesStaleReadOnlyPart(t *testing.T) {
	dir := t.TempDir()
	e := Entry{Rel: "file", Kind: KindFile, Size: 4, Mode: 0644, MTime: time.Now()}
	part := e.Rel + partSuffix
	if err := os.WriteFile(localPath(dir, part), []byte("old!"), 0444); err != nil {
		t.Fatal(err)
	}
	s := &session{local: dir, opts: Options{BigThreshold: 1, ChunkSize: 4}}
	s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
		switch {
		case strings.Contains(script, "tail -c +1 "):
			_, err := out.Write(pullFixtureGzip([]byte("data")))
			return err
		case strings.Contains(script, "exec sha256sum"):
			return pullFixtureDigest(out, "data")
		default:
			return errors.New("unexpected request: " + script)
		}
	}
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, dir, e.Rel, "data")
	pullTestFile(t, dir, part, "old!")
	info, err := os.Stat(localPath(dir, part))
	if err != nil || info.Mode().Perm()&0200 != 0 {
		t.Fatalf("stale part should still be read-only: %v, %v", info, err)
	}
}

func TestPullWindowsRestoresPartAfterRenameFailure(t *testing.T) {
	dir := t.TempDir()
	e := Entry{Rel: "file", Kind: KindFile, Size: 4, Mode: 0444, MTime: time.Now()}
	part := e.Rel + partSuffix
	for name, data := range map[string]string{e.Rel: "old", part: "data"} {
		if err := os.WriteFile(localPath(dir, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	lock, err := os.Open(localPath(dir, e.Rel))
	if err != nil {
		t.Fatal(err)
	}
	s := &session{local: dir, opts: Options{BigThreshold: 1, ChunkSize: 4}}
	s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
		if !strings.Contains(script, "exec sha256sum") {
			return errors.New("unexpected request: " + script)
		}
		return pullFixtureDigest(out, "data")
	}
	pullErr := s.pull(context.Background(), []Entry{e}, nil)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	var linkErr *os.LinkError
	if !errors.As(pullErr, &linkErr) || linkErr.Op != "replace file" {
		t.Fatalf("expected a publication error while the target was held open, got %v", pullErr)
	}
	pullTestFile(t, dir, e.Rel, "old")
	pullTestFile(t, dir, part, "data")
	info, err := os.Stat(localPath(dir, part))
	if err != nil || info.Mode().Perm()&0200 == 0 {
		t.Fatalf("part should be writable after failed publication: %v, %v", info, err)
	}
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, dir, e.Rel, "data")
	if _, err := os.Lstat(localPath(dir, part)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected part to be published, got %v", err)
	}
}

func TestPullWindowsUsesListingForLinkType(t *testing.T) {
	dir := t.TempDir()
	e := Entry{Rel: "ref", Kind: KindLink, Target: "another/ref"}
	s := &session{local: dir, opts: Options{BigThreshold: 50}, source: []Entry{
		e,
		{Rel: "another", Kind: KindDir},
		{Rel: "another/ref", Kind: KindLink, Target: "../target"},
		{Rel: "target", Kind: KindDir},
	}}
	s.run = func(_ context.Context, _ string, _ io.Reader, out io.Writer) error {
		_, err := out.Write(pullFixtureGzip(pullTarBytes(pullTarItem{
			header: tar.Header{Name: "ref", Typeflag: tar.TypeSymlink, Linkname: e.Target},
		})))
		return err
	}
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(localPath(dir, "ref"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("directory links unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	data, ok := st.Sys().(*syscall.Win32FileAttributeData)
	if !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		t.Fatalf("wanted directory link, got %v", st)
	}
	e.Target = "target"
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(localPath(dir, "ref")); err != nil || target != e.Target {
		t.Fatalf("expected replacement link to %q, got %q, %v", e.Target, target, err)
	}
	e.Target = "missing"
	if err := s.pull(context.Background(), []Entry{e}, nil); err != nil {
		t.Fatal(err)
	}
	st, err = os.Lstat(localPath(dir, "ref"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Sys().(*syscall.Win32FileAttributeData).FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		t.Fatalf("wanted file link, got %v", st)
	}
}
