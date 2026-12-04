package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// Run the same scripts as the machine, with separate local and remote roots.
func pushTestSession(t *testing.T) (session, string) {
	t.Helper()
	var shell string
	var setup string
	switch runtime.GOOS {
	case "linux":
		shell = "/bin/sh"
	case "windows":
		git, err := exec.LookPath("git.exe")
		if err != nil {
			t.Skip("requires Git for Windows")
		}
		shell = filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "bash.exe")
		if _, err := os.Stat(shell); err != nil {
			t.Skip("requires Git for Windows Bash")
		}
		// The MSYS tools have no flock. These fixtures execute serially.
		setup = "export PATH=/usr/bin:/bin:\"$PATH\"\nflock() { :; }\n"
	default:
		t.Skip("requires GNU shell tools")
	}
	home := t.TempDir()
	s := session{
		local:  t.TempDir(),
		remote: RemotePath{Rel: "push's destination"},
		opts:   Options{BigThreshold: 12, ChunkSize: 5},
	}
	s.run = func(ctx context.Context, script string, in io.Reader, out io.Writer) error {
		cmd := exec.CommandContext(ctx, shell, "-c", setup+script)
		cmd.Dir = home
		cmd.Env = append(os.Environ(), "HOME="+filepath.ToSlash(home), "BASH_ENV=")
		var stderr bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%w: %s", err, stderr.String())
		}
		return nil
	}
	return s, localPath(home, s.remote.Rel)
}

func pushTestFile(t *testing.T, base, rel, content string) Entry {
	t.Helper()
	p := localPath(base, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1733300000, 123456700)
	if err := os.Chtimes(p, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return Entry{Rel: rel, Kind: KindFile, MTime: info.ModTime(), Mode: 0751, Size: info.Size()}
}

func pushTestRun(t *testing.T, s *session, entries []Entry) error {
	t.Helper()
	source, err := openPushSource(s.local)
	if err != nil {
		return err
	}
	defer source.close()
	if _, err := source.list("", nil, nil); err != nil {
		return err
	}
	s.pushSource = source
	return s.push(t.Context(), entries, nil)
}

func checkPushedFile(t *testing.T, base string, entry Entry, want string) {
	t.Helper()
	name := localPath(base, entry.Rel)
	data, err := os.ReadFile(name)
	if err != nil || string(data) != want {
		t.Fatalf("%q contains %q, want %q (read error %v)", name, data, want, err)
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(entry.MTime) {
		t.Errorf("%q mtime = %v, want %v", name, info.ModTime(), entry.MTime)
	}
	if runtime.GOOS == "linux" && uint32(info.Mode().Perm()) != entry.Mode {
		t.Errorf("%q mode = %o, want %o", name, info.Mode().Perm(), entry.Mode)
	}
}

func TestPushPrivateArchive(t *testing.T) {
	s, dest := pushTestSession(t)
	entry := pushTestFile(t, s.local, "folder/-odd 'name'.txt", "a\r\nb\n")
	dir := Entry{Rel: "folder", Kind: KindDir, MTime: entry.MTime, Mode: 0750}
	stale := pushTestFile(t, dest, ".bruny-push.untouched", "keep")
	// Install over a hard link without changing the other file's data.
	old := pushTestFile(t, dest, "old", "original")
	if err := os.MkdirAll(localPath(dest, dir.Rel), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(localPath(dest, old.Rel), localPath(dest, entry.Rel)); err != nil {
		t.Fatal(err)
	}
	if err := pushTestRun(t, &s, []Entry{entry, dir}); err != nil {
		t.Fatal(err)
	}
	checkPushedFile(t, dest, entry, "a\r\nb\n")
	for rel, want := range map[string]string{old.Rel: "original", stale.Rel: "keep"} {
		data, err := os.ReadFile(localPath(dest, rel))
		if err != nil || string(data) != want {
			t.Errorf("unrelated %q contains %q, want %q (read error %v)", rel, data, want, err)
		}
	}
	info, err := os.Stat(localPath(dest, dir.Rel))
	if err != nil || !info.ModTime().Equal(dir.MTime) {
		t.Errorf("destination directory info = %v, err = %v, want mtime %v", info, err, dir.MTime)
	}
}

func TestPushLargeResumeAndStalePrefix(t *testing.T) {
	s, dest := pushTestSession(t)
	const content = "12345abcdefghijklm"
	entry := pushTestFile(t, s.local, "large", content)
	part := entry.Rel + partSuffix
	pushTestFile(t, dest, part, "stale")
	pushTestFile(t, dest, entry.Rel, "old")

	run := s.run
	interrupted := errors.New("interrupted upload")
	chunks := 0
	s.run = func(ctx context.Context, script string, in io.Reader, out io.Writer) error {
		if strings.Contains(script, "oflag=seek_bytes") {
			chunks++
			if chunks == 2 {
				return interrupted
			}
		}
		return run(ctx, script, in, out)
	}
	if err := pushTestRun(t, &s, []Entry{entry}); !errors.Is(err, interrupted) {
		t.Fatalf("first push: %v", err)
	}
	prefix, err := os.ReadFile(localPath(dest, part))
	if err != nil || string(prefix) != content[:5] {
		t.Fatalf("staging contains %q, want %q (read error %v)", prefix, content[:5], err)
	}
	old, err := os.ReadFile(localPath(dest, entry.Rel))
	if err != nil || string(old) != "old" {
		t.Fatalf("interrupted push changed the destination to %q (read error %v)", old, err)
	}
	if err := pushTestRun(t, &s, []Entry{entry}); err != nil {
		t.Fatal(err)
	}
	if chunks != 5 {
		t.Errorf("ran %d chunk commands, want 2 for the first push and 3 when resuming", chunks)
	}
	checkPushedFile(t, dest, entry, content)
	if _, err := os.Lstat(localPath(dest, part)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("completed part: %v", err)
	}
}

func TestPushRejectsHardLinkedPart(t *testing.T) {
	s, dest := pushTestSession(t)
	entry := pushTestFile(t, s.local, "large", "0123456789abcde")
	other := pushTestFile(t, dest, "other", "keep")
	if err := os.Link(localPath(dest, other.Rel), localPath(dest, entry.Rel+partSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := pushTestRun(t, &s, []Entry{entry}); err == nil || !strings.Contains(err.Error(), "multiple links") {
		t.Fatalf("push with hard-linked part: %v", err)
	}
	if data, err := os.ReadFile(localPath(dest, other.Rel)); err != nil || string(data) != "keep" {
		t.Fatalf("hard-link target changed to %q (read error %v)", data, err)
	}
}

func TestPushRetriesAfterRename(t *testing.T) {
	s, dest := pushTestSession(t)
	const content = "0123456789abcde"
	entry := pushTestFile(t, s.local, "large", content)
	entry.Mode = 0644
	finishes := 0
	run := s.run
	s.run = func(ctx context.Context, script string, in io.Reader, out io.Writer) error {
		err := run(ctx, script, in, out)
		if err == nil && strings.Contains(script, "mv -fT") {
			finishes++
			if finishes == 1 {
				return &wsproto.CloseError{Code: wsproto.CodeMachineMoved}
			}
		}
		return err
	}
	if err := pushTestRun(t, &s, []Entry{entry}); err != nil {
		t.Fatal(err)
	}
	if finishes != 2 {
		t.Errorf("finished %d times, want 2", finishes)
	}
	checkPushedFile(t, dest, entry, content)
}

func TestPushRejectsSymlinkParent(t *testing.T) {
	s, dest := pushTestSession(t)
	entry := pushTestFile(t, s.local, "linked/child", "keep inside")
	outside := t.TempDir()
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, localPath(dest, "linked")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("creating a native Windows symlink: %v", err)
		}
		t.Fatal(err)
	}
	if err := pushTestRun(t, &s, []Entry{entry}); err == nil || !strings.Contains(err.Error(), "symbolic link in destination") {
		t.Fatalf("push through symlink parent: %v", err)
	}
	if _, err := os.Stat(localPath(outside, "child")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("destination escaped to symlink target: %v", err)
	}
	s.remote = s.remote.Join("linked/empty")
	if err := pushTestRun(t, &s, nil); err == nil || !strings.Contains(err.Error(), "symbolic link in destination") {
		t.Fatalf("push empty tree through symlink parent: %v", err)
	}
	if _, err := os.Stat(localPath(outside, "empty")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("empty destination escaped to symlink target: %v", err)
	}
}

func TestPushCreatesMissingBaseForEmptyTree(t *testing.T) {
	s, dest := pushTestSession(t)
	if err := pushTestRun(t, &s, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dest)
	if err != nil || !info.IsDir() {
		t.Fatalf("destination directory info = %v, err = %v", info, err)
	}
}
