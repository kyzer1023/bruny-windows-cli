package sync_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	filesync "github.com/kyzer1023/bruny-windows-cli/internal/sync"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

type syncHarness struct {
	t       *testing.T
	shell   func(script string, stdin []byte) fakebruny.ExecResult
	home    string
	dialer  *wsproto.Dialer
	vmID    string
	mu      sync.Mutex
	scripts []string
	fault   *execFault
}

type execFault struct {
	match       func(string) bool
	remaining   int
	closeCode   int
	closeReason string
}

// On Windows the local executor uses Git for Windows bash.
func newSyncHarness(t *testing.T) *syncHarness {
	t.Helper()
	bash := "/bin/bash"
	switch runtime.GOOS {
	case "linux":
	case "windows":
		git, err := exec.LookPath("git.exe")
		if err != nil {
			t.Fatalf("Git for Windows is required: %v", err)
		}
		bash = filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "bash.exe")
		if _, err := os.Stat(bash); err != nil {
			bash = filepath.Join(filepath.Dir(git), "bash.exe")
		}
	default:
		t.Skip("sync integration uses Git for Windows or Linux GNU tools")
	}

	home := t.TempDir()
	h := newExecSyncHarness(t, func(script string, stdin []byte) fakebruny.ExecResult {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		prelude := "export PATH=/usr/bin:/bin:\"$PATH\"\n"
		if runtime.GOOS == "windows" {
			prelude += "HOME=$(cygpath -u \"$HOME\") || exit 1; export HOME\n"
			// Git for Windows lacks flock. This harness serializes exec scripts.
			prelude += "flock() { [ \"$#\" -eq 2 ] && [ \"$1\" = -x ] && [ \"$2\" = 3 ]; }\n"
		}
		cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-c", prelude+script)
		cmd.Dir = home
		cmd.Env = append(os.Environ(), "HOME="+filepath.ToSlash(home), "BASH_ENV=",
			"LC_ALL=C.UTF-8", "MSYS2_ARG_CONV_EXCL=*")
		return runSyncCommand(cmd, stdin)
	})
	h.home = home
	h.remoteScript(`set -e; test -d "$HOME"; for tool in find tar gzip dd stat touch xargs; do command -v "$tool"; done`)
	return h
}

func newExecSyncHarness(t *testing.T, shell func(string, []byte) fakebruny.ExecResult) *syncHarness {
	t.Helper()
	h := &syncHarness{t: t, shell: shell}
	const key = "bruny_sync_test"
	fake := fakebruny.New(key)
	t.Cleanup(fake.Close)
	fake.WS.Exec = h.exec
	// Larger listings and gzip streams are split into WebSocket frames.
	fake.WS.OutputChunk = 7 << 10
	h.vmID = fake.AddVM("sync-test", "default-4g")
	h.dialer = &wsproto.Dialer{BaseURL: fake.URL, APIKey: key, HTTP: fake.Client()}
	return h
}

func runSyncCommand(cmd *exec.Cmd, stdin []byte) fakebruny.ExecResult {
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		code = 1
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 0 {
			code = cmd.ProcessState.ExitCode()
		}
		if stderr.Len() == 0 {
			fmt.Fprintln(&stderr, err)
		}
	}
	return fakebruny.ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Exit: code}
}

func (h *syncHarness) exec(script string, stdin []byte) fakebruny.ExecResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.scripts = append(h.scripts, script)
	if fault := h.fault; fault != nil && fault.match(script) {
		fault.remaining--
		if fault.remaining == 0 {
			h.fault = nil
			return fakebruny.ExecResult{CloseCode: fault.closeCode, CloseReason: fault.closeReason}
		}
	}
	result := h.shell(script, stdin)
	if bytes.HasPrefix(result.Stdout, []byte("BRUNY-SYNC\x00")) {
		result.Stdout = append([]byte("sync test login banner\n"), result.Stdout...)
	}
	return result
}

func (h *syncHarness) remoteScript(script string) string {
	h.t.Helper()
	result := h.shell(script, nil)
	if result.Exit != 0 {
		h.t.Fatalf("remote fixture script exited %d: %s\n%s", result.Exit, script, result.Stderr)
	}
	return string(result.Stdout)
}

func (h *syncHarness) interrupt(match func(string) bool, nth, code int, reason string) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fault != nil {
		h.t.Fatal("previous WebSocket fault was not reached")
	}
	h.fault = &execFault{match: match, remaining: nth, closeCode: code, closeReason: reason}
}

func (h *syncHarness) scriptCount(match func(string) bool) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, script := range h.scripts {
		if match(script) {
			n++
		}
	}
	return n
}

func (h *syncHarness) transfer(push bool, source, destination string, opts filesync.Options) (string, string, error) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), 15*time.Minute)
	defer cancel()
	var out, warn bytes.Buffer
	opts.Out, opts.Warn = &out, &warn
	err := filesync.Run(ctx, h.dialer, h.vmID, push, source, destination, opts)
	return out.String(), warn.String(), err
}

func (h *syncHarness) mustTransfer(push bool, source, destination string, opts filesync.Options) string {
	h.t.Helper()
	out, warn, err := h.transfer(push, source, destination, opts)
	if err != nil {
		h.t.Fatalf("sync push=%t %q to %q: %v\nstdout: %s\nstderr: %s", push, source, destination, err, out, warn)
	}
	return out
}

func TestSyncIntegrationWindowsPushRechecksDelete(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires the Windows push source")
	}
	for _, tc := range []struct {
		name, localName string
		retry           bool
	}{
		{"after inventory", "keep.txt", false},
		{"before retry", "KEEP.txt", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHarness(t)
			source := t.TempDir()
			remote := []byte("original remote contents")
			writeFixture(t, h.home, "dest/keep.txt", remote, 0644, time.Now())
			shell := h.shell
			var once sync.Once
			h.shell = func(script string, stdin []byte) fakebruny.ExecResult {
				// Windows inventories the local source before the first remote
				// command. For the retry case, interrupt the first removal.
				if !tc.retry || strings.Contains(script, "xargs -0") {
					var interruption bool
					var err error
					once.Do(func() {
						err = os.WriteFile(filepath.Join(source, tc.localName), []byte("new local contents"), 0644)
						interruption = tc.retry
					})
					if err != nil {
						return fakebruny.ExecResult{Exit: 1, Stderr: []byte(err.Error())}
					}
					if interruption {
						return fakebruny.ExecResult{CloseCode: wsproto.CodeMachineMoved}
					}
				}
				return shell(script, stdin)
			}
			_, _, err := h.transfer(true, source+"/", "dest", filesync.Options{Delete: true})
			if err == nil || !strings.Contains(err.Error(), "keep.txt") {
				t.Fatalf("expected push to abort the removal of keep.txt, got %v", err)
			}
			requireFixture(t, source, tc.localName, []byte("new local contents"))
			requireFixture(t, h.home, "dest/keep.txt", remote)
		})
	}
}

func fixturePath(base, name string) string {
	return filepath.Join(base, filepath.FromSlash(name))
}

func writeFixture(t *testing.T, base, name string, content []byte, mode os.FileMode, stamp time.Time) {
	t.Helper()
	path := fixturePath(base, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

func statFixture(t *testing.T, base, name string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(fixturePath(base, name))
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func requireFixture(t *testing.T, base, name string, content []byte) {
	t.Helper()
	got, err := os.ReadFile(fixturePath(base, name))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("%s: got %d bytes with SHA-256 %x, want %d bytes with SHA-256 %x",
			name, len(got), sha256.Sum256(got), len(content), sha256.Sum256(content))
	}
}

func absentFixture(t *testing.T, base, name string) {
	t.Helper()
	if _, err := os.Lstat(fixturePath(base, name)); !os.IsNotExist(err) {
		t.Fatalf("%s should be absent: stat error %v", name, err)
	}
}

func requireFixtureEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, want) {
		t.Errorf("%s contains %q, want %q", dir, names, want)
	}
}

var fixtureTime = time.Unix(1740000000, 0)

func TestSyncIntegrationRoundTrip(t *testing.T) {
	h := newSyncHarness(t)
	source, pulled := t.TempDir(), t.TempDir()
	longDirectory := strings.Repeat("long-directory-", 4) + "part"
	longFile := strings.Repeat(longDirectory+"/", 5) + "deep.bin"
	framed := make([]byte, 48<<10)
	rand.Read(framed)
	files := map[string][]byte{
		"framed.bin":        framed,
		"data's café 🧪.bin": {0, 0xff, 0x01, 0x02, '\r', '\n', '\n'},
		"-dash.txt":         []byte("starts with a dash\n"),
		longFile:            []byte("inside a path longer than MAX_PATH\n"),
		"run.sh":            []byte("#!/bin/sh\necho hello\n"),
	}
	for name, data := range files {
		writeFixture(t, source, name, data, 0644, fixtureTime)
	}

	isListing := func(script string) bool { return strings.Contains(script, "find .") }
	h.interrupt(isListing, 1, wsproto.CodeMachineMoved, "machine moved")
	h.mustTransfer(true, source+"/", "~/round trip/", filesync.Options{})
	if n := h.scriptCount(isListing); n < 2 {
		t.Fatalf("remote listing was called %d times after a 4002 close", n)
	}
	h.mustTransfer(false, "round trip/", pulled+"/", filesync.Options{})

	for name, data := range files {
		for _, base := range []string{fixturePath(h.home, "round trip"), pulled} {
			requireFixture(t, base, name, data)
			if mtime := statFixture(t, base, name).ModTime().Truncate(time.Second); !mtime.Equal(fixtureTime) {
				t.Errorf("%s in %s has mtime %v, want %v", name, base, mtime, fixtureTime)
			}
		}
	}

	before := h.scriptCount(func(script string) bool { return !strings.Contains(script, "find .") })
	h.mustTransfer(true, source+"/", "round trip/", filesync.Options{})
	h.mustTransfer(false, "round trip/", pulled+"/", filesync.Options{})
	if after := h.scriptCount(func(script string) bool { return !strings.Contains(script, "find .") }); before != after {
		t.Fatalf("unchanged round trip ran %d extra non-listing scripts", after-before)
	}

	remoteHome := strings.TrimSuffix(h.remoteScript(`printf '%s\n' "$HOME"`), "\n")
	h.mustTransfer(true, fixturePath(source, "-dash.txt"), remoteHome+"/named/", filesync.Options{})
	h.mustTransfer(false, "~/named/-dash.txt", fixturePath(pulled, "single"), filesync.Options{})
	requireFixture(t, fixturePath(pulled, "single"), "-dash.txt", files["-dash.txt"])
}

func TestSyncIntegrationFilters(t *testing.T) {
	for _, push := range []bool{true, false} {
		name := "pull"
		if push {
			name = "push"
		}
		t.Run(name, func(t *testing.T) {
			h := newSyncHarness(t)
			local := t.TempDir()
			remote := fixturePath(h.home, "tree")
			src, dst := remote, local
			from, to := "tree/", local+"/"
			if push {
				src, dst = local, remote
				from, to = local+"/", "tree/"
			}
			keep, fresh := []byte("protected"), []byte("copy me")
			writeFixture(t, src, "new.txt", fresh, 0644, fixtureTime)
			writeFixture(t, src, "hidden/secret.txt", fresh, 0644, fixtureTime)
			writeFixture(t, src, "folder/fresh.tmp", fresh, 0644, fixtureTime)
			writeFixture(t, dst, "old/nested/stale.txt", fresh, 0644, fixtureTime)
			writeFixture(t, dst, "hidden/stay.txt", keep, 0644, fixtureTime)
			writeFixture(t, dst, "folder/local.tmp", keep, 0644, fixtureTime)

			opts := filesync.Options{Exclude: []string{"hidden", "folder/*.tmp"}, Delete: true, DryRun: true}
			out := h.mustTransfer(push, from, to, opts)
			if !strings.Contains(out, "new.txt") || !strings.Contains(out, "old") || strings.Contains(out, "secret.txt") {
				t.Fatalf("unexpected dry-run plan: %q", out)
			}
			absentFixture(t, dst, "new.txt")
			requireFixture(t, dst, "old/nested/stale.txt", fresh)

			opts.DryRun = false
			h.mustTransfer(push, from, to, opts)
			requireFixture(t, dst, "new.txt", fresh)
			absentFixture(t, dst, "old")
			absentFixture(t, dst, "hidden/secret.txt")
			absentFixture(t, dst, "folder/fresh.tmp")
			requireFixture(t, dst, "hidden/stay.txt", keep)
			requireFixture(t, dst, "folder/local.tmp", keep)
		})
	}
}

func fileHash(t *testing.T, path string) [sha256.Size]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		t.Fatal(err)
	}
	return [sha256.Size]byte(hash.Sum(nil))
}

func TestSyncIntegrationResume(t *testing.T) {
	t.Run("chunked", func(t *testing.T) {
		testSyncResume(t, 768<<10, (3<<20)+13)
	})
	t.Run("2GiB", func(t *testing.T) {
		if runtime.GOOS != "linux" || os.Getenv("BRUNY_SYNC_LARGE") != "1" {
			t.Skip("set BRUNY_SYNC_LARGE=1 on a Linux test host")
		}
		testSyncResume(t, 64<<20, (2<<30)+13)
	})
}

func TestSyncResumesFilesBelowThreshold(t *testing.T) {
	const file = "data.bin"
	const part = file + ".bruny-part"
	content := []byte("verified prefix and remaining data")
	for _, push := range []bool{true, false} {
		direction := "pull"
		if push {
			direction = "push"
		}
		for _, scope := range []string{"named file", "directory contents"} {
			t.Run(direction+"/"+scope, func(t *testing.T) {
				h := newSyncHarness(t)
				local, remote := t.TempDir(), fixturePath(h.home, "project")
				src, dst := remote, local
				from, to := "project/", local
				if push {
					src, dst = local, remote
					from, to = local+"/", "project/"
				}
				if scope == "named file" {
					from += file
				}
				const prefix = len("verified prefix")
				writeFixture(t, src, file, content, 0644, fixtureTime)
				writeFixture(t, dst, part, content[:prefix], 0644, fixtureTime)
				h.mustTransfer(push, from, to, filesync.Options{})
				requireFixture(t, dst, file, content)
				absentFixture(t, dst, part)
				rangeStart := fmt.Sprintf("tail -c +%d ", prefix+1)
				if push {
					rangeStart = fmt.Sprintf("\noffset=%d\n", prefix)
				}
				if got := h.scriptCount(func(script string) bool { return strings.Contains(script, rangeStart) }); got != 1 {
					t.Errorf("found %d transfers starting at the verified prefix, want 1", got)
				}
			})
		}
	}
}

func TestSyncPushPreservesExcludedPart(t *testing.T) {
	const file = "data.bin"
	const part = file + ".bruny-part"
	content := []byte("new data for the destination")
	protected := []byte("keep these exact bytes")
	for _, tc := range []struct {
		name      string
		threshold int64
	}{
		{"archive", 64},
		{"chunked", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHarness(t)
			local, remote := t.TempDir(), fixturePath(h.home, "project")
			writeFixture(t, local, file, content, 0644, fixtureTime)
			writeFixture(t, remote, part, protected, 0644, fixtureTime)
			before := h.remoteScript("set -e; chmod 640 -- \"$HOME/project/" + part + "\"\n" +
				"stat -c '%s %a' -- \"$HOME/project/" + part + "\"")

			h.mustTransfer(true, fixturePath(local, file), "project/", filesync.Options{
				Exclude: []string{"*.bruny-part"}, BigThreshold: tc.threshold, ChunkSize: 8,
			})

			requireFixture(t, remote, file, content)
			requireFixture(t, remote, part, protected)
			if after := h.remoteScript("stat -c '%s %a' -- \"$HOME/project/" + part + "\""); after != before {
				t.Errorf("excluded part size and mode = %q, want %q", after, before)
			}
		})
	}
}

func TestSyncPushPreservesHashedSiblingWhenPartExcluded(t *testing.T) {
	h := newSyncHarness(t)
	local, remote := t.TempDir(), fixturePath(h.home, "project")
	const file = "data.bin"
	const part = file + ".bruny-part"
	sum := sha256.Sum256([]byte(file))
	hashed := fmt.Sprintf(".bruny-%x.bruny-part", sum[:16])
	content := []byte("new data for the destination")
	protected := []byte("keep the excluded partial")
	sibling := []byte("keep the unrelated hashed sibling")
	writeFixture(t, local, file, content, 0644, fixtureTime)
	writeFixture(t, remote, part, protected, 0644, fixtureTime)
	writeFixture(t, remote, hashed, sibling, 0644, fixtureTime)
	paths := fmt.Sprintf(`"$HOME/project/%s" "$HOME/project/%s"`, part, hashed)
	status := "stat -c '%s %a' -- " + paths
	before := h.remoteScript("set -e; chmod 640 -- " + paths + "\n" + status)

	h.mustTransfer(true, fixturePath(local, file), "project/", filesync.Options{
		Exclude: []string{part}, BigThreshold: 8, ChunkSize: 8,
	})

	requireFixture(t, remote, file, content)
	requireFixture(t, remote, part, protected)
	requireFixture(t, remote, hashed, sibling)
	if after := h.remoteScript(status); after != before {
		t.Errorf("staging siblings' sizes and modes = %q, want %q", after, before)
	}
	requireFixtureEntries(t, remote, hashed, file, part)
}

func TestSyncPushRetriesLostReservation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		chunkFails bool
	}{
		{"success", false},
		{"chunk failure", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHarness(t)
			local, remote := t.TempDir(), fixturePath(h.home, "project")
			const file = "data.bin"
			content := []byte("new data for the destination")
			writeFixture(t, local, file, content, 0644, fixtureTime)

			shell := h.shell
			var interrupted atomic.Bool
			h.shell = func(script string, stdin []byte) fakebruny.ExecResult {
				result := shell(script, stdin)
				if result.Exit == 0 && strings.Contains(script, "\nopen_part exclusive\n") && interrupted.CompareAndSwap(false, true) {
					return fakebruny.ExecResult{CloseCode: wsproto.CodeMachineMoved, CloseReason: "machine moved after reserving staging file"}
				}
				return result
			}
			if tc.chunkFails {
				h.interrupt(func(script string) bool { return strings.Contains(script, "oflag=seek_bytes") }, 2, 1011, "test chunk failed")
			}

			_, warn, err := h.transfer(true, fixturePath(local, file), "project/", filesync.Options{
				Exclude: []string{"*.bruny-part"}, BigThreshold: 8, ChunkSize: 8,
			})
			if !interrupted.Load() {
				t.Fatal("did not close the connection after reserving the first staging file")
			}
			if tc.chunkFails {
				if wsproto.CloseCode(err) != 1011 {
					t.Errorf("push after a failed chunk: %v\nstderr: %s", err, warn)
				}
				requireFixtureEntries(t, remote)
				return
			}
			if err != nil {
				t.Errorf("push after lost reservation: %v\nstderr: %s", err, warn)
			} else {
				requireFixture(t, remote, file, content)
			}
			requireFixtureEntries(t, remote, file)
		})
	}
}

func TestSyncPullResumesSubThresholdFallbackPart(t *testing.T) {
	h := newSyncHarness(t)
	const file = "data.bin"
	sum := sha256.Sum256([]byte(file + "\x001"))
	part := fmt.Sprintf(".bruny-%x.bruny-part", sum[:16])
	content := []byte("verified prefix and remaining data")
	const prefix = len("verified prefix")
	dst := t.TempDir()
	writeFixture(t, h.home, file, content, 0644, fixtureTime)
	writeFixture(t, dst, part, content[:prefix], 0644, fixtureTime)
	h.mustTransfer(false, file, dst, filesync.Options{})
	requireFixture(t, dst, file, content)
	absentFixture(t, dst, part)
	rangeStart := fmt.Sprintf("tail -c +%d ", prefix+1)
	if got := h.scriptCount(func(script string) bool { return strings.Contains(script, rangeStart) }); got != 1 {
		t.Errorf("found %d transfers starting at the verified prefix, want 1", got)
	}
}

func TestSyncDryRunCreatesEmptyDestination(t *testing.T) {
	t.Run("push", func(t *testing.T) {
		h := newSyncHarness(t)
		out := h.mustTransfer(true, t.TempDir()+"/", "missing folder/", filesync.Options{DryRun: true, Machine: "box"})
		if !strings.HasPrefix(out, "create box:~/missing folder/\n") {
			t.Errorf("dry run should plan directory creation, got %q", out)
		}
		absentFixture(t, h.home, "missing folder")
	})
	t.Run("pull", func(t *testing.T) {
		h := newSyncHarness(t)
		if err := os.Mkdir(fixturePath(h.home, "empty"), 0755); err != nil {
			t.Fatal(err)
		}
		dst := fixturePath(t.TempDir(), "missing folder")
		out := h.mustTransfer(false, "empty/", dst, filesync.Options{DryRun: true})
		if !strings.HasPrefix(out, "create "+filepath.ToSlash(dst)+"/\n") {
			t.Errorf("dry run should plan directory creation, got %q", out)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("dry run modified %q: %v", dst, err)
		}
	})
}

func testSyncResume(t *testing.T, chunk, size int64) {
	t.Helper()
	h := newSyncHarness(t)
	source, pulled := t.TempDir(), t.TempDir()
	remote := fixturePath(h.home, "large")
	const name = "blob.bin"
	const part = name + ".bruny-part"

	src := fixturePath(source, name)
	writeLargeSyncFixture(t, src, chunk, size)
	wantHash := fileHash(t, src)

	opts := filesync.Options{BigThreshold: chunk / 2, ChunkSize: chunk}
	for _, push := range []bool{true, false} {
		label, dst := "pull", pulled
		from, to := "large/", pulled+"/"
		isChunk := func(script string) bool { return strings.Contains(script, "tail -c ") }
		if push {
			label, dst = "push", remote
			from, to = source+"/", "large/"
			isChunk = func(script string) bool { return strings.Contains(script, "oflag=seek_bytes") }
		}
		ok := t.Run(label, func(t *testing.T) {
			old := []byte("previous version")
			writeFixture(t, dst, name, old, 0644, fixtureTime.Add(-time.Hour))
			const completedChunks = 2
			h.interrupt(isChunk, completedChunks+1, 1011, "test connection interrupted")
			_, _, err := h.transfer(push, from, to, opts)
			if err == nil || !strings.Contains(err.Error(), "test connection interrupted") {
				t.Fatalf("sync after interrupted chunk: %v", err)
			}
			requireFixture(t, dst, name, old)
			if got := statFixture(t, dst, part).Size(); got != completedChunks*chunk {
				t.Fatalf("partial file size = %d, want %d", got, completedChunks*chunk)
			}
			before := h.scriptCount(isChunk)
			h.interrupt(isChunk, 1, wsproto.CodeMachineMoved, "machine moved")
			h.mustTransfer(push, from, to, opts)
			want := (size+chunk-1)/chunk - completedChunks + 1 // Includes the 4002 retry.
			if got := int64(h.scriptCount(isChunk) - before); got != want {
				t.Errorf("resume transferred %d chunks, want %d", got, want)
			}
			absentFixture(t, dst, part)
			if got := fileHash(t, fixturePath(dst, name)); got != wantHash {
				t.Errorf("completed file SHA-256 = %x, want %x", got, wantHash)
			}
			info := statFixture(t, dst, name)
			if info.Size() != size || !info.ModTime().Truncate(time.Second).Equal(fixtureTime) {
				t.Errorf("completed file size=%d mtime=%v, want %d and %v", info.Size(), info.ModTime(), size, fixtureTime)
			}
		})
		if !ok {
			return
		}
	}
}

func writeLargeSyncFixture(t *testing.T, path string, chunk, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	// Distinct offsets catch repeated or misaligned ranges. Zero-filled gaps
	// keep the compressed transfer small for the multi-GiB fixtures.
	for offset := int64(0); offset < size; offset += chunk {
		marker := fmt.Appendf(nil, "%012d", offset)
		if _, err := f.WriteAt(marker[:min(int64(len(marker)), size-offset)], offset); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fixtureTime, fixtureTime); err != nil {
		t.Fatal(err)
	}
}

func TestSyncIntegrationLinuxModesAndLinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux mode bits and symlinks")
	}
	h := newSyncHarness(t)
	source, pulled := t.TempDir(), t.TempDir()
	remote := fixturePath(h.home, "links")
	modes := map[string]os.FileMode{"bin/run": 0751, "bin/locked": 0440}
	for name, mode := range modes {
		writeFixture(t, source, name, []byte(name+"\n"), mode, fixtureTime)
	}
	links := map[string]string{"launcher": "bin/run", "programs": "bin", "dangling": "missing"}
	for name, target := range links {
		if err := os.Symlink(target, fixturePath(source, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(fixturePath(source, "bin"), 0750); err != nil {
		t.Fatal(err)
	}
	h.mustTransfer(true, source+"/", "links/", filesync.Options{})
	h.mustTransfer(false, "links/", pulled+"/", filesync.Options{})
	for _, base := range []string{remote, pulled} {
		for name, mode := range modes {
			if perm := statFixture(t, base, name).Mode().Perm(); perm != mode {
				t.Errorf("%s in %s mode = %04o, want %04o", name, base, perm, mode)
			}
			requireFixture(t, base, name, []byte(name+"\n"))
		}
		if mode := statFixture(t, base, "bin").Mode().Perm(); mode != 0750 {
			t.Errorf("bin in %s mode = %04o, want 0750", base, mode)
		}
		for name, target := range links {
			got, err := os.Readlink(fixturePath(base, name))
			if err != nil || got != target {
				t.Errorf("readlink %s in %s = %q, %v, want %q", name, base, got, err, target)
			}
		}
	}

	const changed = "bin/run"
	if err := os.Chmod(fixturePath(source, changed), 0740); err != nil {
		t.Fatal(err)
	}
	h.mustTransfer(true, source+"/", "links/", filesync.Options{})
	h.mustTransfer(false, "links/", pulled+"/", filesync.Options{})
	for _, base := range []string{remote, pulled} {
		if mode := statFixture(t, base, changed).Mode().Perm(); mode != 0740 {
			t.Errorf("%s in %s mode after chmod = %04o, want 0740", changed, base, mode)
		}
	}
}

func TestSyncIntegrationInvalidRemoteNames(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a remote filesystem that can store names illegal on Windows")
	}
	h := newSyncHarness(t)
	dst := t.TempDir()
	remote := fixturePath(h.home, "names")
	names := []string{"CON", "a:b", "bad-\xff", "trailing.", "name\twith-tab",
		"ReadMe", "README", "ordinary"}
	for _, name := range names {
		writeFixture(t, remote, name, []byte(name), 0644, fixtureTime)
	}
	old := []byte("keep this until validation succeeds")
	writeFixture(t, dst, "old", old, 0644, fixtureTime)
	opts := filesync.Options{Delete: true}
	_, warn, err := h.transfer(false, "names/", dst+"/", opts)
	if err == nil {
		t.Fatal("pull accepted NTFS-illegal names")
	}
	diagnostics := err.Error() + "\n" + warn
	for _, want := range []string{"CON", "a:b", `bad-\xff`, "trailing.", `name\twith-tab`, "--exclude"} {
		if !strings.Contains(diagnostics, want) {
			t.Errorf("validation diagnostics lack %q: %s", want, diagnostics)
		}
	}
	requireFixture(t, dst, "old", old)
	absentFixture(t, dst, "ordinary")
	absentFixture(t, dst, "ReadMe")

	opts.Exclude = []string{"CON", "a:b", "bad-*", "trailing.", "name*with-tab"}
	h.mustTransfer(false, "names/", dst+"/", opts)
	absentFixture(t, dst, "old")
	for _, name := range names[5:] {
		requireFixture(t, dst, name, []byte(name))
	}
}

func TestSyncIntegrationWindowsCrossSideCase(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires case-insensitive Windows paths")
	}
	h := newSyncHarness(t)
	local, remote := t.TempDir(), fixturePath(h.home, "case")
	data := []byte("new contents")
	writeFixture(t, remote, "ReadMe", data, 0644, fixtureTime)
	writeFixture(t, local, "README", []byte("earlier contents"), 0644, fixtureTime.Add(-time.Hour))
	h.mustTransfer(false, "case/", local+"/", filesync.Options{Delete: true})
	entries, err := os.ReadDir(local)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !strings.EqualFold(entries[0].Name(), "README") {
		t.Fatalf("unexpected destination entries: %v", entries)
	}
	requireFixture(t, local, entries[0].Name(), data)
}
