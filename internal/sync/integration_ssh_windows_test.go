package sync_test

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	filesync "github.com/kyzer1023/bruny-windows-cli/internal/sync"
)

func TestSyncT3dWindowsToLinuxSSH(t *testing.T) {
	host := os.Getenv("BRUNY_T3D_SSH")
	if host == "" {
		t.Skip("set BRUNY_T3D_SSH to an OpenSSH host alias")
	}
	tmpDir := os.Getenv("BRUNY_T3D_TMPDIR")
	if tmpDir == "" {
		tmpDir = "/tmp"
	}
	if !path.IsAbs(tmpDir) || strings.ContainsAny(tmpDir, "\x00\r\n") || strings.Contains(tmpDir+"/", "/../") {
		t.Fatalf("BRUNY_T3D_TMPDIR must be an absolute POSIX directory without '..' components or line breaks: %q", tmpDir)
	}
	workspacePrefix := path.Join(tmpDir, "bruny-t3d.")
	ssh, err := exec.LookPath("ssh.exe")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=15"}
	if config := os.Getenv("BRUNY_T3D_SSH_CONFIG"); config != "" {
		args = append(args, "-F", config)
	}
	args = append(args, "--", host)
	run := func(ctx context.Context, script string, stdin []byte) fakebruny.ExecResult {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		command := "LC_ALL=C sh -c " + quoteT3dShell(script)
		cmd := exec.CommandContext(ctx, ssh, append(args, command)...)
		cmd.WaitDelay = 2 * time.Second
		return runSyncCommand(cmd, stdin)
	}
	setup := run(t.Context(), `set -e
test "$(uname -s)" = Linux
for tool in find tar gzip dd stat touch xargs flock sha256sum; do
	command -v "$tool" >/dev/null
done
mktemp -d -- `+quoteT3dShell(workspacePrefix+"XXXXXXXXXX"), nil)
	root := strings.TrimSuffix(string(setup.Stdout), "\n")
	suffix, inWorkspace := strings.CutPrefix(root, workspacePrefix)
	if setup.Exit != 0 || !inWorkspace || !regexp.MustCompile(`^[a-zA-Z0-9]{10}$`).MatchString(suffix) {
		t.Fatalf("create Linux SSH workspace: exit %d, stdout %q, stderr %s", setup.Exit, setup.Stdout, setup.Stderr)
	}
	t.Cleanup(func() {
		// testing.T cancels its context before running cleanup.
		result := run(context.WithoutCancel(t.Context()), "rm -rf -- "+quoteT3dShell(root), nil)
		if result.Exit != 0 {
			t.Errorf("cleaning up Linux SSH workspace %q: exit %d: %s", root, result.Exit, result.Stderr)
		}
	})
	for _, scenario := range []struct {
		name string
		test func(*testing.T, *syncHarness, string)
	}{
		{"preflight", testT3dPreflight},
		{"modes-and-links", testT3dModesAndLinks},
		{"resume", testT3dResume},
	} {
		if !t.Run(scenario.name, func(t *testing.T) {
			h := newExecSyncHarness(t, func(script string, stdin []byte) fakebruny.ExecResult {
				return run(t.Context(), "cd "+quoteT3dShell(root)+" || exit 1\n"+script, stdin)
			})
			scenario.test(t, h, root)
		}) {
			return
		}
	}
}

func quoteT3dShell(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

type t3dTreeEntry struct {
	mode  os.FileMode
	mtime int64
	hash  [32]byte
}

func t3dSnapshot(t *testing.T, dir string) map[string]t3dTreeEntry {
	t.Helper()
	tree := make(map[string]t3dTreeEntry)
	err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		entry := t3dTreeEntry{mode: info.Mode(), mtime: info.ModTime().UnixNano()}
		if entry.mode.IsRegular() {
			entry.hash = fileHash(t, path)
		}
		tree[rel] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func testT3dPreflight(t *testing.T, h *syncHarness, root string) {
	h.remoteScript(`set -e
mkdir names
cd names
printf 'fresh contents' > ordinary.txt
printf 'new file' > new.txt
touch -- ReadMe README CON 'a:b' 'trailing.' "$(printf 'bad-\377')"
`)
	local := t.TempDir()
	for _, name := range []string{"ordinary.txt", "stale.txt", "nested/keep.txt"} {
		writeFixture(t, local, name, []byte("previous contents of "+name), 0644, fixtureTime)
	}
	// Set directory mtimes after all fixture files are closed.
	for _, name := range []string{"nested", "."} {
		if err := os.Chtimes(fixturePath(local, name), fixtureTime, fixtureTime); err != nil {
			t.Fatal(err)
		}
	}
	before := t3dSnapshot(t, local)
	for name, entry := range before {
		if want := fixtureTime.UnixNano(); entry.mtime != want {
			t.Fatalf("preflight fixture %q mtime = %d ns, want %d ns", name, entry.mtime, want)
		}
	}
	expectRejected := func(opts filesync.Options, diagnostics ...string) {
		t.Helper()
		_, warn, err := h.transfer(false, root+"/names/", local, opts)
		if err == nil {
			t.Fatal("pull accepted invalid or colliding names")
		}
		message := err.Error() + "\n" + warn
		for _, want := range diagnostics {
			if !strings.Contains(message, want) {
				t.Errorf("preflight diagnostic missing %q: %s", want, message)
			}
		}
		if after := t3dSnapshot(t, local); !maps.Equal(before, after) {
			t.Fatalf("rejected pull changed the destination tree\nbefore: %v\nafter:  %v", before, after)
		}
	}
	opts := filesync.Options{Delete: true}
	expectRejected(opts, `"CON"`, `"a:b"`, `"trailing."`, `"bad-\xff"`, "case collisions", `"ReadMe"`, `"README"`)
	opts.Exclude = []string{"CON", "a:b", "trailing.", "bad-*"}
	expectRejected(opts, "case collisions", `"ReadMe"`, `"README"`)

	h.remoteScript("rm -- names/README")
	h.mustTransfer(false, root+"/names/", local, opts)
	requireFixture(t, local, "ordinary.txt", []byte("fresh contents"))
	requireFixture(t, local, "new.txt", []byte("new file"))
	absentFixture(t, local, "stale.txt")
	absentFixture(t, local, "nested")
}

func testT3dModesAndLinks(t *testing.T, h *syncHarness, root string) {
	h.remoteScript(`set -e
mkdir -p modes/bin
cd modes
printf 'first version' > bin/program
printf 'read only' > bin/locked
chmod 0440 bin/locked
ln -s bin/program launcher
ln -s bin tools
`)
	local := t.TempDir()
	locked := fixturePath(local, "bin/locked")
	t.Cleanup(func() {
		if err := os.Chmod(locked, 0644); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
	})
	h.mustTransfer(false, root+"/modes/", local, filesync.Options{})
	if mode := statFixture(t, local, "bin/locked").Mode().Perm(); mode != 0444 {
		t.Errorf("pulled read-only file has Windows mode %04o, want 0444", mode)
	}
	for name, target := range map[string]string{"launcher": "bin/program", "tools": "bin"} {
		got, err := os.Readlink(fixturePath(local, name))
		if err != nil || filepath.ToSlash(got) != target {
			t.Fatalf("pulled link %s points to %q, want %q: %v (Windows needs Developer Mode or symlink privileges)", name, got, target, err)
		}
	}
	requireFixture(t, local, "launcher", []byte("first version"))
	requireFixture(t, local, "tools/locked", []byte("read only"))

	dest := root + "/pushed-modes/"
	h.mustTransfer(true, local+"/", dest, filesync.Options{})
	h.remoteScript(`set -e
cd pushed-modes
test "$(readlink launcher)" = bin/program
test "$(readlink tools)" = bin
test "$(cat launcher)" = 'first version'
test "$(cat tools/locked)" = 'read only'
test "$(stat -c %a bin/locked)" = 444
chmod 0700 bin
`)
	writeFixture(t, local, "bin/program", []byte("updated contents"), 0644, fixtureTime)
	h.mustTransfer(true, local+"/", dest, filesync.Options{})
	h.remoteScript(`set -e
cd pushed-modes
test "$(cat bin/program)" = 'updated contents'
test "$(stat -c %a bin)" = 700
`)
}

func testT3dResume(t *testing.T, h *syncHarness, root string) {
	const (
		chunk        int64 = 256 << 20
		size         int64 = (2 << 30) + 13
		offset             = 2 * chunk
		remaining          = int((size+chunk-1)/chunk - offset/chunk)
		name               = "blob.bin"
		part               = name + ".bruny-part"
		old                = "previous version"
		disconnected       = "T3d connection interrupted"
	)
	source, pulled := t.TempDir(), t.TempDir()
	src := fixturePath(source, name)
	writeLargeSyncFixture(t, src, chunk, size)
	wantHash := fileHash(t, src)
	remote := root + "/large/"
	opts := filesync.Options{BigThreshold: chunk, ChunkSize: chunk}
	h.remoteScript(`set -e
mkdir large
printf 'previous version' > large/blob.bin
`)
	writeFixture(t, pulled, name, []byte(old), 0644, fixtureTime.Add(-time.Hour))

	for _, direction := range []string{"push", "pull"} {
		push := direction == "push"
		from, to := remote, pulled
		chunkCommand, resumeCommand := "tail -c +", fmt.Sprintf("tail -c +%d ", offset+1)
		if push {
			from, to = source+"/", remote
			chunkCommand, resumeCommand = "oflag=seek_bytes", fmt.Sprintf("\noffset=%d\n", offset)
		}
		isChunk := func(script string) bool { return strings.Contains(script, chunkCommand) }
		isResume := func(script string) bool { return isChunk(script) && strings.Contains(script, resumeCommand) }
		h.interrupt(isChunk, int(offset/chunk)+1, 1011, disconnected)
		_, warn, err := h.transfer(push, from, to, opts)
		if err == nil || !strings.Contains(err.Error(), disconnected) {
			t.Fatalf("%s interruption: %v\n%s", direction, err, warn)
		}
		if push {
			if got := h.remoteScript(fmt.Sprintf("head -c %d -- large/%s", len(old)+1, name)); got != old {
				t.Fatalf("interrupted push replaced the old file: %q", got)
			}
			if got := strings.TrimSpace(h.remoteScript("stat -c %s large/" + part)); got != fmt.Sprint(offset) {
				t.Fatalf("remote partial size = %s, want %d", got, offset)
			}
		} else {
			requireFixture(t, pulled, name, []byte(old))
			if got := statFixture(t, pulled, part).Size(); got != offset {
				t.Fatalf("local partial size = %d, want %d", got, offset)
			}
		}

		beforeChunks, beforeResume := h.scriptCount(isChunk), h.scriptCount(isResume)
		h.mustTransfer(push, from, to, opts)
		if chunks, resumes := h.scriptCount(isChunk)-beforeChunks, h.scriptCount(isResume)-beforeResume; chunks != remaining || resumes != 1 {
			t.Fatalf("%s resume sent %d chunks and used offset %d %d times, want %d chunks and one use", direction, chunks, offset, resumes, remaining)
		}
		if push {
			got := strings.Fields(h.remoteScript(`set -e
cd large
test ! -e blob.bin.bruny-part
stat -c %s blob.bin
sha256sum blob.bin
`))
			if len(got) != 3 || got[0] != fmt.Sprint(size) || got[1] != fmt.Sprintf("%x", wantHash) {
				t.Fatalf("resumed remote file stat and digest: %v, want size %d and SHA-256 %x", got, size, wantHash)
			}
		} else {
			absentFixture(t, pulled, part)
			if got := statFixture(t, pulled, name).Size(); got != size {
				t.Errorf("resumed local size = %d, want %d", got, size)
			}
			if got := fileHash(t, fixturePath(pulled, name)); got != wantHash {
				t.Fatalf("resumed local SHA-256 = %x, want %x", got, wantHash)
			}
		}
		t.Logf("%s resumed at %d bytes, transferred %d remaining chunks, verified %d bytes with SHA-256 %x",
			direction, offset, remaining, size, wantHash)
	}
}
