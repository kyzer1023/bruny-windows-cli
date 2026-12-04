package tools_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

type smokeHost struct {
	ready atomic.Bool

	mu                  sync.Mutex
	tokenPath           string
	anonymousPath       string
	anonymousCredential bool
}

func (h *smokeHost) start(t *testing.T, allowAnonymous bool) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.ready.Load() || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		query := r.URL.Query()
		if query.Get("_token") != "" {
			h.tokenPath = r.URL.Path
			http.SetCookie(w, &http.Cookie{Name: "smoke_session", Value: "fixture", Path: "/"})
		} else {
			h.anonymousPath = r.URL.Path
			h.anonymousCredential = h.anonymousCredential || query.Has("_token") ||
				len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Authorization")) != 0
			if !allowAnonymous {
				http.Error(w, "protected link", http.StatusForbidden)
				return
			}
		}
		fmt.Fprintln(w, "bruny-smoke-host")
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func (h *smokeHost) assertTraffic(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tokenPath == "" || h.anonymousPath != h.tokenPath {
		t.Errorf("expected tokenized and anonymous GETs to the same hosted link, got paths %q and %q", h.tokenPath, h.anonymousPath)
	}
	if h.anonymousCredential {
		t.Error("anonymous hosted-link GET included a token, cookie, or authorization header")
	}
}

type smokeAPIFault struct {
	scenario   smokeScenario
	execFailed *atomic.Bool
	existingVM map[string]any
	listReads  atomic.Int32
}

func (f *smokeAPIFault) start(t *testing.T, server *fakebruny.Server) string {
	t.Helper()
	if f.scenario != smokeMalformedList && f.scenario != smokeLateCreate {
		return server.URL
	}
	var createAccepted atomic.Bool
	next := server.Config.Handler
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vms" {
			next.ServeHTTP(w, r)
			return
		}
		switch {
		case r.Method == http.MethodGet && f.scenario == smokeMalformedList && f.execFailed.Load():
			f.listReads.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintln(w, `{}`)
			return
		case r.Method == http.MethodGet && createAccepted.Load():
			if f.listReads.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{f.existingVM}})
				return
			}
		case r.Method == http.MethodPost && f.scenario == smokeLateCreate:
			// Let the fake accept and provision the VM but withhold its ID from create.
			reply := httptest.NewRecorder()
			next.ServeHTTP(reply, r)
			var accepted struct {
				VM        map[string]json.RawMessage `json:"vm"`
				Operation json.RawMessage            `json:"operation"`
			}
			if err := json.Unmarshal(reply.Body.Bytes(), &accepted); err != nil || reply.Code != http.StatusCreated || len(accepted.VM["id"]) == 0 {
				t.Errorf("expected a successful fake create with a VM ID, got HTTP %d: %v", reply.Code, err)
				http.Error(w, "fake create did not return a VM ID", http.StatusInternalServerError)
				return
			}
			delete(accepted.VM, "id")
			createAccepted.Store(true)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(reply.Code)
			_ = json.NewEncoder(w).Encode(accepted)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

type smokeRemote struct {
	ctx       context.Context
	bash      string
	home      string
	hostReady *atomic.Bool

	mu    sync.Mutex
	modes map[string]int64
}

func newSmokeRemote(t *testing.T, hostReady *atomic.Bool) *smokeRemote {
	t.Helper()
	git, err := exec.LookPath("git.exe")
	if err != nil {
		t.Fatalf("Git for Windows is required for the offline remote shell: %v", err)
	}
	bash := filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "bash.exe")
	if _, err := os.Stat(bash); err != nil {
		bash = filepath.Join(filepath.Dir(git), "bash.exe")
		if _, err := os.Stat(bash); err != nil {
			t.Fatalf("Git for Windows bash: %v", err)
		}
	}
	return &smokeRemote{ctx: t.Context(), bash: bash, home: t.TempDir(), hostReady: hostReady, modes: make(map[string]int64)}
}

func (r *smokeRemote) run(script string, stdin []byte) fakebruny.ExecResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch {
	case script == "uname -a":
		return fakebruny.ExecResult{Stdout: []byte("Linux bruny-smoke-fixture 6.12.0 #1 SMP x86_64 GNU/Linux\n")}
	case script == "exit 7", script == "sha256sum", script == "echo bruny-smoke-wake":
		return fakebruny.RunExec(script, stdin)
	case script == `printf '%s\n' bruny-smoke-stdout; printf '%s\n' bruny-smoke-stderr >&2`:
		return fakebruny.ExecResult{Stdout: []byte("bruny-smoke-stdout\n"), Stderr: []byte("bruny-smoke-stderr\n")}
	case strings.Contains(script, "python3 -m http.server 8000"):
		r.hostReady.Store(true)
		return fakebruny.ExecResult{}
	case strings.Contains(script, `stat -c %a -- 'with space.txt' shebang.sh git-executable.txt`):
		return r.statModes()
	}

	// NTFS cannot represent the POSIX-only names. Keep the real directory
	// and ordinary files and append the other entries to its GNU listing.
	script = strings.ReplaceAll(script, `touch -- new.txt CON 'a:b' X x`, `touch -- new.txt`)
	res := r.runBash(script, stdin)
	if res.Exit != 0 {
		return res
	}
	if strings.Contains(script, `-sync/names'`) && bytes.HasPrefix(res.Stdout, []byte("BRUNY-SYNC\x00D\x00")) {
		for _, name := range []string{"CON", "a:b", "X", "x"} {
			res.Stdout = fmt.Appendf(res.Stdout, "f\t0\t1740000000.0000000000\t644\x00./%s\x00\x00", name)
		}
	}
	if strings.Contains(script, `tar -xpf "$stage/archive"`) {
		if err := r.rememberArchiveModes(script, stdin); err != nil {
			return fakebruny.ExecResult{Exit: 1, Stderr: []byte(err.Error())}
		}
	}
	return res
}

// Paths are stable in this serialized fixture. Evaluate directory identity
// inline to avoid hundreds of Windows Bash subshells in the deep tree.
var smokeDirectoryIdentity = strings.NewReplacer(
	`$(stat -c '%d:%i' -- "$component")`, `${PWD%/}/${component#./}`,
	`$(stat -c '%d:%i' -- .)`, `$PWD`,
)

func (r *smokeRemote) runBash(script string, stdin []byte) fakebruny.ExecResult {
	// Use a file so commands up to the WebSocket limit never hit the smaller
	// Windows command-line limit. Sync still gets the actual binary stdin.
	const prelude = `export PATH=/usr/bin:/bin:"$PATH"
HOME=$(cygpath -u "$HOME") || exit 1
TMPDIR=$HOME
export HOME TMPDIR
# Git for Windows lacks flock. This fixture already serializes all commands.
flock() { [ "$#" -eq 2 ] && [ "$1" = -x ] && [ "$2" = 3 ]; }
`
	filename := filepath.Join(r.home, "exec.sh")
	if err := os.WriteFile(filename, []byte(prelude+smokeDirectoryIdentity.Replace(script)+"\n"), 0600); err != nil {
		return fakebruny.ExecResult{Exit: 1, Stderr: []byte(err.Error())}
	}
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.bash, "--noprofile", "--norc", filepath.ToSlash(filename))
	cmd.Dir = r.home
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(smokeEnv(r.home), "BASH_ENV=", "LC_ALL=C.UTF-8", "MSYS2_ARG_CONV_EXCL=*", "MSYS=winsymlinks:sys")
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
	return fakebruny.ExecResult{Exit: code, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
}

var smokeArchiveMove = regexp.MustCompile(`"\$anchored_stage/([0-9]+)" '\./([^'\n]+)'`)

// MSYS chmod does not preserve POSIX mode bits on NTFS. Recover them from
// the actual archive sent by push, keyed by the staged member destination.
func (r *smokeRemote) rememberArchiveModes(script string, stdin []byte) error {
	archive, err := gzip.NewReader(bytes.NewReader(stdin))
	if err != nil {
		return err
	}
	defer archive.Close()
	destinations := make(map[string]string)
	for _, match := range smokeArchiveMove.FindAllStringSubmatch(script, -1) {
		destinations[match[1]] = match[2]
	}
	reader := tar.NewReader(archive)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if path := destinations[header.Name]; path != "" {
			r.modes[path] = header.Mode
		}
	}
}

func (r *smokeRemote) statModes() fakebruny.ExecResult {
	var stdout []byte
	for _, name := range []string{"with space.txt", "shebang.sh", "git-executable.txt"} {
		mode, ok := r.modes[name]
		if !ok {
			return fakebruny.ExecResult{Exit: 1, Stderr: []byte("missing pushed archive mode for " + name)}
		}
		stdout = fmt.Appendf(stdout, "%o\n", mode)
	}
	return fakebruny.ExecResult{Stdout: stdout}
}
