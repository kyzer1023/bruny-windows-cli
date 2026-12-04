//go:build windows

package testpty

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

// T3a (PLAN §3.1): the real bruny.exe, built with -tags testhooks, runs
// inside a real pseudoconsole and talks to fakebruny over loopback http.

const apiKey = "abx_conpty_test"

var (
	buildOnce sync.Once
	buildErr  error
	binDir    string
)

// goTool finds the go command that is running this test: "go test" puts its
// GOROOT in the environment, so the binaries are built with the same
// toolchain. Otherwise the go on PATH is used.
func goTool() string {
	if r := os.Getenv("GOROOT"); r != "" {
		if p := filepath.Join(r, "bin", "go.exe"); fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// binaries builds bruny.exe and consolemode.exe once.
func binaries(t *testing.T) (bruny, helper string) {
	t.Helper()
	buildOnce.Do(func() {
		binDir, buildErr = os.MkdirTemp("", "bruny-t3a-")
		if buildErr != nil {
			return
		}
		for _, b := range []struct{ out, pkg string }{
			{"bruny.exe", "github.com/kyzer1023/bruny-windows-cli/cmd/bruny"},
			{"consolemode.exe", "github.com/kyzer1023/bruny-windows-cli/internal/testpty/consolemode"},
		} {
			cmd := exec.Command(goTool(), "build", "-tags", "testhooks", "-o", filepath.Join(binDir, b.out), b.pkg)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
			if out, err := cmd.CombinedOutput(); err != nil {
				buildErr = fmt.Errorf("go build %s: %v\n%s", b.pkg, err, out)
				return
			}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return filepath.Join(binDir, "bruny.exe"), filepath.Join(binDir, "consolemode.exe")
}

type rig struct {
	t      *testing.T
	fb     *fakebruny.Server
	pty    *PTY
	bruny  string
	helper string
	home   string
	procs  []*Proc
}

func newRig(t *testing.T, cols, rows int) *rig {
	t.Helper()
	bruny, helper := binaries(t)
	fb := fakebruny.NewHTTP(apiKey)
	t.Cleanup(fb.Close)
	fb.AddVM("box", "default-4g")
	p, err := New(cols, rows)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, fb: fb, pty: p, bruny: bruny, helper: helper, home: t.TempDir()}
	t.Cleanup(func() {
		for _, pr := range r.procs {
			if pr.Running() {
				pr.Kill()
			}
		}
		p.Close()
		if t.Failed() {
			t.Logf("pseudoconsole output:\n%q", p.Raw())
		}
	})
	return r
}

// env is a minimal environment: the system variables Windows networking
// needs, plus bruny's own, so the developer's real key and config are
// never used.
func (r *rig) env(extra ...string) []string {
	var env []string
	for _, k := range []string{"SystemRoot", "SystemDrive", "WINDIR", "PATH", "TEMP", "TMP", "COMSPEC", "PATHEXT"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	env = append(env,
		"USERPROFILE="+r.home, "HOME="+r.home,
		"BRUNY_CONFIG="+filepath.Join(r.home, "config.json"),
		"BRUNY_URL="+r.fb.URL, "BRUNY_API_KEY="+apiKey, "NO_COLOR=1")
	return append(env, extra...)
}

func (r *rig) start(flags uint32, env []string, args ...string) *Proc {
	r.t.Helper()
	pr, err := r.pty.Start(append([]string{r.bruny}, args...), env, flags)
	if err != nil {
		r.t.Fatal(err)
	}
	r.procs = append(r.procs, pr)
	return pr
}

func (r *rig) wait(pr *Proc, d time.Duration) int {
	r.t.Helper()
	code, err := pr.Wait(d)
	if err != nil {
		r.t.Fatalf("waiting for pid %d: %v", pr.Pid, err)
	}
	return code
}

// modes runs consolemode report in this pseudoconsole.
func (r *rig) modes(name string) map[string]any {
	r.t.Helper()
	file := filepath.Join(r.home, name+".json")
	pr, err := r.pty.Start([]string{r.helper, "report", file}, r.env(), 0)
	if err != nil {
		r.t.Fatal(err)
	}
	if code := r.wait(pr, 10*time.Second); code != 0 {
		r.t.Fatalf("consolemode exit %d", code)
	}
	return readModes(r.t, file)
}

func readModes(t *testing.T, file string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if e, ok := m["err"]; ok {
		t.Fatalf("consolemode: %v", e)
	}
	return m
}

// session waits for the n-th WebSocket session to have at least msgs
// messages and returns it.
func (r *rig) session(n, msgs int) *fakebruny.WSSession {
	r.t.Helper()
	var s *fakebruny.WSSession
	ok := r.fb.WaitWS(15*time.Second, func(ss []*fakebruny.WSSession) bool {
		if len(ss) < n {
			return false
		}
		s = ss[n-1]
		return len(s.Messages()) >= msgs
	})
	if !ok {
		got := 0
		if s != nil {
			got = len(s.Messages())
		}
		r.t.Fatalf("session %d: %d messages, want %d", n, got, msgs)
	}
	return s
}

func keys(s *fakebruny.WSSession) []byte {
	var b []byte
	for _, m := range s.Messages() {
		if m.Binary {
			b = append(b, m.Data...)
		}
	}
	return b
}

func resizes(s *fakebruny.WSSession) []string {
	var out []string
	for _, m := range s.Messages() {
		if !m.Binary && strings.HasPrefix(m.Text(), `{"resize"`) {
			out = append(out, m.Text())
		}
	}
	return out
}

// waitKeys waits until the session has received want as keystrokes.
func (r *rig) waitKeys(s *fakebruny.WSSession, want []byte) {
	r.t.Helper()
	ok := r.fb.WaitWS(10*time.Second, func([]*fakebruny.WSSession) bool { return bytes.HasSuffix(keys(s), want) })
	if !ok {
		r.t.Fatalf("keys %q, want suffix %q", keys(s), want)
	}
}

func (r *rig) write(s string) {
	r.t.Helper()
	if err := r.pty.Write(s); err != nil {
		r.t.Fatal(err)
	}
}

func TestConPTYShell(t *testing.T) {
	r := newRig(t, 100, 30)
	r.fb.WS.ShellGreeting = []byte("$ héllo 😀 from-remote\r\n")
	pr := r.start(0, r.env(), "ssh", "box")

	// Type ahead before the session is open: plain keys queue in the
	// console input buffer and must still follow the initial resize.
	r.write("zq")
	s := r.session(1, 2)
	msgs := s.Messages()
	if msgs[0].Binary || msgs[0].Text() != `{"resize":[100,30]}` {
		t.Fatalf("first message %q, want the initial resize", msgs[0].Data)
	}
	r.waitKeys(s, []byte("zq"))

	// Remote output renders, including UTF-8 split by nothing in between.
	if !r.pty.WaitFor("héllo 😀 from-remote", 10*time.Second) {
		t.Fatal("remote output not shown")
	}

	// Ctrl+C is a keystroke, not a signal.
	r.write("\x03")
	r.waitKeys(s, []byte{0x03})
	time.Sleep(200 * time.Millisecond)
	if !pr.Running() {
		t.Fatal("Ctrl+C stopped bruny")
	}

	// Ctrl+Z is a keystroke too (not EOF).
	r.write("\x1a")
	r.waitKeys(s, []byte{0x1a})

	// Emoji (a surrogate pair in the console) and a BMP accent.
	r.write("😀é")
	r.waitKeys(s, []byte("😀é"))

	// Resizing the pseudoconsole sends a new resize.
	if err := r.pty.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	ok := r.fb.WaitWS(10*time.Second, func([]*fakebruny.WSSession) bool {
		rs := resizes(s)
		return len(rs) > 0 && rs[len(rs)-1] == `{"resize":[120,40]}`
	})
	if !ok {
		t.Fatalf("resizes %q", resizes(s))
	}

	// SSH forwards tilde sequences as typed at the start of a line.
	r.write("\r~~x")
	r.waitKeys(s, []byte("\r~~x"))
	r.write("\r~.")
	r.waitKeys(s, []byte("\r~."))

	// No local echo: nothing we typed appears on the screen.
	for _, typed := range []string{"zq", "~~x", "~."} {
		if r.pty.Contains(typed) {
			t.Fatalf("typed %q was echoed locally", typed)
		}
	}

	r.write("\rexit\r")
	if code := r.wait(pr, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestConPTYAttach(t *testing.T) {
	r := newRig(t, 100, 30)
	// The fake replays keystrokes ending in CR. Start the greeting on a new
	// line so it cannot overwrite the replay before ConPTY renders that row.
	r.fb.WS.ShellGreeting = []byte("\r\nattach-greeting\r\n")

	pr := r.start(0, r.env(), "attach", "box")
	s := r.session(1, 1)
	if !r.pty.WaitFor("Started a new session on box.", 10*time.Second) || !r.pty.WaitFor("attach-greeting", 5*time.Second) {
		t.Fatal("banner or output missing")
	}
	r.write("echo hi\r")
	r.waitKeys(s, []byte("echo hi\r"))
	r.write("~.")
	if code := r.wait(pr, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	waitClose(t, s)
	if got := string(keys(s)); got != "echo hi\r" {
		t.Fatalf("attach input %q", got)
	}
	if !r.pty.WaitFor(`Left box's session running. "bruny attach box" or the dashboard picks it up.`, 5*time.Second) {
		t.Fatal("no detach message")
	}

	// Keep the console for keystrokes and remote output while capturing stderr.
	stderrPath := filepath.Join(r.home, "attach-stderr.txt")
	scriptPath := filepath.Join(r.home, "attach.cmd")
	script := `@"%TEST_BRUNY_EXE%" attach box 2>"%TEST_ATTACH_STDERR%"` + "\r\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	pr, err = r.pty.Start([]string{filepath.Join(systemDir, "cmd.exe"), "/d", "/c", scriptPath},
		r.env("TEST_BRUNY_EXE="+r.bruny, "TEST_ATTACH_STDERR="+stderrPath), 0)
	if err != nil {
		t.Fatal(err)
	}
	r.procs = append(r.procs, pr)
	s = r.session(2, 1)
	if !r.pty.WaitFor("echo hi", 10*time.Second) {
		t.Fatal("resumed scrollback missing")
	}
	r.write("~.")
	if code := r.wait(pr, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	waitClose(t, s)
	stderr, err := os.ReadFile(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	const banner = "Resumed the session on box, started 1h30m ago."
	if !strings.HasPrefix(string(stderr), banner+"\n") || r.pty.Contains(banner) {
		t.Fatalf("resumed banner should appear only on stderr, got %q", stderr)
	}
	// The OSC 5379 header never reaches the terminal.
	if raw := r.pty.Raw(); strings.Contains(raw, "5379") || strings.Contains(raw, "bruny-session") {
		t.Fatalf("OSC 5379 leaked into the terminal: %q", raw)
	}
}

// TestConPTYRestore checks, inside the same pseudoconsole, that the input
// and output modes and both code pages are back to what they were after
// bruny leaves raw mode in each way it can.
func TestConPTYRestore(t *testing.T) {
	for _, how := range []string{"normal", "panic", "panic-output", "panic-input", "ctrl-break", "close-pseudoconsole"} {
		t.Run(how, func(t *testing.T) {
			r := newRig(t, 100, 30)
			before := r.modes("before")

			env := r.env()
			var flags uint32
			switch how {
			case "panic":
				env = r.env("BRUNY_TEST_PANIC=raw")
			case "panic-output":
				// The session's output goroutine panics on the first
				// remote output it writes.
				r.fb.WS.ShellGreeting = []byte("greeting\r\n")
				env = r.env("BRUNY_TEST_PANIC=output")
			case "panic-input":
				// The console reader goroutine panics on the first key.
				env = r.env("BRUNY_TEST_PANIC=input")
			case "ctrl-break":
				flags = windows.CREATE_NEW_PROCESS_GROUP
			}
			// For the close test a watcher attaches first: it waits for
			// bruny to exit after ClosePseudoConsole and then reads the
			// modes while the console still exists. (Attached after
			// bruny, its blocked CTRL_CLOSE handler would hold up bruny's.)
			watchFile := filepath.Join(r.home, "after.json")
			var watcher *Proc
			if how == "close-pseudoconsole" {
				hp, err := r.pty.Start([]string{r.helper, "watch", watchFile}, r.env(), 0)
				if err != nil {
					t.Fatal(err)
				}
				r.procs = append(r.procs, hp)
				watcher = hp
				waitFile(t, watchFile+".ready")
			}
			pr := r.start(flags, env, "ssh", "box")

			if point, ok := strings.CutPrefix(how, "panic"); ok {
				// "panic": the hook panics on the main goroutine right
				// after the initial resize. "panic-output"/"panic-input":
				// a worker goroutine panics mid-session.
				point = strings.TrimPrefix(point, "-")
				if point == "" {
					point = "raw"
				}
				if point == "input" {
					r.session(1, 1)
					r.write("k")
				}
				if code := r.wait(pr, 15*time.Second); code != 2 {
					t.Fatalf("exit %d, want 2 (panic)", code)
				}
				if !r.pty.WaitFor("bruny test hook: "+point, 5*time.Second) {
					t.Fatal("panic message not shown")
				}
				assertSame(t, before, r.modes("after"))
				return
			}

			s := r.session(1, 1)
			// Make sure the input reader is live before ending the session.
			r.write("k")
			r.waitKeys(s, []byte("k"))

			switch how {
			case "normal":
				// Control: while the session runs the console really is in
				// raw mode, so "restored" below is a meaningful check.
				during := r.modes("during")
				const rawIn = windows.ENABLE_VIRTUAL_TERMINAL_INPUT | windows.ENABLE_WINDOW_INPUT | windows.ENABLE_EXTENDED_FLAGS
				if during["in"] != float64(rawIn) || during["cp"] != float64(65001) || during["out_cp"] != float64(65001) {
					t.Fatalf("modes during the session %v, want raw input and UTF-8", during)
				}
				if uint32(during["out"].(float64))&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
					t.Fatalf("VT processing off during the session: %v", during)
				}
				r.write("\rexit\r")
				if code := r.wait(pr, 10*time.Second); code != 0 {
					t.Fatalf("exit %d", code)
				}
			case "ctrl-break":
				hp, err := r.pty.Start([]string{r.helper, "break", strconv.Itoa(int(pr.Pid))}, r.env(), 0)
				if err != nil {
					t.Fatal(err)
				}
				if code := r.wait(hp, 10*time.Second); code != 0 {
					t.Fatalf("consolemode break exit %d", code)
				}
				if code := r.wait(pr, 10*time.Second); code != 130 {
					t.Fatalf("exit %d, want 130", code)
				}
			case "close-pseudoconsole":
				if err := os.WriteFile(watchFile+".pid", []byte(strconv.Itoa(int(pr.Pid))), 0o600); err != nil {
					t.Fatal(err)
				}
				waitFile(t, watchFile+".watching")
				start := time.Now()
				go r.pty.Close()
				if _, err := pr.Wait(10 * time.Second); err != nil {
					t.Fatalf("bruny did not exit after ClosePseudoConsole: %v", err)
				}
				// Windows allows about 5 s; SPEC §6.1 budgets 500 ms.
				if el := time.Since(start); el > 500*time.Millisecond {
					t.Fatalf("bruny took %v to exit after ClosePseudoConsole", el)
				}
				t.Logf("bruny exited %v after ClosePseudoConsole", time.Since(start).Round(time.Millisecond))
				if _, err := watcher.Wait(10 * time.Second); err != nil {
					t.Fatalf("consolemode watch: %v", err)
				}
				waitClose(t, s)
				assertSame(t, before, readModes(t, watchFile))
				return
			}
			if how != "normal" {
				waitClose(t, s)
			}
			assertSame(t, before, r.modes("after"))
		})
	}
}

func waitFile(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !fileExists(name) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not appear", name)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitClose(t *testing.T, s *fakebruny.WSSession) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("server session still open")
	}
	if c, _ := s.ClientClose(); c != 1000 {
		t.Fatalf("client close code %d, want 1000", c)
	}
}

func assertSame(t *testing.T, before, after map[string]any) {
	t.Helper()
	for _, k := range []string{"in", "out", "cp", "out_cp"} {
		if before[k] != after[k] {
			t.Errorf("%s: before %v, after %v", k, before[k], after[k])
		}
	}
	t.Logf("modes before %v after %v", before, after)
}
