package cli

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

func lastWS(t *testing.T, fb *fakebruny.Server) *fakebruny.WSSession {
	t.Helper()
	ss := fb.Sessions()
	if len(ss) == 0 {
		t.Fatal("no WebSocket session")
	}
	s := ss[len(ss)-1]
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("session did not finish")
	}
	return s
}

func TestExecRunsAndPropagatesStatus(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	r := h.run("exec", "box", "echo hi")
	r.want(t, 0)
	if r.stdout != "hi\n" || r.stderr != "" {
		t.Fatalf("stdout %q stderr %q", r.stdout, r.stderr)
	}
	s := lastWS(t, h.fb)
	if s.Command != "echo hi" || !strings.HasPrefix(s.Header.Get("User-Agent"), "bruny-cli/") {
		t.Fatalf("command %q headers %v", s.Command, s.Header)
	}

	r = h.run("exec", "box", "exit 7")
	if r.code != 7 || r.stderr != "" {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
	r = h.run("exec", "box", "stderr boom")
	if r.code != 3 || r.stderr != "boom" || r.stdout != "" {
		t.Fatalf("%+v", r)
	}
}

func TestExecArgumentsAreQuotedAndJoined(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.run("exec", "box", "--", "printf", "%s\n", "it's", "a b", "").want(t, 0)
	if got, want := lastWS(t, h.fb).Command, `'printf' '%s`+"\n"+`' 'it'\''s' 'a b' ''`; got != want {
		t.Fatalf("command %q, want %q", got, want)
	}
	// Options after NAME belong to the command.
	h.run("exec", "box", "ls", "-la", "--no-wake").want(t, 0, "ran: 'ls' -la --no-wake")
}

func TestExecStdin(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.stdin = "line 1\r\nline 2\x00\xff"
	r := h.run("exec", "box", "cat")
	r.want(t, 0)
	if r.stdout != h.stdin {
		t.Fatalf("stdout %q", r.stdout)
	}
	// A terminal stdin is not forwarded, but EOF still is.
	h.tty = true
	r = h.run("exec", "box", "cat")
	r.want(t, 0)
	if r.stdout != "" {
		t.Fatalf("terminal input was forwarded: %q", r.stdout)
	}
	s := lastWS(t, h.fb)
	msgs := s.Messages()
	if len(msgs) != 1 || msgs[0].Text() != `{"eof":true}` || s.Header.Get("X-Bruny-EOF") != "1" {
		t.Fatalf("messages %+v", msgs)
	}
}

func TestExecUsage(t *testing.T) {
	h := newHarness(t)
	h.run("exec").want(t, 2, "name the machine")
	h.run("exec", "box").want(t, 2, "give the command")
	h.run("exec", "box", "--").want(t, 2, "give the command")
	h.run("exec", "--bogus", "box", "x").want(t, 2, "unknown option")
	h.run("exec", "-h").want(t, 0, "usage: bruny exec [--no-wake] NAME [--] COMMAND")
}

func TestExecMissingExitAndCloseReason(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.run("exec", "box", "noexit").want(t, 1, "before the command reported its exit status")
	h.run("exec", "box", "close 4003 Paused by its owner.").want(t, 1, "the machine paused: Paused by its owner.")
}

func TestAutoWake(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("box", "default-4g")

	h.fb.SetVMStatus(id, "stopped", true)
	h.run("exec", "--no-wake", "box", "echo hi").want(t, 1, `box is paused, and --no-wake was given. "bruny resume box" starts it`)
	if len(h.fb.Sessions()) != 0 {
		t.Fatal("connected despite --no-wake")
	}

	r := h.run("exec", "box", "echo hi")
	r.want(t, 0)
	if r.stdout != "hi\n" {
		t.Fatalf("stdout %q", r.stdout)
	}
	if lastBody(t, h.fb, "POST", "/v1/vms/"+id+"/wake") == nil {
		t.Fatal("no wake request")
	}

	h.fb.SetVMStatus(id, "stopped", false)
	h.run("exec", "box", "echo hi").want(t, 1, "auto-wake is off")
	h.run("ssh", "box", "--no-wake").want(t, 1, "--no-wake was given")
	h.run("attach", "--no-wake", "box").want(t, 1, "--no-wake was given")
}

func TestExecNotRunningFromServer(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("box", "default-4g")
	h.fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/exec", Status: 409, Code: "not_running", Message: "The machine is not running."})
	h.run("exec", "box", "true").want(t, 1, `box is not running. "bruny resume box" starts it`)
}

// scriptTerm is a Terminal for CLI tests.
type scriptTerm struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	mu     sync.Mutex
	out    bytes.Buffer
	closes int
	dumb   bool
}

func newScriptTerm() *scriptTerm {
	pr, pw := io.Pipe()
	return &scriptTerm{r: pr, w: pw}
}

func (s *scriptTerm) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *scriptTerm) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}
func (s *scriptTerm) Size() wsproto.Size           { return wsproto.Size{Cols: 90, Rows: 33} }
func (s *scriptTerm) Resizes() <-chan wsproto.Size { return nil }
func (s *scriptTerm) Dumb() bool                   { return s.dumb }
func (s *scriptTerm) Close() error                 { s.mu.Lock(); s.closes++; s.mu.Unlock(); return nil }
func (s *scriptTerm) output() string               { s.mu.Lock(); defer s.mu.Unlock(); return s.out.String() }
func (s *scriptTerm) typeAfterOpen(fb *fakebruny.Server, keys ...string) {
	go func() {
		fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool {
			return len(ss) > 0 && len(ss[len(ss)-1].Messages()) > 0
		})
		for _, k := range keys {
			_, _ = s.w.Write([]byte(k))
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

func TestSSHShell(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.fb.WS.ShellGreeting = []byte("$ ")
	term := newScriptTerm()
	h.term = term
	term.typeAfterOpen(h.fb, "uname\r", "exit\r")
	h.run("ssh", "box").want(t, 0)
	s := lastWS(t, h.fb)
	if s.Kind != "shell" {
		t.Fatalf("kind %s", s.Kind)
	}
	msgs := s.Messages()
	if msgs[0].Text() != `{"resize":[90,33]}` {
		t.Fatalf("first message %q", msgs[0].Data)
	}
	if term.output() != "$ " || term.closes == 0 {
		t.Fatalf("output %q closes %d", term.output(), term.closes)
	}
}

func TestSSHForwardsEscapeSequence(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	term := newScriptTerm()
	defer term.w.Close()
	h.term = term
	term.typeAfterOpen(h.fb, "~", ".", "\rexit\r")
	h.run("ssh", "box").want(t, 0)
	var input []byte
	for _, m := range lastWS(t, h.fb).Messages() {
		if m.Binary {
			input = append(input, m.Data...)
		}
	}
	if string(input) != "~.\rexit\r" {
		t.Fatalf("SSH input %q", input)
	}
}

func TestAttachNewThenResumed(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.fb.WS.ShellGreeting = []byte("ready\r\n")

	term := newScriptTerm()
	h.term = term
	h.stderrTTY = true
	term.typeAfterOpen(h.fb, "echo hi\r", "~", ".")
	r := h.run("attach", "box")
	r.want(t, 0)
	want := "Started a new session on box.\r\n" + `Left box's session running. "bruny attach box" or the dashboard picks it up.` + "\n"
	if r.stderr != want || r.stdout != "" || term.output() != "ready\r\n" {
		t.Fatalf("stdout %q, stderr %q, terminal %q", r.stdout, r.stderr, term.output())
	}
	s := lastWS(t, h.fb)
	if code, _ := s.ClientClose(); code != 1000 {
		t.Fatalf("client close %d, want 1000", code)
	}

	term2 := newScriptTerm()
	h.term = term2
	h.stderrTTY = false
	term2.typeAfterOpen(h.fb, "exit\r")
	r = h.run("attach", "box")
	r.want(t, 0)
	if r.stderr != "Resumed the session on box, started 1h30m ago.\nThe session on box ended.\n" || r.stdout != "" || term2.output() != "echo hi\rready\r\n" {
		t.Fatalf("stdout %q, stderr %q, terminal %q", r.stdout, r.stderr, term2.output())
	}
}

func TestAttachDumbModeNoEscape(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	term := newScriptTerm()
	term.dumb = true
	h.term = term
	go func() {
		h.fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool { return len(ss) > 0 && len(ss[0].Messages()) > 0 })
		_, _ = term.w.Write([]byte("~.\r"))
		time.Sleep(50 * time.Millisecond)
		_ = term.w.Close() // EOF detaches
	}()
	h.run("attach", "box").want(t, 0, "Left box's session running.")
	var keys []byte
	for _, m := range lastWS(t, h.fb).Messages() {
		if m.Binary {
			keys = append(keys, m.Data...)
		}
	}
	if string(keys) != "~.\r" {
		t.Fatalf("dumb mode must not scan escapes; sent %q", keys)
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"":          "''",
		"ls":        "ls",
		"-la":       "-la",
		"a/b.c:d=e": "a/b.c:d=e",
		"a b":       "'a b'",
		"it's":      `'it'\''s'`,
		"$HOME":     "'$HOME'",
		`"q"`:       `'"q"'`,
		"é":         "'é'",
		"a\nb":      "'a\nb'",
		"*.go":      "'*.go'",
		"~":         "'~'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
	if got := joinCommand([]string{"echo $HOME | wc -c"}); got != "echo $HOME | wc -c" {
		t.Errorf("a single argument must pass as written, got %q", got)
	}
	// Several arguments: the command word is always quoted, so reserved
	// words and assignments name a command.
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"if", "true"}, `'if' true`},
		{[]string{"time", "ls", "-l"}, `'time' ls -l`},
		{[]string{"FOO=bar", "env"}, `'FOO=bar' env`},
		{[]string{"!", "true"}, `'!' true`},
		{[]string{"echo", "a b", ""}, `'echo' 'a b' ''`},
		{[]string{"it's", "x"}, `'it'\''s' x`},
		{[]string{"/bin/ls", "-la", "/tmp"}, `'/bin/ls' -la /tmp`},
	} {
		if got := joinCommand(c.argv); got != c.want {
			t.Errorf("joinCommand(%q) = %q, want %q", c.argv, got, c.want)
		}
	}
}

func TestSessionNote(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if got := sessionNote("box", wsproto.SessionNote{}, now); got != "Started a new session on box." {
		t.Fatal(got)
	}
	for d, want := range map[time.Duration]string{
		30 * time.Second:               "30s",
		5 * time.Minute:                "5m",
		90 * time.Minute:               "1h30m",
		50 * time.Hour:                 "2d",
		-time.Second /* clock skew */ : "0s",
	} {
		got := sessionNote("box", wsproto.SessionNote{Resumed: true, Started: now.Add(-d)}, now)
		if got != "Resumed the session on box, started "+want+" ago." {
			t.Errorf("%v: %s", d, got)
		}
	}
}
