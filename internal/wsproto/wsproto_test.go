package wsproto

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

const key = "abx_ws_test"

func setup(t *testing.T) (*fakebruny.Server, *Dialer, string) {
	t.Helper()
	fb := fakebruny.New(key)
	t.Cleanup(fb.Close)
	id := fb.AddVM("box", "default-4g")
	d := &Dialer{BaseURL: fb.URL, APIKey: key, UserAgent: "bruny-cli/test", HTTP: fb.Client()}
	return fb, d, id
}

func lastSession(t *testing.T, fb *fakebruny.Server) *fakebruny.WSSession {
	t.Helper()
	ss := fb.Sessions()
	if len(ss) == 0 {
		t.Fatal("no session reached the server")
	}
	s := ss[len(ss)-1]
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("server session did not finish")
	}
	return s
}

func texts(msgs []fakebruny.WSMsg) []string {
	var out []string
	for _, m := range msgs {
		if !m.Binary {
			out = append(out, m.Text())
		}
	}
	return out
}

func binary(msgs []fakebruny.WSMsg) []byte {
	var out []byte
	for _, m := range msgs {
		if m.Binary {
			out = append(out, m.Data...)
		}
	}
	return out
}

func TestExecHeaderFastPath(t *testing.T) {
	fb, d, id := setup(t)
	var out, errb bytes.Buffer
	code, tr, err := d.ExecTrace(context.Background(), id, ExecOptions{Command: "echo hi", Stdout: &out, Stderr: &errb})
	if err != nil || code != 0 || out.String() != "hi\n" || errb.Len() != 0 {
		t.Fatalf("code %d err %v out %q err %q", code, err, out.String(), errb.String())
	}
	if !tr.HeaderSent || !tr.HeaderAccepted {
		t.Fatalf("trace %+v", tr)
	}
	s := lastSession(t, fb)
	if s.Header.Get("X-Bruny-Command") != "ZWNobyBoaQ==" || s.Header.Get("X-Bruny-EOF") != "1" {
		t.Fatalf("headers %v", s.Header)
	}
	if s.Header.Get("Authorization") != "Bearer "+key || s.Header.Get("User-Agent") != "bruny-cli/test" {
		t.Fatalf("auth/user-agent headers %v", s.Header)
	}
	// No command message: only the mandatory eof.
	if got := texts(s.Messages()); len(got) != 1 || got[0] != `{"eof":true}` {
		t.Fatalf("messages %q", got)
	}
}

func TestExecHeaderNotAccepted(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.AcceptHeaderCommand = false
	var out bytes.Buffer
	code, tr, err := d.ExecTrace(context.Background(), id, ExecOptions{Command: "echo hi", Stdout: &out, Stderr: io.Discard})
	if err != nil || code != 0 || out.String() != "hi\n" {
		t.Fatalf("code %d err %v out %q", code, err, out.String())
	}
	if !tr.HeaderSent || tr.HeaderAccepted {
		t.Fatalf("trace %+v", tr)
	}
	got := texts(lastSession(t, fb).Messages())
	if len(got) != 2 || got[0] != `{"command":"echo hi"}` || got[1] != `{"eof":true}` {
		t.Fatalf("messages %q", got)
	}
}

func TestExecCommandHeaderBoundary(t *testing.T) {
	// Include multibyte characters to distinguish byte length from rune count.
	payload := "a" + strings.Repeat("é", 2045)
	for _, c := range []struct {
		name, payload string
		header        bool
	}{
		{"4096 bytes", payload, true},
		{"4097 bytes", payload + "a", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fb, d, id := setup(t)
			cmd := "echo " + c.payload
			var out bytes.Buffer
			code, err := d.Exec(context.Background(), id, ExecOptions{Command: cmd, Stdout: &out})
			if err != nil || code != 0 || out.String() != c.payload+"\n" {
				t.Fatalf("code %d, err %v, stdout length %d", code, err, out.Len())
			}
			s := lastSession(t, fb)
			header := s.Header.Get("X-Bruny-Command")
			msgs := s.Messages()
			if c.header {
				if header != base64.StdEncoding.EncodeToString([]byte(cmd)) || len(msgs) != 1 || msgs[0].Binary || msgs[0].Text() != `{"eof":true}` {
					t.Fatalf("header length %d, received %d frames, want command header and EOF frame", len(header), len(msgs))
				}
				return
			}
			want := `{"command":"` + cmd + `"}`
			if header != "" || len(msgs) != 2 || msgs[0].Binary || msgs[0].Text() != want || msgs[1].Binary || msgs[1].Text() != `{"eof":true}` {
				t.Fatalf("header length %d, received %d frames, want command frame followed by EOF", len(header), len(msgs))
			}
		})
	}
}

func TestExecTooLong(t *testing.T) {
	fb, d, id := setup(t)
	_, err := d.Exec(context.Background(), id, ExecOptions{Command: strings.Repeat("x", 65*1024), Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("err %v", err)
	}
	if len(fb.Sessions()) != 0 {
		t.Fatal("a session was opened for an over-long command")
	}
}

func TestExecExitCodesAndStreams(t *testing.T) {
	_, d, id := setup(t)
	for _, c := range []struct {
		cmd       string
		code      int
		out, errs string
	}{
		{"exit 0", 0, "", ""},
		{"exit 7", 7, "", ""},
		{"exit 255", 255, "", ""},
		{"exit 130", 130, "", ""},
		{"stderr oops", 3, "", "oops"},
	} {
		var out, errb bytes.Buffer
		code, err := d.Exec(context.Background(), id, ExecOptions{Command: c.cmd, Stdout: &out, Stderr: &errb})
		if err != nil || code != c.code || out.String() != c.out || errb.String() != c.errs {
			t.Errorf("%s: code %d err %v out %q stderr %q", c.cmd, code, err, out.String(), errb.String())
		}
	}
}

func TestExecBinarySafe(t *testing.T) {
	_, d, id := setup(t)
	var out bytes.Buffer
	if _, err := d.Exec(context.Background(), id, ExecOptions{Command: "binary", Stdout: &out, Stderr: io.Discard}); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 0, 260)
	for i := 0; i < 256; i++ {
		want = append(want, byte(i))
	}
	want = append(want, "\r\n\n"...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("output was changed: %d bytes", out.Len())
	}
}

func TestExecStdinChunkedAndEOF(t *testing.T) {
	fb, d, id := setup(t)
	in := make([]byte, 100*1024+7)
	_, _ = rand.Read(in)
	var out bytes.Buffer
	code, tr, err := d.ExecTrace(context.Background(), id, ExecOptions{Command: "cat", Stdin: bytes.NewReader(in), Stdout: &out, Stderr: io.Discard})
	if err != nil || code != 0 || !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("code %d err %v, %d bytes back", code, err, out.Len())
	}
	if !tr.HeaderAccepted {
		t.Fatal("short command should use the header")
	}
	s := lastSession(t, fb)
	if s.Header.Get("X-Bruny-EOF") != "" {
		t.Fatal("X-Bruny-EOF must not be sent when stdin is forwarded")
	}
	msgs := s.Messages()
	for _, m := range msgs {
		if m.Binary && len(m.Data) > MaxChunk {
			t.Fatalf("frame of %d bytes", len(m.Data))
		}
	}
	if last := msgs[len(msgs)-1]; last.Binary || last.Text() != `{"eof":true}` {
		t.Fatalf("last message %q", last.Data)
	}
	if !bytes.Equal(binary(msgs), in) {
		t.Fatal("stdin bytes differ")
	}
}

func TestExecEmptyStdinStillSendsEOF(t *testing.T) {
	fb, d, id := setup(t)
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "cat", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
	if err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if got := texts(lastSession(t, fb).Messages()); len(got) != 1 || got[0] != `{"eof":true}` {
		t.Fatalf("messages %q", got)
	}
}

func TestExecLargeOutput(t *testing.T) {
	_, d, id := setup(t)
	var out bytes.Buffer
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "big 900000", Stdout: &out, Stderr: io.Discard})
	if err != nil || code != 0 || out.Len() != 900000 {
		t.Fatalf("code %d err %v len %d", code, err, out.Len())
	}
}

func TestExecMissingExit(t *testing.T) {
	_, d, id := setup(t)
	var out bytes.Buffer
	_, err := d.Exec(context.Background(), id, ExecOptions{Command: "noexit", Stdout: &out, Stderr: io.Discard})
	if !errors.Is(err, ErrNoExit) {
		t.Fatalf("err %v", err)
	}
	if out.String() != "partial\n" {
		t.Fatalf("output before the close was lost: %q", out.String())
	}
}

func TestExecCloseCodes(t *testing.T) {
	_, d, id := setup(t)
	for _, code := range []int{4000, 4001, 4002, 4003, 4004} {
		reason := "reason text for the user"
		_, err := d.Exec(context.Background(), id, ExecOptions{Command: "close " + itoa(code) + " " + reason, Stdout: io.Discard, Stderr: io.Discard})
		var ce *CloseError
		if !errors.As(err, &ce) || ce.Code != code || ce.Reason != reason {
			t.Fatalf("code %d: err %v", code, err)
		}
		if !strings.Contains(err.Error(), reason) {
			t.Fatalf("reason not shown: %v", err)
		}
		if (code == 4001 || code == 4002) != ce.Retryable() {
			t.Fatalf("code %d retryable %v", code, ce.Retryable())
		}
	}
}

func TestExecFirstMessageNotCommand(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.AcceptHeaderCommand = false
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"exec": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		s.Close(4004, "The first message must be the command.")
	}}
	_, err := d.Exec(context.Background(), id, ExecOptions{Command: "true", Stdout: io.Discard, Stderr: io.Discard})
	if CloseCode(err) != 4004 || !strings.Contains(err.Error(), "first message") {
		t.Fatalf("err %v", err)
	}
}

func TestExecInterruptClosesNormally(t *testing.T) {
	fb, d, id := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool { return len(ss) == 1 && len(ss[0].Messages()) > 0 })
		cancel()
	}()
	start := time.Now()
	_, err := d.Exec(ctx, id, ExecOptions{Command: "hang", Stdout: io.Discard, Stderr: io.Discard})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("interrupt took %v", el)
	}
	s := lastSession(t, fb)
	if c, _ := s.ClientClose(); c != 1000 {
		t.Fatalf("client close code %d, want 1000", c)
	}
}

func TestExecAnswersPings(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.PingInterval = 15 * time.Millisecond
	fb.WS.Exec = func(cmd string, stdin []byte) fakebruny.ExecResult {
		time.Sleep(300 * time.Millisecond)
		return fakebruny.ExecResult{Stdout: []byte("done\n")}
	}
	var out bytes.Buffer
	if code, err := d.Exec(context.Background(), id, ExecOptions{Command: "slow", Stdout: &out, Stderr: io.Discard}); err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if p := lastSession(t, fb).Pongs(); p < 3 {
		t.Fatalf("only %d pongs", p)
	}
}

func TestUpgradeErrors(t *testing.T) {
	fb, d, id := setup(t)
	paused := fb.AddVM("sleepy", "default-4g")
	fb.SetVMStatus(paused, "stopped", true)

	check := func(name string, err error, status int, code string) {
		t.Helper()
		var ae *api.Error
		if !errors.As(err, &ae) || ae.Status != status || ae.Code != code {
			t.Fatalf("%s: err %#v", name, err)
		}
		if ae.Message == "" {
			t.Fatalf("%s: no message", name)
		}
	}
	bad := *d
	bad.APIKey = "wrong"
	_, err := bad.Exec(context.Background(), id, ExecOptions{Command: "true", Stdout: io.Discard, Stderr: io.Discard})
	check("401", err, 401, "unauthenticated")
	_, err = d.Exec(context.Background(), "nope", ExecOptions{Command: "true", Stdout: io.Discard, Stderr: io.Discard})
	check("404", err, 404, "not_found")
	_, err = d.Exec(context.Background(), paused, ExecOptions{Command: "true", Stdout: io.Discard, Stderr: io.Discard})
	check("409", err, 409, "not_running")
	err = d.Tunnel(context.Background(), id, 23, strings.NewReader(""), io.Discard)
	check("403", err, 403, "port_not_allowed")
	fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/shell", Status: 503, Code: "host_unreachable", Message: "The host cannot be reached."})
	_, err = d.Terminal(context.Background(), id, newFakeTerm(80, 24), TermOptions{Endpoint: Shell})
	check("503", err, 503, "host_unreachable")
	fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/exec", Status: 400, Code: "invalid_command", Message: "Bad command."})
	_, err = d.Exec(context.Background(), id, ExecOptions{Command: "true", Stdout: io.Discard, Stderr: io.Discard})
	check("400", err, 400, "invalid_command")
}

func TestRefusesPlainHTTP(t *testing.T) {
	d := &Dialer{BaseURL: "http://example.com", APIKey: key}
	_, err := d.Exec(context.Background(), "x", ExecOptions{Command: "true"})
	if !api.IsCode(err, "insecure_url") {
		t.Fatalf("err %v", err)
	}
}

func TestRefusesCrossOriginRedirect(t *testing.T) {
	var hits int
	var mu sync.Mutex
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redir.Close()
	d := &Dialer{BaseURL: redir.URL, APIKey: key, HTTP: redir.Client()}
	_, err := d.Exec(context.Background(), "x", ExecOptions{Command: "true"})
	if !errors.Is(err, api.ErrUnsafeRedirect) {
		t.Fatalf("err %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatal("the key followed the redirect")
	}
}

// fakeTerm is a Terminal backed by a pipe and a buffer.
type fakeTerm struct {
	r    *io.PipeReader
	w    *io.PipeWriter
	mu   sync.Mutex
	out  bytes.Buffer
	size Size
	rs   chan Size
}

func newFakeTerm(c, r int) *fakeTerm {
	pr, pw := io.Pipe()
	return &fakeTerm{r: pr, w: pw, size: Size{c, r}, rs: make(chan Size, 4)}
}

func (f *fakeTerm) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f *fakeTerm) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.out.Write(p)
}
func (f *fakeTerm) Size() Size           { return f.size }
func (f *fakeTerm) Resizes() <-chan Size { return f.rs }
func (f *fakeTerm) Output() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.out.String()
}
func (f *fakeTerm) typeIn(s string) { _, _ = f.w.Write([]byte(s)) }

func waitMsgs(t *testing.T, fb *fakebruny.Server, n int) []fakebruny.WSMsg {
	t.Helper()
	var msgs []fakebruny.WSMsg
	ok := fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool {
		if len(ss) == 0 {
			return false
		}
		msgs = ss[len(ss)-1].Messages()
		return len(msgs) >= n
	})
	if !ok {
		t.Fatalf("server saw %d messages, want %d", len(msgs), n)
	}
	return msgs
}

// waitOutput waits until the terminal shows exactly want.
func waitOutput(t *testing.T, term *fakeTerm, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for term.Output() != want {
		if time.Now().After(deadline) {
			t.Fatalf("terminal shows %q, want %q", term.Output(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestShellResizeFirstThenKeys(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.ShellGreeting = []byte("$ ")
	term := newFakeTerm(100, 30)
	// Type ahead before the session is open.
	go term.typeIn("ls\r")
	type res struct {
		r   TermResult
		err error
	}
	done := make(chan res, 1)
	go func() {
		r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell, Escape: true})
		done <- res{r, err}
	}()
	msgs := waitMsgs(t, fb, 2)
	if msgs[0].Binary || msgs[0].Text() != `{"resize":[100,30]}` {
		t.Fatalf("first message %q", msgs[0].Data)
	}
	term.rs <- Size{100, 30} // unchanged: not resent
	term.rs <- Size{120, 40}
	waitMsgs(t, fb, 3)
	term.typeIn("exit\r")
	r := <-done
	if r.err != nil || !r.r.Ended {
		t.Fatalf("result %+v err %v", r.r, r.err)
	}
	msgs = lastSession(t, fb).Messages()
	var resizes []string
	for _, m := range msgs {
		if !m.Binary {
			resizes = append(resizes, m.Text())
		}
	}
	if strings.Join(resizes, " ") != `{"resize":[100,30]} {"resize":[120,40]}` {
		t.Fatalf("resizes %q", resizes)
	}
	if string(binary(msgs)) != "ls\rexit\r" {
		t.Fatalf("keys %q", binary(msgs))
	}
	if term.Output() != "$ " {
		t.Fatalf("output %q", term.Output())
	}
}

func TestShellEscapeDetach(t *testing.T) {
	fb, d, id := setup(t)
	term := newFakeTerm(80, 24)
	done := make(chan TermResult, 1)
	go func() {
		r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell, Escape: true})
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	waitMsgs(t, fb, 1)
	term.typeIn("~~x\r")
	term.typeIn("~")
	term.typeIn(".ignored")
	var r TermResult
	select {
	case r = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no detach")
	}
	if !r.Detached {
		t.Fatalf("result %+v", r)
	}
	s := lastSession(t, fb)
	if got := string(binary(s.Messages())); got != "~x\r" {
		t.Fatalf("sent %q", got)
	}
	if c, _ := s.ClientClose(); c != 1000 {
		t.Fatalf("close %d", c)
	}
}

func TestShellInputEOFDetaches(t *testing.T) {
	_, d, id := setup(t)
	term := newFakeTerm(80, 24)
	_ = term.w.Close()
	r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell})
	if err != nil || !r.Detached {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestShellAbnormalClose(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"shell": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		s.Close(4003, "Paused for inactivity. Reconnecting wakes it.")
	}}
	_, err := d.Terminal(context.Background(), id, newFakeTerm(80, 24), TermOptions{Endpoint: Shell})
	if CloseCode(err) != 4003 || !strings.Contains(err.Error(), "Reconnecting wakes it.") {
		t.Fatalf("err %v", err)
	}
}

func TestShellCtrlCForwardedAndCancel(t *testing.T) {
	fb, d, id := setup(t)
	term := newFakeTerm(80, 24)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := d.Terminal(ctx, id, term, TermOptions{Endpoint: Shell, Escape: true})
		done <- err
	}()
	waitMsgs(t, fb, 1)
	term.typeIn("\x03")
	waitMsgs(t, fb, 2)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	s := lastSession(t, fb)
	if got := binary(s.Messages()); string(got) != "\x03" {
		t.Fatalf("sent %q", got)
	}
	if c, _ := s.ClientClose(); c != 1000 {
		t.Fatalf("close %d", c)
	}
}

func TestAttachNotesAndEnd(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.ShellGreeting = []byte("hello\r\n")

	var notes []SessionNote
	var mu sync.Mutex
	note := func(n SessionNote) { mu.Lock(); notes = append(notes, n); mu.Unlock() }

	// First attach: a new session. Type something, then detach.
	term := newFakeTerm(80, 24)
	done := make(chan TermResult, 1)
	go func() {
		r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Attach, Escape: true, Note: note})
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	waitMsgs(t, fb, 1)
	term.typeIn("echo hi\r")
	waitMsgs(t, fb, 2)
	// The greeting must reach the terminal before detaching, or ~. can
	// race it (CI flake).
	waitOutput(t, term, "hello\r\n")
	term.typeIn("~.")
	if r := <-done; !r.Detached {
		t.Fatalf("%+v", r)
	}
	if out := term.Output(); out != "hello\r\n" {
		t.Fatalf("output %q (OSC must be stripped)", out)
	}

	// Second attach: resumed, with scrollback; then end the session.
	term2 := newFakeTerm(80, 24)
	end := make(chan struct{})
	done2 := make(chan TermResult, 1)
	go func() {
		r, err := d.Terminal(context.Background(), id, term2, TermOptions{Endpoint: Attach, Escape: true, Note: note, End: end})
		if err != nil {
			t.Error(err)
		}
		done2 <- r
	}()
	waitMsgs(t, fb, 1)
	waitOutput(t, term2, "echo hi\rhello\r\n")
	close(end)
	if r := <-done2; !r.Ended {
		t.Fatalf("%+v", r)
	}
	if out := term2.Output(); out != "echo hi\rhello\r\n" {
		t.Fatalf("output %q", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notes) != 2 || notes[0].Resumed || !notes[1].Resumed || notes[1].Started.IsZero() {
		t.Fatalf("notes %+v", notes)
	}
	if ago := time.Since(notes[1].Started); ago < 89*time.Minute || ago > 91*time.Minute {
		t.Fatalf("started %v ago", ago)
	}
	got := texts(lastSession(t, fb).Messages())
	if got[len(got)-1] != `{"end":true}` {
		t.Fatalf("messages %q", got)
	}
}

func TestTunnel(t *testing.T) {
	fb, d, id := setup(t)
	in := make([]byte, 200*1024)
	_, _ = rand.Read(in)
	var out bytes.Buffer
	if err := d.Tunnel(context.Background(), id, 0, bytes.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("got %d bytes back", out.Len())
	}
	s := lastSession(t, fb)
	if s.Query.Get("port") != "22" {
		t.Fatalf("query %v", s.Query)
	}
	msgs := s.Messages()
	for _, m := range msgs {
		if m.Binary && len(m.Data) > MaxChunk {
			t.Fatalf("frame of %d bytes", len(m.Data))
		}
	}
	if last := msgs[len(msgs)-1]; last.Text() != `{"eof":true}` {
		t.Fatalf("last %q", last.Data)
	}
}

// TestTunnelHalfClose checks that output after {"eof":true} still arrives.
func TestTunnelHalfClose(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": func(s *fakebruny.WSSession) {
		for {
			m, err := s.Recv()
			if err != nil {
				return
			}
			if !m.Binary {
				var e struct{ EOF bool }
				if json.Unmarshal(m.Data, &e) == nil && e.EOF {
					time.Sleep(50 * time.Millisecond)
					_ = s.SendBinary([]byte("SSH-2.0-late\r\n"))
					s.Close(1000, "")
					return
				}
			}
		}
	}}
	var out bytes.Buffer
	if err := d.Tunnel(context.Background(), id, 22, strings.NewReader("hello"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "SSH-2.0-late\r\n" {
		t.Fatalf("out %q", out.String())
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
