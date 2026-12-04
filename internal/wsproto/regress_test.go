package wsproto

import (
	"bufio"
	"bytes"
	"context"
	stdbinary "encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

// failingReader returns some data, then a read error that is not io.EOF.
type failingReader struct {
	data []byte
	done bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.done {
		f.done = true
		return copy(p, f.data), nil
	}
	return 0, errors.New("disk on fire")
}

// blockingReader blocks until CancelRead; it records that Read returned.
type blockingReader struct {
	cancel   chan struct{}
	once     sync.Once
	returned atomic.Bool
	canceler bool
}

func newBlocking(canceler bool) *blockingReader {
	return &blockingReader{cancel: make(chan struct{}), canceler: canceler}
}

func (b *blockingReader) Read(p []byte) (int, error) {
	<-b.cancel
	b.returned.Store(true)
	return 0, ErrReadCanceled
}

func (b *blockingReader) CancelRead() { b.once.Do(func() { close(b.cancel) }) }

// plainBlocking is a reader that cannot be cancelled.
type plainBlocking struct{ r *blockingReader }

func (p plainBlocking) Read(b []byte) (int, error) { return p.r.Read(b) }

func eofSent(s *fakebruny.WSSession) bool {
	for _, m := range s.Messages() {
		if !m.Binary && m.Text() == `{"eof":true}` {
			return true
		}
	}
	return false
}

// F1: a failed stdin read must not be reported to the machine as EOF.
func TestExecStdinReadErrorIsNotEOF(t *testing.T) {
	fb, d, id := setup(t)
	_, err := d.Exec(context.Background(), id, ExecOptions{Command: "cat", Stdin: &failingReader{data: []byte("partial")}, Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "reading standard input: disk on fire") {
		t.Fatalf("err %v", err)
	}
	s := lastSession(t, fb)
	if eofSent(s) {
		t.Fatal(`{"eof":true} was sent after a read error`)
	}
	if c, _ := s.ClientClose(); c != 1011 {
		t.Fatalf("client close %d, want 1011", c)
	}
	if string(binary(s.Messages())) != "partial" {
		t.Fatalf("stdin %q", binary(s.Messages()))
	}
}

func TestTunnelStdinReadErrorIsNotEOF(t *testing.T) {
	fb, d, id := setup(t)
	err := d.Tunnel(context.Background(), id, 22, &failingReader{data: []byte("SSH-2.0-x\r\n")}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "reading standard input") {
		t.Fatalf("err %v", err)
	}
	s := lastSession(t, fb)
	if eofSent(s) {
		t.Fatal(`{"eof":true} was sent after a read error`)
	}
	if c, _ := s.ClientClose(); c != 1011 {
		t.Fatalf("client close %d", c)
	}
}

// exitEarly answers with an exit status without waiting for stdin.
func exitEarly(code string) func(*fakebruny.WSSession) {
	return func(s *fakebruny.WSSession) {
		go func() {
			for {
				if _, err := s.Recv(); err != nil {
					return
				}
			}
		}()
		_ = s.SendBinary(append([]byte{1}, "early\n"...))
		_ = s.SendText(`{"exit":` + code + `}`)
		s.Close(1000, "")
	}
}

// F5: when the command exits while stdin is still blocked, the stdin
// worker is cancelled and joined before Exec returns.
func TestExecJoinsStdinOnRemoteExit(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"exec": exitEarly("4")}
	in := newBlocking(true)
	var out bytes.Buffer
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "head -c1", Stdin: in, Stdout: &out, Stderr: io.Discard})
	if err != nil || code != 4 || out.String() != "early\n" {
		t.Fatalf("code %d err %v out %q", code, err, out.String())
	}
	if !in.returned.Load() {
		t.Fatal("Exec returned while its stdin worker was still reading")
	}
}

func TestExecJoinsStdinOnCancel(t *testing.T) {
	fb, d, id := setup(t)
	in := newBlocking(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool { return len(ss) == 1 })
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := d.Exec(ctx, id, ExecOptions{Command: "hang", Stdin: in, Stdout: io.Discard, Stderr: io.Discard})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if !in.returned.Load() {
		t.Fatal("stdin worker still reading after cancel")
	}
}

func TestExecUncancelableStdinDoesNotHang(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"exec": exitEarly("0")}
	in := newBlocking(false)
	defer in.CancelRead()
	start := time.Now()
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "x", Stdin: plainBlocking{in}, Stdout: io.Discard, Stderr: io.Discard})
	if err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("took %v", el)
	}
}

// When the remote side ends first, a failed stdin write must give way to
// the exit status rather than an error.
func TestExecStdinWriteAfterExit(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"exec": exitEarly("0")}
	endless := strings.NewReader(strings.Repeat("y\n", 4<<20))
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "head -n1", Stdin: endless, Stdout: io.Discard, Stderr: io.Discard})
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
}

func TestTunnelJoinsStdin(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": func(s *fakebruny.WSSession) {
		_ = s.SendBinary([]byte("bye"))
		s.Close(1000, "")
	}}
	in := newBlocking(true)
	var out bytes.Buffer
	if err := d.Tunnel(context.Background(), id, 22, in, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "bye" || !in.returned.Load() {
		t.Fatalf("out %q, stdin returned %v", out.String(), in.returned.Load())
	}
}

// blockedTerm is a terminal whose output never drains.
type blockedTerm struct {
	*fakeTerm
	writing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockedTerm) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.writing) })
	<-b.release
	return len(p), nil
}

// F2: "~." detaches even when the terminal is blocked on output.
func TestDetachWithBlockedOutput(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.ShellGreeting = bytes.Repeat([]byte("x"), 4096)
	term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
	defer close(term.release)
	done := make(chan TermResult, 1)
	go func() {
		r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell, Escape: true})
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	select {
	case <-term.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("no output was written")
	}
	term.typeIn("~.")
	select {
	case r := <-done:
		if !r.Detached {
			t.Fatalf("%+v", r)
		}
	case <-time.After(OutputJoinTimeout + 3*time.Second):
		t.Fatal("detach hung on blocked output")
	}
}

func TestCancelWhileDetachingWithBlockedOutput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		detach func(*fakeTerm)
	}{
		{"escape", func(term *fakeTerm) { term.typeIn("~.") }},
		{"stdin EOF", func(term *fakeTerm) { _ = term.w.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fb, d, id := setup(t)
			fb.WS.ShellGreeting = []byte("hello")
			term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
			defer close(term.release)
			defer term.w.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := d.Terminal(ctx, id, term, TermOptions{Endpoint: Shell, Escape: true})
				done <- err
			}()
			select {
			case <-term.writing:
			case <-time.After(5 * time.Second):
				t.Fatal("terminal never received output")
			}
			tc.detach(term.fakeTerm)
			if code, _ := lastSession(t, fb).ClientClose(); code != CodeNormal {
				t.Fatalf("client close code = %d, want %d", code, CodeNormal)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Terminal error = %v, want context.Canceled", err)
				}
			case <-time.After(CancelBudget + 100*time.Millisecond):
				t.Fatal("terminal did not return within the cancellation budget")
			}
		})
	}
}

func TestCancelWhileDetachCloseAwaitsPeer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		detach func(*fakeTerm)
	}{
		{"escape", func(term *fakeTerm) { term.typeIn("~.") }},
		{"stdin EOF", func(term *fakeTerm) { _ = term.w.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closeSeen := make(chan struct{})
			peerDone := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				peer := &withholdingClosePeer{ResponseWriter: w}
				peerDone <- peer.waitForDisconnect(r, closeSeen)
			}))
			defer server.Close()
			d := Dialer{BaseURL: server.URL, CloseTimeout: 2 * time.Second}
			term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
			defer close(term.release)
			defer term.w.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := d.Terminal(ctx, "box", term, TermOptions{Endpoint: Shell, Escape: true})
				done <- err
			}()
			select {
			case <-term.writing:
			case err := <-peerDone:
				t.Fatalf("peer failed before sending output: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("terminal never received output")
			}
			tc.detach(term.fakeTerm)
			select {
			case <-closeSeen:
			case err := <-peerDone:
				t.Fatalf("peer failed before receiving the close frame: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("peer never received the close frame")
			}
			start := time.Now()
			cancel()
			// Allow for Windows scheduling while checking both the close slice
			// and the deadline shared by the close, output drain and return.
			const schedulingSlack = 75 * time.Millisecond
			closeDeadline := start.Add(CancelBudget*3/5 + schedulingSlack)
			deadline := time.NewTimer(time.Until(start.Add(CancelBudget + schedulingSlack)))
			defer deadline.Stop()
			select {
			case err := <-peerDone:
				if !errors.Is(err, io.EOF) {
					t.Fatalf("peer read after close frame = %v, want EOF", err)
				}
			case <-time.After(time.Until(closeDeadline)):
				t.Fatal("client did not abort the connection within the close slice")
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Terminal error = %v, want context.Canceled", err)
				}
			case <-deadline.C:
				t.Fatal("terminal did not return within the cancellation budget")
			}
		})
	}
}

// Read the close frame directly so websocket.Accept's automatic reply stays unsent.
type withholdingClosePeer struct {
	http.ResponseWriter
	netConn net.Conn
	stream  *bufio.ReadWriter
}

func (p *withholdingClosePeer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, stream, err := http.NewResponseController(p.ResponseWriter).Hijack()
	p.netConn, p.stream = conn, stream
	return conn, stream, err
}

func (p *withholdingClosePeer) waitForDisconnect(r *http.Request, closeSeen chan<- struct{}) error {
	conn, err := websocket.Accept(p, r, nil)
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	if err := p.netConn.SetReadDeadline(deadline); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if _, _, err := conn.Read(ctx); err != nil { // initial resize
		return err
	}
	if err := conn.Write(ctx, websocket.MessageBinary, []byte("hello")); err != nil {
		return err
	}
	var frame [8]byte // header, mask and two-byte status
	if _, err := io.ReadFull(p.stream, frame[:]); err != nil {
		return err
	}
	code := stdbinary.BigEndian.Uint16([]byte{frame[6] ^ frame[2], frame[7] ^ frame[3]})
	if frame[0] != 0x88 || frame[1] != 0x82 || code != CodeNormal {
		return fmt.Errorf("expected a masked normal close, got header %x and status %d", frame[:2], code)
	}
	close(closeSeen)
	_, err = p.stream.ReadByte()
	return err
}

// errTerm fails on Read.
type errTerm struct{ *fakeTerm }

func (e errTerm) Read([]byte) (int, error) { return 0, errors.New("console handle lost") }

// F3: a keyboard read error is a failure, not a clean detach.
func TestInputErrorIsNotDetach(t *testing.T) {
	_, d, id := setup(t)
	r, err := d.Terminal(context.Background(), id, errTerm{newFakeTerm(80, 24)}, TermOptions{Endpoint: Attach, Escape: true})
	if err == nil || r.Detached || !strings.Contains(err.Error(), "reading the keyboard: console handle lost") {
		t.Fatalf("result %+v err %v", r, err)
	}
}

// F5 for terminals: the input worker is cancelled and joined.
type cancelTerm struct {
	*fakeTerm
	in *blockingReader
}

func (c cancelTerm) Read(p []byte) (int, error) { return c.in.Read(p) }
func (c cancelTerm) CancelRead()                { c.in.CancelRead() }

func TestTerminalJoinsInputOnEnd(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"shell": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		s.Close(4000, "bye")
	}}
	term := cancelTerm{newFakeTerm(80, 24), newBlocking(true)}
	r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell})
	if err != nil || !r.Ended {
		t.Fatalf("%+v %v", r, err)
	}
	if !term.in.returned.Load() {
		t.Fatal("input worker still reading")
	}
}

// attachScript sends frames after the resize, then idles until closed.
func attachScript(frames ...string) func(*fakebruny.WSSession) {
	return func(s *fakebruny.WSSession) {
		if _, err := s.Recv(); err != nil {
			return
		}
		for _, f := range frames {
			_ = s.SendBinary([]byte(f))
		}
		for {
			if _, err := s.Recv(); err != nil {
				return
			}
		}
	}
}

// F6: a lone ESC at the end of a frame is shown promptly on an idle link.
func TestAttachIdleFlushesLoneEscape(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"attach": attachScript("\x1b]5379;bruny-session;new\x07abc\x1b")}
	term := newFakeTerm(80, 24)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = d.Terminal(ctx, id, term, TermOptions{Endpoint: Attach})
	}()
	deadline := time.Now().Add(OSCPrefixIdle + 2*time.Second)
	for term.Output() != "abc\x1b" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := term.Output()
	cancel()
	<-done
	if got != "abc\x1b" {
		t.Fatalf("output while idle %q", got)
	}
}

// F6: bytes held back are written when the session is cancelled.
func TestAttachCancelFlushesHeldBytes(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"attach": attachScript("x\x1b]5379;bruny")}
	term := newFakeTerm(80, 24)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		fb.WaitWS(5*time.Second, func(ss []*fakebruny.WSSession) bool { return len(ss) == 1 })
		time.Sleep(150 * time.Millisecond) // well inside OSCBodyIdle
		cancel()
	}()
	if _, err := d.Terminal(ctx, id, term, TermOptions{Endpoint: Attach}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if got := term.Output(); got != "x\x1b]5379;bruny" {
		t.Fatalf("output %q", got)
	}
}

// F6: ... and when the server ends the stream.
func TestAttachEOFFlushesHeldBytes(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"attach": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		_ = s.SendBinary([]byte("done\x1b]53"))
		s.Close(4000, "")
	}}
	term := newFakeTerm(80, 24)
	r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Attach})
	if err != nil || !r.Ended || term.Output() != "done\x1b]53" {
		t.Fatalf("%+v %v %q", r, err, term.Output())
	}
}

// F8: a message of exactly MaxMessage is accepted; one byte more is not.
func TestReadLimitBoundary(t *testing.T) {
	for _, c := range []struct {
		size int
		ok   bool
	}{{MaxMessage, true}, {MaxMessage + 1, false}} {
		fb, d, id := setup(t)
		size := c.size
		fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"shell": func(s *fakebruny.WSSession) {
			_, _ = s.Recv()
			_ = s.SendBinary(bytes.Repeat([]byte("m"), size))
			s.Close(4000, "")
		}}
		term := newFakeTerm(80, 24)
		r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell})
		if c.ok {
			if err != nil || !r.Ended || len(term.Output()) != size {
				t.Fatalf("size %d: %+v %v, got %d bytes", size, r, err, len(term.Output()))
			}
			continue
		}
		if err == nil || r.Ended {
			t.Fatalf("size %d accepted: %+v", size, r)
		}
		if CloseCode(err) != 1009 {
			t.Fatalf("size %d: err %v", size, err)
		}
	}
}

// ---- regression tests -------------------------------------------------------

// flushFailTerm takes keystrokes like fakeTerm but fails every write: with
// an attach filter holding a partial OSC prefix, the only write is the
// final flush.
type flushFailTerm struct {
	*fakeTerm
	writes atomic.Int32
}

func (f *flushFailTerm) Write(p []byte) (int, error) {
	f.writes.Add(1)
	return 0, errors.New("console gone")
}

// R1: a normal remote close must not hide a failed final flush.
func TestNormalCloseReportsFailedFlush(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"attach": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		_ = s.SendBinary([]byte("\x1b]53")) // held: may start an OSC 5379 header
		s.Close(1000, "")
	}}
	term := &flushFailTerm{fakeTerm: newFakeTerm(80, 24)}
	r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Attach})
	if err == nil || r.Ended || !strings.Contains(err.Error(), "writing to the terminal: console gone") {
		t.Fatalf("result %+v err %v", r, err)
	}
	if term.writes.Load() != 1 {
		t.Fatalf("%d writes, want the final flush only", term.writes.Load())
	}
}

// R1: ... nor output the terminal never took.
func TestNormalCloseReportsStalledOutput(t *testing.T) {
	old := OutputJoinTimeout
	OutputJoinTimeout = 300 * time.Millisecond
	defer func() { OutputJoinTimeout = old }()
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"shell": func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		_ = s.SendBinary([]byte("last words"))
		s.Close(4000, "")
	}}
	term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
	defer close(term.release)
	start := time.Now()
	r, err := d.Terminal(context.Background(), id, term, TermOptions{Endpoint: Shell})
	el := time.Since(start)
	if r.Ended || !errors.Is(err, ErrOutputStalled) {
		t.Fatalf("result %+v err %v", r, err)
	}
	// One OutputJoinTimeout, not one in finish and another in shutdown.
	if el < OutputJoinTimeout || el >= 2*OutputJoinTimeout {
		t.Fatalf("took %v; want one %v output wait", el, OutputJoinTimeout)
	}
	t.Logf("returned after %v", el.Round(time.Millisecond))
}

// brokenOnCancel blocks until the session stops it, and the read then
// fails for real: the stdin failure lands after the remote side has
// already ended, while the session is joining its input worker.
type brokenOnCancel struct{ in *blockingReader }

func (b brokenOnCancel) Read(p []byte) (int, error) {
	_, _ = b.in.Read(p)
	return 0, errors.New("pipe broke")
}
func (b brokenOnCancel) CancelRead() { b.in.CancelRead() }

// R2: a stdin read error found while joining the input worker after the
// exit status is still reported.
func TestExecStdinErrorAfterExit(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"exec": exitEarly("0")}
	code, err := d.Exec(context.Background(), id, ExecOptions{Command: "x", Stdin: brokenOnCancel{newBlocking(true)}, Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "reading standard input: pipe broke") {
		t.Fatalf("code %d err %v", code, err)
	}
}

func TestTunnelStdinErrorAfterClose(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": func(s *fakebruny.WSSession) {
		_ = s.SendBinary([]byte("bye"))
		s.Close(1000, "")
	}}
	err := d.Tunnel(context.Background(), id, 22, brokenOnCancel{newBlocking(true)}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "reading standard input: pipe broke") {
		t.Fatalf("err %v", err)
	}
}

// R2: a read error already queued when the session stops the worker is
// taken (before CancelRead), not lost.
func TestInputWorkerKeepsQueuedReadError(t *testing.T) {
	in := newBlocking(true)
	w := startInput(in, func() inputResult { return inputResult{inputReadErr, errors.New("pipe broke")} })
	for len(w.done) == 0 {
		time.Sleep(time.Millisecond)
	}
	w.stop()
	if err := w.readErr(); err == nil || err.Error() != "pipe broke" {
		t.Fatalf("readErr %v", err)
	}
	// A read interrupted by stop is not a failure.
	w2 := startInput(in, func() inputResult {
		_, err := in.Read(nil)
		return inputResult{inputReadErr, err}
	})
	w2.stop()
	if err := w2.readErr(); err != nil {
		t.Fatalf("cancelled read reported as %v", err)
	}
}

// R3: cancelling with the terminal blocked on output returns well inside
// the 500 ms Windows gives a closing console.
func TestCancelWithBlockedOutputIsFast(t *testing.T) {
	fb, d, id := setup(t)
	fb.WS.ShellGreeting = bytes.Repeat([]byte("x"), 4096)
	term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
	defer close(term.release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := d.Terminal(ctx, id, term, TermOptions{Endpoint: Shell, Escape: true})
		done <- err
	}()
	select {
	case <-term.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("no output was written")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		el := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
		if el > CancelBudget+100*time.Millisecond {
			t.Fatalf("Terminal took %v to return after cancel (budget %v)", el, CancelBudget)
		}
		t.Logf("returned %v after cancel", el.Round(time.Millisecond))
	case <-time.After(3 * time.Second):
		t.Fatal("cancel hung on blocked output")
	}
}

// partialFail returns data together with a read error, once.
type partialFail struct{ done bool }

func (p *partialFail) Read(b []byte) (int, error) {
	if p.done {
		return 0, io.EOF
	}
	p.done = true
	return copy(b, "tail"), errors.New("disk error")
}

// closedConn dials a session and closes it locally, so every write fails.
func closedConn(t *testing.T) *websocket.Conn {
	t.Helper()
	_, d, id := setup(t)
	conn, _, err := d.dial(context.Background(), id, TCP, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.CloseNow()
	return conn
}

// R2b: data returned with a read error, whose forwarding then fails on a
// closed connection, is still a read error (not a write error that a clean
// exit or close would excuse).
func TestReadErrorWithDataBeatsWriteError(t *testing.T) {
	ctx := context.Background()
	r := pumpStdin(ctx, closedConn(t), &partialFail{})
	if r.kind != inputReadErr || r.err == nil || r.err.Error() != "disk error" {
		t.Fatalf("pumpStdin: %+v", r)
	}
	r = pumpKeys(ctx, closedConn(t), &partialFail{}, true)
	if r.kind != inputReadErr || r.err == nil || r.err.Error() != "disk error" {
		t.Fatalf("pumpKeys: %+v", r)
	}
	// Without a read error the write failure stands.
	r = pumpStdin(ctx, closedConn(t), strings.NewReader("ok"))
	if r.kind != inputWriteErr {
		t.Fatalf("pumpStdin clean read: %+v", r)
	}
}

// slowCancel takes a second to cancel.
type slowCancel struct{ in *blockingReader }

func (s slowCancel) Read(p []byte) (int, error) { return s.in.Read(p) }
func (s slowCancel) CancelRead() {
	time.Sleep(time.Second)
	s.in.CancelRead()
}

// R3b: a slow CancelRead does not push stopWithin past its limit.
func TestStopWithinHonorsBudgetWithSlowCancel(t *testing.T) {
	src := slowCancel{newBlocking(true)}
	w := startInput(src, func() inputResult {
		_, err := src.Read(nil)
		return inputResult{inputReadErr, err}
	})
	start := time.Now()
	w.stopWithin(CancelBudget)
	if el := time.Since(start); el > CancelBudget+50*time.Millisecond {
		t.Fatalf("stopWithin took %v, budget %v", el, CancelBudget)
	}
	src.in.CancelRead() // let the worker go
}
