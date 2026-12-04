package fakebruny

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// WebSocket endpoints (SPEC §3): exec, shell, attach and tcp, with scripted
// edge cases. Defaults:
//
//   - exec runs a tiny command language (see RunExec) after the command
//     arrives in X-Bruny-Command (when AcceptHeaderCommand) or the first
//     message, and stdin has ended with {"eof":true}.
//   - shell sends ShellGreeting, never echoes keystrokes, and closes with
//     4000 when it receives "exit\r".
//   - attach first sends the OSC 5379 session header (split across three
//     frames), then the machine's scrollback, then behaves like shell;
//     {"end":true} closes with 4000.
//   - tcp echoes binary data and closes with 1000 after {"eof":true}, or,
//     after EnableSSH, carries an SSH connection to the fake's SSH server
//     (see sshd.go).

// WSMsg is one message a client sent.
type WSMsg struct {
	Binary bool
	Data   []byte
	At     time.Time
}

// Text returns the data as a string.
func (m WSMsg) Text() string { return string(m.Data) }

// WSSession is one WebSocket session seen by the fake.
type WSSession struct {
	Kind   string
	VMID   string
	Header http.Header
	Query  url.Values
	Conn   *websocket.Conn
	// Command is the exec command (from the header or first message).
	Command string
	// HeaderAccepted is true when the exec command came in the header.
	HeaderAccepted bool

	s           *Server
	mu          sync.Mutex
	msgs        []WSMsg
	closeCode   int
	closeReason string
	pongs       int
	done        chan struct{}
	ctx         context.Context
}

// Messages returns the messages received so far.
func (ss *WSSession) Messages() []WSMsg {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return append([]WSMsg(nil), ss.msgs...)
}

// ClientClose is the close code and reason the client sent (0 when the
// connection dropped without a close frame, or is still open).
func (ss *WSSession) ClientClose() (int, string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.closeCode, ss.closeReason
}

// Pongs is how many server pings the client answered.
func (ss *WSSession) Pongs() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.pongs
}

// Done is closed when the handler has finished.
func (ss *WSSession) Done() <-chan struct{} { return ss.done }

// Recv reads the next client message and logs it. A close from the client
// is recorded and returned as an error.
func (ss *WSSession) Recv() (WSMsg, error) {
	typ, data, err := ss.Conn.Read(ss.ctx)
	if err != nil {
		var ce websocket.CloseError
		if asCloseErr(err, &ce) {
			ss.mu.Lock()
			ss.closeCode, ss.closeReason = int(ce.Code), ce.Reason
			ss.mu.Unlock()
		}
		return WSMsg{}, err
	}
	m := WSMsg{Binary: typ == websocket.MessageBinary, Data: data, At: time.Now()}
	ss.mu.Lock()
	ss.msgs = append(ss.msgs, m)
	ss.mu.Unlock()
	ss.s.notifyWS()
	return m, nil
}

// SendBinary sends a binary frame.
func (ss *WSSession) SendBinary(p []byte) error {
	return ss.Conn.Write(ss.ctx, websocket.MessageBinary, p)
}

// SendText sends a text frame.
func (ss *WSSession) SendText(s string) error {
	return ss.Conn.Write(ss.ctx, websocket.MessageText, []byte(s))
}

// Close closes the session with code and reason.
func (ss *WSSession) Close(code int, reason string) {
	_ = ss.Conn.Close(websocket.StatusCode(code), reason)
}

// ExecResult is what a fake command produces.
type ExecResult struct {
	Stdout, Stderr []byte
	Exit           int
	// NoExit closes with 1000 without sending {"exit"}.
	NoExit bool
	// CloseCode, when set, closes with this code (and CloseReason) instead
	// of exiting normally.
	CloseCode   int
	CloseReason string
	// Hang waits until the client closes (to test Ctrl+C).
	Hang bool
}

// RunExec is the default fake command language:
//
//	exit N          exit status N
//	echo TEXT       TEXT and a newline on stdout
//	cat             stdin on stdout
//	sha256sum       the sha256 of stdin, as GNU sha256sum prints it
//	stderr TEXT     TEXT on stderr, exit 3
//	binary          bytes 0x00–0xFF, then "\r\n" and "\n", on stdout
//	big N           N bytes of 'x' on stdout
//	noexit          output, then close 1000 without {"exit"}
//	close CODE TEXT close with CODE and reason TEXT
//	hang            wait for the client to close
//
// Anything else prints "ran: <command>".
func RunExec(cmd string, stdin []byte) ExecResult {
	word, rest, _ := strings.Cut(cmd, " ")
	switch word {
	case "exit":
		n, _ := strconv.Atoi(strings.TrimSpace(rest))
		return ExecResult{Exit: n}
	case "echo":
		return ExecResult{Stdout: []byte(rest + "\n")}
	case "cat":
		return ExecResult{Stdout: stdin}
	case "sha256sum":
		sum := sha256.Sum256(stdin)
		return ExecResult{Stdout: []byte(hex.EncodeToString(sum[:]) + "  -\n")}
	case "stderr":
		return ExecResult{Stderr: []byte(rest), Exit: 3}
	case "binary":
		b := make([]byte, 0, 260)
		for i := 0; i < 256; i++ {
			b = append(b, byte(i))
		}
		return ExecResult{Stdout: append(b, "\r\n\n"...)}
	case "big":
		n, _ := strconv.Atoi(strings.TrimSpace(rest))
		return ExecResult{Stdout: []byte(strings.Repeat("x", n))}
	case "noexit":
		return ExecResult{Stdout: []byte("partial\n"), NoExit: true}
	case "close":
		code, reason, _ := strings.Cut(rest, " ")
		n, _ := strconv.Atoi(code)
		return ExecResult{CloseCode: n, CloseReason: reason}
	case "hang":
		return ExecResult{Hang: true}
	}
	return ExecResult{Stdout: []byte("ran: " + cmd + "\n")}
}

// WSConfig scripts the WebSocket endpoints (Server.WS).
type WSConfig struct {
	// AcceptHeaderCommand makes exec accept X-Bruny-Command (default true).
	AcceptHeaderCommand bool
	// PingInterval makes the server ping every interval (0: never).
	PingInterval time.Duration
	// OutputChunk splits exec stdout into frames of this size (default 16 KiB).
	OutputChunk int
	// ShellGreeting is sent when a shell or attach session starts.
	ShellGreeting []byte
	// Exec overrides RunExec.
	Exec func(cmd string, stdin []byte) ExecResult
	// Handlers override the default handler for a kind.
	Handlers map[string]func(*WSSession)
}

func asCloseErr(err error, ce *websocket.CloseError) bool { return errors.As(err, ce) }

// Sessions returns the WebSocket sessions so far, oldest first.
func (s *Server) Sessions() []*WSSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*WSSession(nil), s.sessions...)
}

// WaitWS waits until cond holds for the sessions (checked whenever a
// session starts or receives a message), or the timeout passes.
func (s *Server) WaitWS(timeout time.Duration, cond func([]*WSSession) bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		ch := s.wsChanged
		sess := append([]*WSSession(nil), s.sessions...)
		s.mu.Unlock()
		if cond(sess) {
			return true
		}
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		select {
		case <-ch:
		case <-time.After(min(left, 50*time.Millisecond)):
		}
	}
}

func (s *Server) notifyWS() {
	s.mu.Lock()
	close(s.wsChanged)
	s.wsChanged = make(chan struct{})
	s.mu.Unlock()
}

// SetVMStatus changes a machine's status and desired state (for wake and
// not_running tests).
func (s *Server) SetVMStatus(id, status string, autoWake bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.vms[id]; ok {
		v.Status, v.DesiredState = status, status
		v.EffAutoWake = autoWake
		v.AutoWake = &autoWake
	}
}

func (s *Server) wsHandler(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			writeErr(w, 401, "unauthenticated", "Sign in to continue.")
			return
		}
		s.mu.Lock()
		v, ok := s.vms[r.PathValue("id")]
		running := ok && v.Status == "running"
		cfg := s.WS
		sshd := s.sshd
		s.mu.Unlock()
		if !ok {
			writeErr(w, 404, "not_found", "Not found.")
			return
		}
		if !running {
			writeErr(w, 409, "not_running", "The machine is not running. Wake it first.")
			return
		}
		if kind == "tcp" {
			if p := r.URL.Query().Get("port"); p != "" && p != "22" {
				writeErr(w, 403, "port_not_allowed", "Only port 22 can be tunnelled.")
				return
			}
		}
		sess := &WSSession{Kind: kind, VMID: v.ID, Header: r.Header.Clone(), Query: r.URL.Query(), s: s, done: make(chan struct{})}
		if kind == "exec" && cfg.AcceptHeaderCommand {
			if enc := r.Header.Get("X-Bruny-Command"); enc != "" {
				b, err := base64.StdEncoding.DecodeString(enc)
				if err != nil {
					writeErr(w, 400, "invalid_command", "X-Bruny-Command is not base64.")
					return
				}
				sess.Command, sess.HeaderAccepted = string(b), true
				w.Header().Set("X-Bruny-Command-Accepted", "1")
			}
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(1 << 20)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sess.Conn, sess.ctx = c, ctx
		s.mu.Lock()
		s.sessions = append(s.sessions, sess)
		s.mu.Unlock()
		s.notifyWS()
		defer func() {
			_ = c.CloseNow()
			close(sess.done)
			s.notifyWS()
		}()
		if cfg.PingInterval > 0 {
			go func() {
				t := time.NewTicker(cfg.PingInterval)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						pctx, pc := context.WithTimeout(ctx, 2*time.Second)
						if c.Ping(pctx) == nil {
							sess.mu.Lock()
							sess.pongs++
							sess.mu.Unlock()
						}
						pc()
					}
				}
			}()
		}
		if h := cfg.Handlers[kind]; h != nil {
			h(sess)
			return
		}
		switch kind {
		case "exec":
			if sshd != nil {
				prev := cfg.Exec
				if prev == nil {
					prev = RunExec
				}
				vmID := sess.VMID
				cfg.Exec = func(cmd string, stdin []byte) ExecResult {
					if res, ok := sshd.execHook(vmID, cmd, stdin); ok {
						return res
					}
					return prev(cmd, stdin)
				}
			}
			s.execSession(sess, cfg)
		case "shell":
			s.termSession(sess, cfg, false)
		case "attach":
			s.termSession(sess, cfg, true)
		case "tcp":
			if sshd != nil {
				sshd.bridge(sess)
				return
			}
			tcpSession(sess)
		}
	}
}

func (s *Server) execSession(ss *WSSession, cfg WSConfig) {
	if !ss.HeaderAccepted {
		m, err := ss.Recv()
		if err != nil {
			return
		}
		var cmd struct {
			Command *string `json:"command"`
		}
		if m.Binary || json.Unmarshal(m.Data, &cmd) != nil || cmd.Command == nil {
			ss.Close(4004, "The first message must be the command.")
			return
		}
		ss.Command = *cmd.Command
	}
	var stdin []byte
	for {
		m, err := ss.Recv()
		if err != nil {
			return
		}
		if m.Binary {
			stdin = append(stdin, m.Data...)
			continue
		}
		var eof struct {
			EOF bool `json:"eof"`
		}
		if json.Unmarshal(m.Data, &eof) == nil && eof.EOF {
			break
		}
	}
	// Keep reading while the command runs and its output goes out, so the
	// client's close and pongs are processed.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for {
			if _, err := ss.Recv(); err != nil {
				return
			}
		}
	}()
	run := cfg.Exec
	if run == nil {
		run = RunExec
	}
	res := run(ss.Command, stdin)
	if res.Hang {
		<-closed
		return
	}
	chunk := cfg.OutputChunk
	if chunk <= 0 {
		chunk = 16 << 10
	}
	send := func(stream byte, p []byte) bool {
		for len(p) > 0 {
			n := min(len(p), chunk)
			if ss.SendBinary(append([]byte{stream}, p[:n]...)) != nil {
				return false
			}
			p = p[n:]
		}
		return true
	}
	if !send(1, res.Stdout) || !send(2, res.Stderr) {
		return
	}
	switch {
	case res.CloseCode != 0:
		ss.Close(res.CloseCode, res.CloseReason)
	case res.NoExit:
		ss.Close(1000, "")
	default:
		_ = ss.SendText(fmt.Sprintf(`{"exit":%d}`, res.Exit))
		ss.Close(1000, "")
	}
}

func (s *Server) termSession(ss *WSSession, cfg WSConfig, attach bool) {
	if attach {
		s.mu.Lock()
		start, seen := s.attachStart[ss.VMID]
		if !seen {
			start = time.Now().Add(-90 * time.Minute)
			s.attachStart[ss.VMID] = start
		}
		scroll := append([]byte(nil), s.scrollback[ss.VMID]...)
		s.mu.Unlock()
		var hdr string
		if seen {
			hdr = fmt.Sprintf("\x1b]5379;bruny-session;resumed;%d\x07", start.Unix())
		} else {
			hdr = "\x1b]5379;bruny-session;new\x07"
		}
		// Split the header across frames, as a slow link might.
		a, b := len(hdr)/3, 2*len(hdr)/3
		for _, part := range []string{hdr[:a], hdr[a:b], hdr[b:]} {
			if ss.SendBinary([]byte(part)) != nil {
				return
			}
		}
		if len(scroll) > 0 && ss.SendBinary(scroll) != nil {
			return
		}
	}
	if len(cfg.ShellGreeting) > 0 && ss.SendBinary(cfg.ShellGreeting) != nil {
		return
	}
	var typed []byte
	for {
		m, err := ss.Recv()
		if err != nil {
			return
		}
		if !m.Binary {
			var end struct {
				End bool `json:"end"`
			}
			if attach && json.Unmarshal(m.Data, &end) == nil && end.End {
				s.mu.Lock()
				delete(s.attachStart, ss.VMID)
				delete(s.scrollback, ss.VMID)
				s.mu.Unlock()
				ss.Close(4000, "The session ended.")
				return
			}
			continue
		}
		typed = append(typed, m.Data...)
		if attach {
			s.mu.Lock()
			s.scrollback[ss.VMID] = append(s.scrollback[ss.VMID], m.Data...)
			s.mu.Unlock()
		}
		if strings.Contains(string(typed), "exit\r") {
			if attach {
				s.mu.Lock()
				delete(s.attachStart, ss.VMID)
				delete(s.scrollback, ss.VMID)
				s.mu.Unlock()
			}
			ss.Close(4000, "The shell exited.")
			return
		}
	}
}

func tcpSession(ss *WSSession) {
	for {
		m, err := ss.Recv()
		if err != nil {
			return
		}
		if m.Binary {
			if ss.SendBinary(m.Data) != nil {
				return
			}
			continue
		}
		var eof struct {
			EOF bool `json:"eof"`
		}
		if json.Unmarshal(m.Data, &eof) == nil && eof.EOF {
			ss.Close(1000, "")
			return
		}
	}
}

// EchoTCP is the default tcp behaviour (echo, close 1000 after
// {"eof":true}), for WSConfig.Handlers["tcp"] when EnableSSH is on but a
// test wants the plain echo.
func EchoTCP(ss *WSSession) { tcpSession(ss) }
