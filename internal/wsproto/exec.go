package wsproto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

// MaxCommand is the largest {"command":…} message the server accepts.
const MaxCommand = 64 << 10

// HeaderCommandLimit is the largest raw command, in bytes, sent as base64
// in X-Bruny-Command. Longer commands go in the first message, because
// proxies limit header sizes (SPEC §3.1).
const HeaderCommandLimit = 4096

// ErrNoExit is returned when an exec session closes without {"exit":N}.
var ErrNoExit = errors.New("the connection closed before the command reported its exit status")

// ExecOptions describes one exec session.
type ExecOptions struct {
	// Command is run by the machine's login shell.
	Command string
	// Stdin is forwarded as binary frames. nil means no input (stdin is a
	// terminal); {"eof":true} is still sent.
	Stdin io.Reader
	// Stdout and Stderr receive the demultiplexed output, byte for byte.
	Stdout, Stderr io.Writer
	// HeaderLimit overrides HeaderCommandLimit; a negative value turns the
	// header fast path off.
	HeaderLimit int
}

// ExecTrace reports how a session went, for tests and diagnostics.
type ExecTrace struct {
	// HeaderSent is true when the command went in X-Bruny-Command.
	HeaderSent bool
	// HeaderAccepted is true when the server answered
	// X-Bruny-Command-Accepted: 1, so no command message was sent.
	HeaderAccepted bool
}

// Exec runs a command and returns its exit status (0–255). A local
// interruption (ctx cancelled) closes the session with 1000 and returns
// ctx.Err().
func (d *Dialer) Exec(ctx context.Context, vmID string, o ExecOptions) (int, error) {
	code, _, err := d.ExecTrace(ctx, vmID, o)
	return code, err
}

// ExecTrace is Exec that also reports which command path was used.
func (d *Dialer) ExecTrace(ctx context.Context, vmID string, o ExecOptions) (int, ExecTrace, error) {
	var tr ExecTrace
	msg, err := json.Marshal(struct {
		Command string `json:"command"`
	}{o.Command})
	if err != nil {
		return -1, tr, err
	}
	if len(msg) > MaxCommand {
		return -1, tr, fmt.Errorf("the command is %d bytes, over the 64 KiB limit. Put it in a script and send it on standard input instead", len(o.Command))
	}
	limit := o.HeaderLimit
	if limit == 0 {
		limit = HeaderCommandLimit
	}
	h := http.Header{}
	if limit > 0 && len(o.Command) <= limit {
		h.Set("X-Bruny-Command", base64.StdEncoding.EncodeToString([]byte(o.Command)))
		if o.Stdin == nil {
			h.Set("X-Bruny-EOF", "1")
		}
		tr.HeaderSent = true
	}
	conn, resp, err := d.dial(ctx, vmID, Exec, nil, h)
	if err != nil {
		return -1, tr, err
	}
	tr.HeaderAccepted = tr.HeaderSent && resp.Get("X-Bruny-Command-Accepted") == "1"

	// The read context is only cancelled after the session is over:
	// coder/websocket drops the connection when a read's context ends.
	rctx, rcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer rcancel()

	if !tr.HeaderAccepted {
		if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
			_ = conn.CloseNow()
			if ctx.Err() != nil {
				return -1, tr, ctx.Err()
			}
			return -1, tr, fmt.Errorf("sending the command: %w", asClose(err))
		}
	}

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		defer guard()
		code, err := readExec(rctx, conn, o.Stdout, o.Stderr)
		done <- result{code, err}
	}()
	in := startInput(o.Stdin, func() inputResult { return pumpStdin(rctx, conn, o.Stdin) })
	// Whatever ends the session, the stdin worker is stopped and joined.
	defer in.stop()

	for {
		select {
		case r := <-done:
			closeNow(conn, d.CloseTimeout, rcancel)
			// A stdin read failure that raced the exit status still
			// counts: the command may have run on cut-off input.
			in.stop()
			if err := in.readErr(); err != nil {
				return -1, tr, fmt.Errorf("reading standard input: %w", err)
			}
			return r.code, tr, r.err
		case ir := <-in.result():
			ir = in.take(ir)
			switch ir.kind {
			case inputEOF:
				continue // {"eof":true} sent; wait for the exit status
			case inputReadErr:
				// No {"eof":true}: the command must not run on cut-off input.
				closeWith(conn, websocket.StatusInternalError, "client stdin failed", d.CloseTimeout, rcancel)
				return -1, tr, fmt.Errorf("reading standard input: %w", ir.err)
			default: // inputWriteErr: the connection is going away; the reader says why
				r, ok := awaitResult(ctx, done, d.CloseTimeout)
				closeNow(conn, d.CloseTimeout, rcancel)
				if ok {
					return r.code, tr, r.err
				}
				if ctx.Err() != nil {
					return -1, tr, ctx.Err()
				}
				return -1, tr, fmt.Errorf("sending standard input: %w", asClose(ir.err))
			}
		case <-ctx.Done():
			closeNow(conn, d.CloseTimeout, rcancel)
			return -1, tr, ctx.Err()
		}
	}
}

// awaitResult waits a bounded time for a session reader's result.
func awaitResult[T any](ctx context.Context, ch <-chan T, d time.Duration) (T, bool) {
	if d <= 0 {
		d = 500 * time.Millisecond
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		return r, true
	case <-t.C:
	case <-ctx.Done():
	}
	var zero T
	return zero, false
}

// readExec demultiplexes output until {"exit":N}.
func readExec(ctx context.Context, conn *websocket.Conn, stdout, stderr io.Writer) (int, error) {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			ce := asClose(err)
			if CloseCode(ce) == CodeNormal {
				return -1, ErrNoExit
			}
			return -1, ce
		}
		switch typ {
		case websocket.MessageBinary:
			if len(data) == 0 {
				continue
			}
			var w io.Writer
			switch data[0] {
			case 0x01:
				w = stdout
			case 0x02:
				w = stderr
			default:
				continue // unknown stream: ignore, as a newer server may add one
			}
			if w == nil || len(data) == 1 {
				continue
			}
			if _, err := w.Write(data[1:]); err != nil {
				return -1, fmt.Errorf("writing output: %w", err)
			}
		case websocket.MessageText:
			var m struct {
				Exit *int `json:"exit"`
			}
			if json.Unmarshal(data, &m) != nil || m.Exit == nil {
				continue
			}
			code := *m.Exit
			if code < 0 || code > 255 {
				code = 255
			}
			return code, nil
		}
	}
}
