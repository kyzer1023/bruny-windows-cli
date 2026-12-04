package wsproto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/kyzer1023/bruny-windows-cli/internal/escape"
)

// Size is a terminal window size in character cells.
type Size struct {
	Cols, Rows int
}

// Terminal is the local side of an interactive session: the console in raw
// mode, or a pipe in "dumb" mode.
type Terminal interface {
	// Read returns keystrokes as raw bytes (UTF-8 and VT sequences). io.EOF
	// ends the session as a detach.
	Read(p []byte) (int, error)
	// Write shows remote output, byte for byte.
	Write(p []byte) (int, error)
	// Size is the current window size.
	Size() Size
	// Resizes delivers new window sizes; it may be nil.
	Resizes() <-chan Size
}

// TermOptions controls a shell or attach session.
type TermOptions struct {
	// Endpoint is Shell or Attach.
	Endpoint string
	// Escape turns on the "~." scanner on keystrokes.
	Escape bool
	// Note receives the attach session header (attach only). It runs on
	// the output path, after earlier output has been written.
	Note func(SessionNote)
	// End, when closed, sends {"end":true} (attach only): the session is
	// killed and the server closes with 4000.
	End <-chan struct{}
	// Started, if set, is called once the session is open and the initial
	// resize has been sent.
	Started func()
}

// TermResult says how an interactive session ended.
type TermResult struct {
	// Detached: the user typed "~." or input ended. The remote session (for
	// attach) keeps running.
	Detached bool
	// Ended: the server closed the session normally (4000, or 1000).
	Ended bool
}

// ErrBadEndpoint is returned for an endpoint other than shell or attach.
var ErrBadEndpoint = errors.New("wsproto: Terminal needs the shell or attach endpoint")

// Terminal runs an interactive shell or attach session until the remote
// side ends it, the user detaches, or ctx is cancelled (then the session is
// closed with 1000 within the close timeout and ctx.Err() is returned).
func (d *Dialer) Terminal(ctx context.Context, vmID string, t Terminal, o TermOptions) (TermResult, error) {
	if o.Endpoint != Shell && o.Endpoint != Attach {
		return TermResult{}, ErrBadEndpoint
	}
	conn, stream, err := d.dialTerminal(ctx, vmID, o.Endpoint)
	if err != nil {
		return TermResult{}, err
	}
	rctx, rcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer rcancel()

	// The resize goes first: the shell starts on the first message, at
	// 80x24 unless that message is a resize.
	last := normalize(t.Size())
	if err := sendResize(ctx, conn, last); err != nil {
		_ = conn.CloseNow()
		if ctx.Err() != nil {
			return TermResult{}, ctx.Err()
		}
		return TermResult{}, asClose(err)
	}
	if o.Started != nil {
		o.Started()
	}

	var filter *OSCFilter
	if o.Endpoint == Attach {
		filter = &OSCFilter{Out: t, Note: o.Note}
	}

	// The reader only receives frames; the output worker alone writes to
	// the terminal (and owns the OSC filter and its idle timer), so a
	// terminal that blocks on write cannot stop the session from ending.
	stop := make(chan struct{})
	frames := make(chan []byte, 16)
	readDone := make(chan error, 1)
	go func() {
		defer guard()
		defer close(frames)
		readDone <- readFrames(rctx, conn, frames, stop)
	}()
	out := startOutput(t, filter, frames)
	in := startInput(t, func() inputResult { return pumpKeys(rctx, conn, t, o.Escape) })

	if rs := t.Resizes(); rs != nil {
		go func() {
			defer guard()
			for {
				select {
				case <-rctx.Done():
					return
				case s, ok := <-rs:
					if !ok {
						return
					}
					s = normalize(s)
					if s == last {
						continue
					}
					last = s
					if sendResize(rctx, conn, s) != nil {
						return
					}
				}
			}
		}()
	}

	// After cancellation, the close handshake, output drain and input join
	// share a single deadline.
	var stopOnce sync.Once
	shutdown := func() {
		stopOnce.Do(func() {
			close(stop)
			deadline := closeTerminal(ctx, conn, stream, d.CloseTimeout)
			rcancel()
			if ctx.Err() == nil {
				out.wait(ctx, OutputJoinTimeout)
			}
			if ctx.Err() == nil {
				in.stop()
				return
			}
			if deadline.IsZero() {
				deadline = time.Now().Add(CancelBudget)
			}
			out.join(time.Until(deadline))
			in.stopWithin(time.Until(deadline))
		})
	}
	defer shutdown()

	// finish ends a session whose reader is done: the output worker gets
	// the rest of the frames and the final flush, and a write that failed
	// or never finished is reported rather than a clean end.
	finish := func(err error) (TermResult, error) {
		res, terr := termEnd(err)
		oerr, drained := out.wait(ctx, OutputJoinTimeout)
		if ctx.Err() != nil {
			shutdown()
			return TermResult{}, ctx.Err()
		}
		shutdown()
		switch {
		case terr != nil:
			return res, terr
		case !drained:
			return TermResult{}, fmt.Errorf("writing to the terminal: %w", ErrOutputStalled)
		case oerr != nil:
			return TermResult{}, fmt.Errorf("writing to the terminal: %w", oerr)
		}
		if rerr := in.readErr(); rerr != nil {
			return TermResult{}, fmt.Errorf("reading the keyboard: %w", rerr)
		}
		return res, nil
	}

	end := o.End
	for {
		select {
		case err := <-readDone:
			return finish(err)
		case err := <-out.result():
			out.take(err)
			if err == nil {
				continue // output drained after the reader finished
			}
			shutdown()
			return TermResult{}, fmt.Errorf("writing to the terminal: %w", err)
		case ir := <-in.result():
			ir = in.take(ir)
			switch ir.kind {
			case inputDetach, inputEOF:
				shutdown()
				if err := ctx.Err(); err != nil {
					return TermResult{}, err
				}
				return TermResult{Detached: true}, nil
			case inputReadErr:
				shutdown()
				return TermResult{}, fmt.Errorf("reading the keyboard: %w", ir.err)
			default: // inputWriteErr: the connection is going away; the reader says why
				if err, ok := awaitResult(ctx, readDone, d.CloseTimeout); ok {
					return finish(err)
				}
				if ctx.Err() != nil {
					shutdown()
					return TermResult{}, ctx.Err()
				}
				shutdown()
				return TermResult{}, fmt.Errorf("sending keystrokes: %w", asClose(ir.err))
			}
		case <-end:
			end = nil
			if o.Endpoint == Attach {
				_ = writeText(ctx, conn, `{"end":true}`)
			}
		case <-ctx.Done():
			shutdown()
			return TermResult{}, ctx.Err()
		}
	}
}

// closeTerminal starts a graceful close and returns the cancellation deadline
// if cancellation interrupted the wait.
func closeTerminal(ctx context.Context, conn *websocket.Conn, stream io.Closer, timeout time.Duration) time.Time {
	if timeout <= 0 {
		timeout = defaultCloseTimeout
	}
	closeDeadline := time.Now().Add(timeout)
	done := startClose(conn, websocket.StatusNormalClosure, "")
	if _, ok := awaitResult(ctx, done, timeout); ok {
		return time.Time{}
	}

	var deadline time.Time
	if ctx.Err() != nil {
		deadline = time.Now().Add(CancelBudget)
		// Reserve the last two fifths for output and input.
		wait := time.Until(deadline.Add(-CancelBudget * 2 / 5))
		wait = min(wait, time.Until(closeDeadline))
		if wait > 0 {
			if _, ok := awaitResult(context.Background(), done, wait); ok {
				return deadline
			}
		}
	}

	go func() {
		defer guard()
		// Closing the stream releases the read inside Close, even after
		// the session reader has stopped. CloseNow can then finish promptly.
		_ = stream.Close()
		_ = conn.CloseNow()
	}()
	return deadline
}

// OutputJoinTimeout bounds how long a session that is ending waits for
// queued output to reach the terminal. A terminal blocked on write (a full
// pipe, a paused console) is then left behind so the session can end.
var OutputJoinTimeout = time.Second

// CancelBudget bounds the whole shutdown (close handshake, output drain,
// input join) when a session's context is cancelled: Ctrl+C, or a console
// being closed, where Windows leaves about 500 ms to restore the console.
var CancelBudget = 250 * time.Millisecond

// ErrOutputStalled reports that the terminal did not take the session's
// last output in time.
var ErrOutputStalled = errors.New("the terminal stopped taking output; the end of the session's output was lost")

func termEnd(err error) (TermResult, error) {
	switch CloseCode(err) {
	case CodeSessionEnded, CodeNormal:
		return TermResult{Ended: true}, nil
	}
	return TermResult{}, err
}

// pumpKeys sends keystrokes, scanning for "~." when esc is set. io.EOF
// ends input cleanly (a detach); other read errors are failures.
func pumpKeys(ctx context.Context, conn *websocket.Conn, t io.Reader, esc bool) inputResult {
	buf := make([]byte, MaxChunk)
	var sc *escape.Scanner
	if esc {
		sc = escape.New()
	}
	var send []byte
	for {
		n, err := t.Read(buf)
		if n > 0 {
			data, det := buf[:n], false
			if sc != nil {
				send, det = sc.Scan(send[:0], data)
				data = send
			}
			if len(data) > 0 {
				if werr := writeChunks(ctx, conn, data); werr != nil {
					return sendFailed(err, werr)
				}
			}
			if det {
				return inputResult{kind: inputDetach}
			}
		}
		if errors.Is(err, io.EOF) {
			if sc != nil {
				if rest := sc.Flush(nil); len(rest) > 0 {
					if werr := writeChunks(ctx, conn, rest); werr != nil {
						return inputResult{inputWriteErr, werr}
					}
				}
			}
			return inputResult{kind: inputEOF}
		}
		if err != nil {
			return inputResult{inputReadErr, err}
		}
	}
}

// readFrames passes binary frames to the output worker until the
// connection closes (returned as a *CloseError) or stop is closed.
func readFrames(ctx context.Context, conn *websocket.Conn, frames chan<- []byte, stop <-chan struct{}) error {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return asClose(err)
		}
		if typ != websocket.MessageBinary || len(data) == 0 {
			continue
		}
		select {
		case frames <- data:
		case <-stop:
			return &CloseError{Code: CodeNormal}
		}
	}
}

// outputWorker writes frames to the terminal.
type outputWorker struct {
	done    chan error
	got     bool  // the result has been received
	err     error // the result, once got
	gaveUp  bool  // a wait timed out: later waits do not wait again
	stopped atomic.Bool
}

func startOutput(w io.Writer, filter *OSCFilter, frames <-chan []byte) *outputWorker {
	ow := &outputWorker{done: make(chan error, 1)}
	go func() {
		defer guard()
		ow.done <- ow.run(w, filter, frames)
	}()
	return ow
}

func (ow *outputWorker) run(w io.Writer, filter *OSCFilter, frames <-chan []byte) error {
	dst := w
	if filter != nil {
		dst = filter
	}
	var timer *time.Timer
	var idle <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case p, ok := <-frames:
			if !ok {
				// End of the stream (or of the session): write what the
				// filter still holds.
				if filter != nil && !ow.stopped.Load() {
					return filter.Flush()
				}
				return nil
			}
			if ow.stopped.Load() {
				continue
			}
			if _, err := dst.Write(p); err != nil {
				return err
			}
			idle = nil
			if filter != nil {
				if d := filter.HoldDelay(); d > 0 {
					if timer == nil {
						timer = time.NewTimer(d)
					} else {
						timer.Reset(d)
					}
					idle = timer.C
				}
			}
		case <-idle:
			idle = nil
			if err := filter.Flush(); err != nil {
				return err
			}
		}
	}
}

func (ow *outputWorker) result() <-chan error {
	if ow.got {
		return nil
	}
	return ow.done
}

func (ow *outputWorker) take(err error) error {
	ow.got, ow.err = true, err
	return err
}

// join waits for the worker to finish writing; after timeout it is told to
// drop the rest and left behind.
func (ow *outputWorker) join(timeout time.Duration) { ow.wait(context.Background(), timeout) }

// wait is join that also says how the worker ended: its error, and false
// when it was still writing at the timeout.
func (ow *outputWorker) wait(ctx context.Context, timeout time.Duration) (error, bool) {
	if ow.got {
		return ow.err, true
	}
	if ow.gaveUp {
		// One timeout per session: a terminal that did not drain then
		// is not waited for again.
		select {
		case err := <-ow.done:
			return ow.take(err), true
		default:
			return nil, false
		}
	}
	t := time.NewTimer(max(timeout, 0))
	defer t.Stop()
	select {
	case err := <-ow.done:
		return ow.take(err), true
	case <-ctx.Done():
		return nil, false
	case <-t.C:
		ow.gaveUp = true
		ow.stopped.Store(true)
		return nil, false
	}
}

func normalize(s Size) Size {
	if s.Cols <= 0 || s.Rows <= 0 {
		return Size{80, 24}
	}
	return Size{min(s.Cols, 10000), min(s.Rows, 10000)}
}

func sendResize(ctx context.Context, conn *websocket.Conn, s Size) error {
	b, _ := json.Marshal(map[string][2]int{"resize": {s.Cols, s.Rows}})
	return conn.Write(ctx, websocket.MessageText, b)
}
