package wsproto

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/coder/websocket"
)

// ReadCanceler is implemented by input sources whose blocked Read can be
// interrupted (the console, and stdin pipes on Windows). After CancelRead,
// a pending or later Read returns promptly, with ErrReadCanceled or io.EOF.
// Sessions call it when they end, then wait for their input worker, so no
// goroutine is left reading the caller's stdin.
type ReadCanceler interface {
	CancelRead()
}

// ErrReadCanceled is what a Read interrupted by CancelRead returns.
var ErrReadCanceled = errors.New("read canceled")

// InputJoinTimeout bounds how long a session waits for its input worker to
// stop after CancelRead.
var InputJoinTimeout = time.Second

// UncancelableJoin is how long a session waits for an input worker whose
// reader cannot be cancelled before leaving it behind.
var UncancelableJoin = 50 * time.Millisecond

type inputKind int

const (
	inputEOF      inputKind = iota // input ended with io.EOF (and, for exec/tcp, {"eof":true} was sent)
	inputDetach                    // the user typed "~."
	inputReadErr                   // reading local input failed
	inputWriteErr                  // sending to the connection failed
)

// inputResult is how an input worker ended.
type inputResult struct {
	kind inputKind
	err  error
}

// pumpStdin forwards in as binary frames. Only a clean end of input
// (io.EOF, or no input at all) sends {"eof":true}: a failed read must not
// look like the end of the data to the remote command.
func pumpStdin(ctx context.Context, conn *websocket.Conn, in io.Reader) inputResult {
	if in != nil {
		buf := make([]byte, MaxChunk)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				if werr := writeChunks(ctx, conn, buf[:n]); werr != nil {
					return sendFailed(err, werr)
				}
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return inputResult{inputReadErr, err}
			}
		}
	}
	if err := writeText(ctx, conn, `{"eof":true}`); err != nil {
		return inputResult{inputWriteErr, err}
	}
	return inputResult{kind: inputEOF}
}

// sendFailed is the result when forwarding input fails with werr. If the
// read that produced the data also failed (other than io.EOF), that local
// failure wins: a closed connection must not hide it.
func sendFailed(readErr, werr error) inputResult {
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return inputResult{inputReadErr, readErr}
	}
	return inputResult{inputWriteErr, werr}
}

// inputWorker runs work in a goroutine and lets the session stop it.
type inputWorker struct {
	src  io.Reader
	done chan inputResult
	got  bool        // the result has been received
	res  inputResult // the result, once got
}

func startInput(src io.Reader, work func() inputResult) *inputWorker {
	w := &inputWorker{src: src, done: make(chan inputResult, 1)}
	go func() {
		defer guard()
		w.done <- work()
	}()
	return w
}

// result is the channel to select on; nil once the result has been taken.
func (w *inputWorker) result() <-chan inputResult {
	if w.got {
		return nil
	}
	return w.done
}

func (w *inputWorker) take(r inputResult) inputResult {
	w.got, w.res = true, r
	return r
}

// stop interrupts and joins the worker: with CancelRead when the source
// supports it, otherwise it waits briefly and leaves the worker behind (its
// later writes fail on the closed connection).
func (w *inputWorker) stop() { w.stopWithin(InputJoinTimeout) }

// stopWithin is stop with the whole call, CancelRead included, capped at
// limit: CancelRead runs on its own goroutine, so a slow one cannot hold
// the session past its budget.
func (w *inputWorker) stopWithin(limit time.Duration) {
	if w.got {
		return
	}
	// A result already queued (say, a read error that raced the remote
	// end) is taken before the read is cancelled.
	select {
	case r := <-w.done:
		w.take(r)
		return
	default:
	}
	wait := UncancelableJoin
	if rc, ok := w.src.(ReadCanceler); ok {
		go func() {
			defer guard()
			rc.CancelRead()
		}()
		wait = InputJoinTimeout
	}
	wait = max(min(wait, limit), 0)
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case r := <-w.done:
		w.take(r)
	case <-t.C:
	}
}

// readErr is the local read failure the worker ended with, if any. A read
// interrupted by stop is not one.
func (w *inputWorker) readErr() error {
	if w.got && w.res.kind == inputReadErr && !errors.Is(w.res.err, ErrReadCanceled) {
		return w.res.err
	}
	return nil
}
