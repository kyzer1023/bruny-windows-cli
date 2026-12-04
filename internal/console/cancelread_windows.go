//go:build windows

package console

import (
	"errors"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// CancelableReader reads a redirected stdin (a pipe or file) with ReadFile
// and supports wsproto.ReadCanceler: CancelRead interrupts a blocked read
// with CancelIoEx, so a session that ends does not leave a goroutine
// holding stdin. A console is returned unchanged (exec does not read it).
type CancelableReader struct {
	// f keeps the *os.File reachable: its finalizer would otherwise close
	// h once the caller drops the file, even while a read is pending.
	f        *os.File
	h        windows.Handle
	canceled atomic.Bool
	reading  atomic.Int32
}

// NewCancelableReader wraps f; for a console it returns f itself.
func NewCancelableReader(f *os.File) io.Reader {
	if f == nil || IsConsole(f) {
		return f
	}
	return &CancelableReader{f: f, h: windows.Handle(f.Fd())}
}

// Read reads from the handle. A closed pipe is io.EOF.
func (r *CancelableReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.reading.Add(1)
	defer r.reading.Add(-1)
	if r.canceled.Load() {
		return 0, wsproto.ErrReadCanceled
	}
	var n uint32
	err := windows.ReadFile(r.h, p, &n, nil)
	runtime.KeepAlive(r.f)
	switch {
	case err == nil && n == 0:
		return 0, io.EOF
	case err == nil:
		return int(n), nil
	case errors.Is(err, windows.ERROR_BROKEN_PIPE), errors.Is(err, windows.ERROR_HANDLE_EOF):
		return int(n), io.EOF
	case errors.Is(err, windows.ERROR_OPERATION_ABORTED) && r.canceled.Load():
		return int(n), wsproto.ErrReadCanceled
	}
	return int(n), err
}

// cancelSpin bounds how long CancelRead keeps cancelling.
const cancelSpin = 100 * time.Millisecond

// CancelRead interrupts a pending Read and makes later ones fail. It keeps
// cancelling briefly (at most cancelSpin) in case the read had not reached
// ReadFile yet.
func (r *CancelableReader) CancelRead() {
	r.canceled.Store(true)
	deadline := time.Now().Add(cancelSpin)
	for r.reading.Load() > 0 {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		_ = windows.CancelIoEx(r.h, nil)
		runtime.KeepAlive(r.f)
		time.Sleep(min(5*time.Millisecond, rem))
	}
}
