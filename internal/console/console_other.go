//go:build !windows

package console

import (
	"io"
	"os"
	"sync"

	"golang.org/x/term"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// Term is a portable stand-in for the Windows console: raw mode through
// golang.org/x/term, no resize events.
type Term struct {
	dumb   bool
	fd     int
	state  *term.State
	once   sync.Once
	regID  int
	closed chan struct{}
}

// IsConsole reports whether f is a terminal.
func IsConsole(f *os.File) bool { return f != nil && term.IsTerminal(int(f.Fd())) }

// Open enters raw mode when stdin is a terminal, else returns a dumb
// terminal (80x24, EOF detaches).
func Open(command string) (*Term, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return &Term{dumb: true, closed: make(chan struct{})}, nil
	}
	st, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	t := &Term{fd: fd, state: st, closed: make(chan struct{})}
	t.regID = register(t.Restore)
	return t, nil
}

// Dumb reports whether this is the non-terminal fallback.
func (t *Term) Dumb() bool { return t.dumb }

// Restore leaves raw mode; it is idempotent.
func (t *Term) Restore() {
	if t.dumb {
		return
	}
	t.once.Do(func() {
		_ = term.Restore(t.fd, t.state)
		unregister(t.regID)
	})
}

// Close restores the terminal.
func (t *Term) Close() error {
	t.Restore()
	return nil
}

func (t *Term) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (t *Term) Write(p []byte) (int, error) { return os.Stdout.Write(p) }

// Size is the terminal size, or 80x24.
func (t *Term) Size() wsproto.Size {
	if !t.dumb {
		if c, r, err := term.GetSize(int(os.Stdout.Fd())); err == nil && c > 0 && r > 0 {
			return wsproto.Size{Cols: c, Rows: r}
		}
	}
	return wsproto.Size{Cols: 80, Rows: 24}
}

// Resizes is nil: the portable build does not watch SIGWINCH.
func (t *Term) Resizes() <-chan wsproto.Size { return nil }

// NewCancelableReader returns f: the portable build cannot interrupt a
// blocked read, so sessions leave the reader behind after a short wait.
func NewCancelableReader(f *os.File) io.Reader { return f }

// EnableVT reports true: other terminals interpret ANSI sequences.
func EnableVT(*os.File) bool { return true }

// ExecOutput returns stdout and stderr unchanged.
func ExecOutput(stdout, stderr *os.File) (io.Writer, io.Writer, func()) {
	return stdout, stderr, func() {}
}
