//go:build windows

package console

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")
)

// inputRecord is INPUT_RECORD: a WORD event type, padding, and a 16-byte
// union.
type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

// keyEventRecord is KEY_EVENT_RECORD.
type keyEventRecord struct {
	KeyDown         int32
	RepeatCount     uint16
	VirtualKeyCode  uint16
	VirtualScanCode uint16
	UnicodeChar     uint16
	ControlKeyState uint32
}

func readConsoleInput(h windows.Handle, recs []inputRecord) (int, error) {
	var n uint32
	r, _, err := procReadConsoleInputW.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return 0, err
	}
	return int(n), nil
}

const cpUTF8 = 65001

// pollInterval is how often the window size is checked: conhost does not
// report window-only resizes with WINDOW_BUFFER_SIZE_EVENT.
const pollInterval = 250 * time.Millisecond

// Term is the console in raw mode (or stdin/stdout in dumb mode).
type Term struct {
	dumb bool

	hIn, hOut    windows.Handle
	outIsConsole bool
	saved        savedModes
	regID        int
	restoreOnce  sync.Once
	// restoreModes puts the saved modes back; readRecords is
	// ReadConsoleInputW. Tests replace both.
	restoreModes func()
	readRecords  func([]inputRecord) (int, error)
	// sizeQuery reads the window size (querySize); tests replace it.
	sizeQuery func() wsproto.Size

	stop       windows.Handle // event: tells the reader to stop
	stopRefs   atomic.Int32   // Close and the reader; the last to finish closes stop
	readerDone chan struct{}  // closed when the reader has returned
	keys       chan []byte
	readErr    error
	pending    []byte
	closed     chan struct{} // Close
	closeOnce  sync.Once
	cancel     chan struct{} // CancelRead
	cancelOnce sync.Once

	sizeMu sync.Mutex
	size   wsproto.Size
	rs     chan wsproto.Size

	in  io.Reader
	out io.Writer
}

// closeJoinTimeout bounds how long Close waits for the input reader.
var closeJoinTimeout = time.Second

func newTerm(hIn, hOut windows.Handle) *Term {
	t := &Term{hIn: hIn, hOut: hOut, out: os.Stdout,
		closed: make(chan struct{}), cancel: make(chan struct{}), readerDone: make(chan struct{}),
		keys: make(chan []byte, 64), rs: make(chan wsproto.Size, 1)}
	t.sizeQuery = t.querySize
	t.stopRefs.Store(2)
	return t
}

// releaseStop drops one hold on the stop event (Close's or the reader's);
// the last one closes it, so it is closed exactly once and never while the
// reader may still wait on it.
func (t *Term) releaseStop() {
	if t.stopRefs.Add(-1) == 0 {
		_ = windows.CloseHandle(t.stop)
	}
}

type savedModes struct {
	in, out   uint32
	cp, outCP uint32
	haveOut   bool
}

// IsConsole reports whether f is an interactive console: a character device
// on which GetConsoleMode succeeds. NUL is a character device but not a
// console, so it counts as redirected input (immediate EOF).
func IsConsole(f *os.File) bool {
	if f == nil {
		return false
	}
	h := windows.Handle(f.Fd())
	t, err := windows.GetFileType(h)
	if err != nil || t != windows.FILE_TYPE_CHAR {
		return false
	}
	var m uint32
	return windows.GetConsoleMode(h, &m) == nil
}

// isMSYSPty reports whether h is a mintty/MSYS2/Cygwin pty pipe.
func isMSYSPty(h windows.Handle) bool {
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_PIPE {
		return false
	}
	// FILE_NAME_INFO: DWORD FileNameLength (bytes), WCHAR FileName[].
	buf := make([]byte, 4+2*windows.MAX_PATH)
	if windows.GetFileInformationByHandleEx(h, windows.FileNameInfo, &buf[0], uint32(len(buf))) != nil {
		return false
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0])) / 2
	if n == 0 || int(n) > (len(buf)-4)/2 {
		return false
	}
	name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), n))
	return IsMSYSPtyName(name)
}

// Open prepares the terminal for an interactive session named by command
// ("attach box", used in the mintty hint). On a console it enters VT raw
// mode; if stdin is a mintty pty pipe it returns a *PtyError; otherwise
// (redirected stdin) it returns a dumb terminal: 80x24, bytes forwarded,
// EOF detaches. Call Close (or Restore) when done; it is safe to call more
// than once.
func Open(command string) (*Term, error) {
	hIn := windows.Handle(os.Stdin.Fd())
	hOut := windows.Handle(os.Stdout.Fd())
	var inMode uint32
	if windows.GetConsoleMode(hIn, &inMode) != nil {
		if isMSYSPty(hIn) {
			return nil, &PtyError{Command: command}
		}
		t := newTerm(0, 0)
		t.dumb, t.in, t.size = true, NewCancelableReader(os.Stdin), wsproto.Size{Cols: 80, Rows: 24}
		close(t.readerDone)
		return t, nil
	}
	t := newTerm(hIn, hOut)
	t.saved.in = inMode
	if windows.GetConsoleMode(hOut, &t.saved.out) == nil {
		t.saved.haveOut, t.outIsConsole = true, true
	}
	t.saved.cp, _ = windows.GetConsoleCP()
	t.saved.outCP, _ = windows.GetConsoleOutputCP()
	t.restoreModes = func() {
		_ = windows.SetConsoleMode(t.hIn, t.saved.in)
		if t.saved.haveOut {
			_ = windows.SetConsoleMode(t.hOut, t.saved.out)
		}
		if t.saved.cp != 0 {
			_ = windows.SetConsoleCP(t.saved.cp)
		}
		if t.saved.outCP != 0 {
			_ = windows.SetConsoleOutputCP(t.saved.outCP)
		}
	}
	t.readRecords = func(recs []inputRecord) (int, error) { return readConsoleInput(t.hIn, recs) }
	t.regID = register(t.Restore)

	// Raw input: VT keys, window events, quick-edit off. This clears
	// processed input (Ctrl+C arrives as 0x03), line input, echo and mouse.
	raw := uint32(windows.ENABLE_VIRTUAL_TERMINAL_INPUT | windows.ENABLE_WINDOW_INPUT | windows.ENABLE_EXTENDED_FLAGS)
	if err := windows.SetConsoleMode(hIn, raw); err != nil {
		t.Restore()
		return nil, ErrLegacyConsole
	}
	if t.outIsConsole {
		mode := t.saved.out | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.DISABLE_NEWLINE_AUTO_RETURN | windows.ENABLE_PROCESSED_OUTPUT
		if err := windows.SetConsoleMode(hOut, mode); err != nil {
			t.Restore()
			return nil, ErrLegacyConsole
		}
	}
	_ = windows.SetConsoleCP(cpUTF8)
	_ = windows.SetConsoleOutputCP(cpUTF8)

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Restore()
		return nil, err
	}
	t.stop = ev
	t.size = t.querySize()
	go t.readLoop()
	return t, nil
}

// Dumb reports whether this is the non-console fallback.
func (t *Term) Dumb() bool { return t.dumb }

// Restore puts back the console modes and code pages saved by Open. It is
// idempotent and safe from any goroutine, including a panicking one; it
// does not wait for the input reader (Close does).
func (t *Term) Restore() {
	if t.dumb {
		return
	}
	t.restoreOnce.Do(func() {
		if t.restoreModes != nil {
			t.restoreModes()
		}
		unregister(t.regID)
	})
}

// Close stops the input reader, waits for it (bounded) so no input record
// is consumed after the console is handed back, then restores the console
// and releases the stop event. It is idempotent.
func (t *Term) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		if t.dumb {
			if rc, ok := t.in.(wsproto.ReadCanceler); ok {
				rc.CancelRead()
			}
			return
		}
		_ = windows.SetEvent(t.stop)
		_ = windows.CancelIoEx(t.hIn, nil)
		select {
		case <-t.readerDone:
		case <-time.After(closeJoinTimeout):
			// The console is restored anyway (it may be going away); the
			// reader sees closed before it touches the console again, and
			// closes the stop event itself when it returns.
		}
		t.Restore()
		t.releaseStop()
	})
	t.Restore()
	return nil
}

// CancelRead makes a pending or later Read return ErrReadCanceled.
func (t *Term) CancelRead() {
	t.cancelOnce.Do(func() { close(t.cancel) })
	if t.dumb {
		if rc, ok := t.in.(wsproto.ReadCanceler); ok {
			rc.CancelRead()
		}
	}
}

// Read returns keystrokes as UTF-8 and VT sequences.
func (t *Term) Read(p []byte) (int, error) {
	if t.dumb {
		return t.in.Read(p)
	}
	// After Close or CancelRead, keys still queued are not handed out.
	select {
	case <-t.closed:
		return 0, io.EOF
	case <-t.cancel:
		return 0, wsproto.ErrReadCanceled
	default:
	}
	if len(t.pending) == 0 {
		select {
		case b, ok := <-t.keys:
			if !ok {
				if t.readErr != nil {
					return 0, t.readErr
				}
				return 0, io.EOF
			}
			t.pending = b
		case <-t.cancel:
			return 0, wsproto.ErrReadCanceled
		case <-t.closed:
			return 0, io.EOF
		}
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

// Write writes remote output unchanged. On a console it uses WriteFile
// directly (with the UTF-8 code page set), so a multi-byte character split
// across writes is not mangled the way os.File's UTF-16 conversion would.
func (t *Term) Write(p []byte) (int, error) {
	TestHook("output") // testhooks builds: a panic on the session's output goroutine
	if !t.outIsConsole {
		return t.out.Write(p)
	}
	return writeAll(t.hOut, p)
}

func writeAll(h windows.Handle, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		var n uint32
		if err := windows.WriteFile(h, p, &n, nil); err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		total += int(n)
		p = p[n:]
	}
	return total, nil
}

// Size is the visible window (srWindow), not the screen buffer.
func (t *Term) Size() wsproto.Size {
	t.sizeMu.Lock()
	defer t.sizeMu.Unlock()
	return t.size
}

// Resizes delivers window size changes (nil in dumb mode).
func (t *Term) Resizes() <-chan wsproto.Size {
	if t.dumb {
		return nil
	}
	return t.rs
}

func (t *Term) querySize() wsproto.Size {
	var info windows.ConsoleScreenBufferInfo
	if t.outIsConsole && windows.GetConsoleScreenBufferInfo(t.hOut, &info) == nil {
		c := int(info.Window.Right) - int(info.Window.Left) + 1
		r := int(info.Window.Bottom) - int(info.Window.Top) + 1
		if c > 0 && r > 0 {
			return wsproto.Size{Cols: c, Rows: r}
		}
	}
	return wsproto.Size{Cols: 80, Rows: 24}
}

// checkSize sends a resize when the window changed.
func (t *Term) checkSize() {
	s := t.sizeQuery()
	t.sizeMu.Lock()
	changed := s != t.size
	t.size = s
	t.sizeMu.Unlock()
	if !changed {
		return
	}
	// Latest size wins: drop a size nobody has read yet.
	select {
	case <-t.rs:
	default:
	}
	select {
	case t.rs <- s:
	default:
	}
}

func (t *Term) readLoop() {
	defer close(t.readerDone)
	defer t.releaseStop() // before readerDone: Close may then release last
	defer close(t.keys)
	defer RestoreOnPanic()
	recs := make([]inputRecord, 128)
	var dec KeyDecoder
	lastPoll := time.Now()
	for {
		// The stop event comes first: WaitForMultipleObjects reports the
		// lowest signalled index, so stopping wins over pending input.
		ev, err := windows.WaitForMultipleObjects([]windows.Handle{t.stop, t.hIn}, false, uint32(pollInterval/time.Millisecond))
		select {
		case <-t.closed:
			// The console may be restored already: touch it no more, and
			// leave pending input for whoever has the console next.
			return
		default:
		}
		if time.Since(lastPoll) >= pollInterval {
			t.checkSize()
			lastPoll = time.Now()
		}
		switch {
		case err != nil:
			t.readErr = err
			return
		case ev == windows.WAIT_OBJECT_0:
			return
		case ev == uint32(windows.WAIT_TIMEOUT):
			continue
		case ev != windows.WAIT_OBJECT_0+1:
			t.readErr = errors.New("waiting for console input failed")
			return
		}
		n, err := t.readRecords(recs)
		select {
		case <-t.closed:
			return // closed during the read: handle none of it
		default:
		}
		if err != nil {
			t.readErr = err
			return
		}
		var out []byte
		for i := range n {
			switch recs[i].EventType {
			case windows.KEY_EVENT:
				k := (*keyEventRecord)(unsafe.Pointer(&recs[i].Event[0]))
				out = dec.Feed(out, KeyEvent{KeyDown: k.KeyDown != 0, RepeatCount: k.RepeatCount, VirtualKey: k.VirtualKeyCode, Char: k.UnicodeChar})
			case windows.WINDOW_BUFFER_SIZE_EVENT:
				t.checkSize()
				lastPoll = time.Now()
			}
		}
		if len(out) == 0 {
			continue
		}
		TestHook("input") // testhooks builds: a panic on the console reader goroutine
		select {
		case t.keys <- out:
		case <-t.closed:
			return
		}
	}
}

// ---- exec output ----------------------------------------------------------

// EnableVT turns on VT processing for a console output handle and reports
// whether ANSI sequences will be interpreted. The original mode is put back
// by RestoreAll when bruny exits.
func EnableVT(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	if windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT) != nil {
		return false
	}
	var once sync.Once
	register(func() { once.Do(func() { _ = windows.SetConsoleMode(h, mode) }) })
	return true
}

// ExecOutput prepares stdout and stderr for exec: on a console it turns on
// VT processing (so remote colours render) and the UTF-8 output code page,
// and returns writers that pass bytes to WriteFile unchanged. Redirected
// handles are returned as they are. restore puts the console back and is
// idempotent; it is also registered with RestoreAll.
func ExecOutput(stdout, stderr *os.File) (outW, errW io.Writer, restore func()) {
	outW, errW = stdout, stderr
	type saved struct {
		h    windows.Handle
		mode uint32
	}
	var modes []saved
	anyConsole := false
	wrap := func(f *os.File) io.Writer {
		h := windows.Handle(f.Fd())
		var m uint32
		if windows.GetConsoleMode(h, &m) != nil {
			return f
		}
		anyConsole = true
		modes = append(modes, saved{h, m})
		_ = windows.SetConsoleMode(h, m|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT)
		return rawWriter{h}
	}
	outW = wrap(stdout)
	errW = wrap(stderr)
	if !anyConsole {
		return outW, errW, func() {}
	}
	cp, _ := windows.GetConsoleOutputCP()
	_ = windows.SetConsoleOutputCP(cpUTF8)
	var once sync.Once
	var id int
	restore = func() {
		once.Do(func() {
			for i := len(modes) - 1; i >= 0; i-- {
				_ = windows.SetConsoleMode(modes[i].h, modes[i].mode)
			}
			if cp != 0 {
				_ = windows.SetConsoleOutputCP(cp)
			}
			unregister(id)
		})
	}
	id = register(restore)
	return outW, errW, restore
}

type rawWriter struct{ h windows.Handle }

func (w rawWriter) Write(p []byte) (int, error) { return writeAll(w.h, p) }
