//go:build windows

package console

import (
	"errors"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// fakeConsoleTerm builds a Term whose "console input" is an always
// signalled event and whose records come from a stub that is slow, so a
// Close that does not wait for the reader would restore mid-read.
func fakeConsoleTerm(t *testing.T) (term *Term, reading *atomic.Bool, restoredWhileReading *atomic.Bool, stop windows.Handle) {
	t.Helper()
	in, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(in) })
	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	term = newTerm(in, 0)
	term.stop = stopEv
	reading, restoredWhileReading = new(atomic.Bool), new(atomic.Bool)
	term.readRecords = func(recs []inputRecord) (int, error) {
		reading.Store(true)
		defer reading.Store(false)
		time.Sleep(20 * time.Millisecond)
		recs[0] = inputRecord{EventType: windows.KEY_EVENT}
		k := (*keyEventRecord)(unsafe.Pointer(&recs[0].Event[0]))
		*k = keyEventRecord{KeyDown: 1, RepeatCount: 1, UnicodeChar: 'a'}
		return 1, nil
	}
	term.restoreModes = func() {
		select {
		case <-term.readerDone:
		default:
			restoredWhileReading.Store(true)
		}
		if reading.Load() {
			restoredWhileReading.Store(true)
		}
	}
	go term.readLoop()
	return term, reading, restoredWhileReading, stopEv
}

func TestCloseJoinsReaderBeforeRestore(t *testing.T) {
	term, _, restoredWhileReading, stop := fakeConsoleTerm(t)
	buf := make([]byte, 8)
	if n, err := term.Read(buf); err != nil || string(buf[:n]) != "a" {
		t.Fatalf("read %q %v", buf[:n], err)
	}
	time.Sleep(5 * time.Millisecond) // likely inside the next slow read
	if err := term.Close(); err != nil {
		t.Fatal(err)
	}
	if restoredWhileReading.Load() {
		t.Fatal("console restored while the reader was still running")
	}
	select {
	case <-term.readerDone:
	default:
		t.Fatal("Close returned before the reader stopped")
	}
	// The stop event was released.
	if _, err := windows.WaitForSingleObject(stop, 0); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatal("stop event handle was not closed")
	}
	// Idempotent, and reads end.
	if err := term.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := term.Read(buf); !errors.Is(err, io.EOF) && !errors.Is(err, wsproto.ErrReadCanceled) {
		t.Fatalf("read after close: %v", err)
	}
}

// The stop event wins even while input is always pending.
func TestStopHasPriorityOverInput(t *testing.T) {
	term, _, _, _ := fakeConsoleTerm(t)
	_ = windows.SetEvent(term.stop)
	select {
	case <-term.readerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("reader kept reading input after stop")
	}
	_ = term.Close()
}

func TestTermCancelRead(t *testing.T) {
	term, _, _, _ := fakeConsoleTerm(t)
	defer term.Close()
	buf := make([]byte, 8)
	// Drain until the reader is producing, then cancel.
	if _, err := term.Read(buf); err != nil {
		t.Fatal(err)
	}
	term.CancelRead()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := term.Read(buf)
		if errors.Is(err, wsproto.ErrReadCanceled) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("read did not cancel: %v", err)
		}
	}
}

func TestCancelableReaderPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cr := NewCancelableReader(r)
	if _, ok := cr.(wsproto.ReadCanceler); !ok {
		t.Fatal("pipe reader is not cancelable")
	}
	if _, err := w.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := cr.Read(buf); err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	// A read with no data blocks until cancelled.
	done := make(chan error, 1)
	go func() {
		_, err := cr.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("read returned early: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	start := time.Now()
	cr.(wsproto.ReadCanceler).CancelRead()
	select {
	case err := <-done:
		if !errors.Is(err, wsproto.ErrReadCanceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CancelRead did not interrupt the blocked ReadFile")
	}
	t.Logf("cancelled in %v", time.Since(start))
}

func TestCancelableReaderEOF(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cr := NewCancelableReader(r)
	_, _ = w.Write([]byte("x"))
	_ = w.Close()
	b, err := io.ReadAll(cr)
	if err != nil || string(b) != "x" {
		t.Fatalf("%q %v", b, err)
	}
}

// R4: when the reader outlives Close's join timeout, the stop event stays
// valid while it runs and is closed by the reader when it returns; the
// reader does not read the console again after Close.
func TestStopClosedWhenReaderOutlivesClose(t *testing.T) {
	old := closeJoinTimeout
	closeJoinTimeout = 50 * time.Millisecond
	defer func() { closeJoinTimeout = old }()

	in, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(in)
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	term := newTerm(in, 0)
	term.stop = stop
	inRead, release := make(chan struct{}), make(chan struct{})
	var reads, sizeChecks atomic.Int32
	term.readRecords = func(recs []inputRecord) (int, error) {
		if reads.Add(1) == 1 {
			close(inRead)
			<-release // stuck past Close's join timeout
		}
		// The late read comes back with a resize, which must not be
		// handled (no console size query) once Close has run.
		recs[0] = inputRecord{EventType: windows.WINDOW_BUFFER_SIZE_EVENT}
		return 1, nil
	}
	term.sizeQuery = func() wsproto.Size {
		sizeChecks.Add(1)
		return wsproto.Size{Cols: 1, Rows: 1}
	}
	term.restoreModes = func() {}
	go term.readLoop()
	<-inRead

	if err := term.Close(); err != nil {
		t.Fatal(err)
	}
	checksAtClose := sizeChecks.Load()
	// Close gave up waiting: the reader still holds the event.
	if ev, err := windows.WaitForSingleObject(stop, 0); err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("stop event closed under the running reader: %v %v", ev, err)
	}
	close(release)
	select {
	case <-term.readerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not stop")
	}
	if _, err := windows.WaitForSingleObject(stop, 0); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatal("stop event leaked after the late reader returned")
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("console read %d times; none after Close", n)
	}
	if n := sizeChecks.Load(); n != checksAtClose {
		t.Fatalf("window size queried %d times after Close", n-checksAtClose)
	}
	_ = term.Close() // still idempotent
}

// R5: the reader keeps the *os.File alive, so the file's finalizer cannot
// close the handle under it when the caller drops its reference.
func TestCancelableReaderSurvivesGC(t *testing.T) {
	cr, w := pipeReaderOnly(t)
	defer w.Close()
	for i := 0; i < 3; i++ {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := w.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := cr.Read(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("read after GC: %q %v", buf[:n], err)
	}
	// A blocked read is still cancellable after another collection.
	done := make(chan error, 1)
	go func() {
		_, err := cr.Read(buf)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	cr.(wsproto.ReadCanceler).CancelRead()
	select {
	case err := <-done:
		if !errors.Is(err, wsproto.ErrReadCanceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CancelRead did not interrupt the read")
	}
}

// pipeReaderOnly returns a CancelableReader over a new pipe's read end and
// the write end; no *os.File for the read end is kept by the caller.
func pipeReaderOnly(t *testing.T) (io.Reader, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	return NewCancelableReader(r), w
}

// R3b: CancelRead stops trying after cancelSpin even if a read never
// reports back.
func TestCancelableReaderSpinIsBounded(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cr := NewCancelableReader(r).(*CancelableReader)
	cr.reading.Add(1) // a read that never finishes
	start := time.Now()
	cr.CancelRead()
	if el := time.Since(start); el > cancelSpin+100*time.Millisecond {
		t.Fatalf("CancelRead spun for %v", el)
	}
}
