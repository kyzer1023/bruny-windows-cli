//go:build windows

// Package testpty runs programs inside a real Windows pseudoconsole
// (CreatePseudoConsole) for the T3a tests (PLAN §3.1): it writes keystrokes
// as a terminal would, collects the rendered output, resizes the console,
// and closes it.
package testpty

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PTY is one pseudoconsole.
type PTY struct {
	hpc    windows.Handle
	in     *os.File // we write keystrokes here
	out    *os.File // conhost writes rendered output here
	mu     sync.Mutex
	buf    []byte
	closed bool
	done   chan struct{}
}

// New creates a pseudoconsole of cols x rows.
func New(cols, rows int) (*PTY, error) {
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, err
	}
	var hpc windows.Handle
	err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, inR, outW, 0, &hpc)
	// conhost has its own copies of these ends now.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	if err != nil {
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		return nil, fmt.Errorf("CreatePseudoConsole: %w", err)
	}
	p := &PTY{hpc: hpc, in: os.NewFile(uintptr(inW), "pty-in"), out: os.NewFile(uintptr(outR), "pty-out"), done: make(chan struct{})}
	go p.drain()
	return p, nil
}

// drain keeps reading output: conhost blocks when its output pipe is full.
func (p *PTY) drain() {
	defer close(p.done)
	b := make([]byte, 32<<10)
	for {
		n, err := p.out.Read(b)
		if n > 0 {
			p.mu.Lock()
			p.buf = append(p.buf, b[:n]...)
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// Write sends bytes to the console as typed input (UTF-8 and VT).
func (p *PTY) Write(s string) error {
	_, err := p.in.Write([]byte(s))
	return err
}

// Resize changes the console size.
func (p *PTY) Resize(cols, rows int) error {
	return windows.ResizePseudoConsole(p.hpc, windows.Coord{X: int16(cols), Y: int16(rows)})
}

// Close closes the pseudoconsole: attached processes get CTRL_CLOSE_EVENT.
func (p *PTY) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	windows.ClosePseudoConsole(p.hpc)
	_ = p.in.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
	_ = p.out.Close()
}

// Raw returns all output so far.
func (p *PTY) Raw() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.buf)
}

var vtRE = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// Text is the output with VT sequences removed.
func (p *PTY) Text() string { return vtRE.ReplaceAllString(p.Raw(), "") }

func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\r' || r == '\n' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

// Contains reports whether the rendered text contains s. Whitespace is
// ignored, because conhost may draw spaces as cursor movements.
func (p *PTY) Contains(s string) bool {
	return strings.Contains(squash(p.Text()), squash(s))
}

// WaitFor waits until the rendered text contains s.
func (p *PTY) WaitFor(s string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if p.Contains(s) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return p.Contains(s)
}

// Proc is a process attached to the pseudoconsole.
type Proc struct {
	Pid    uint32
	handle windows.Handle
}

// Start runs argv in the pseudoconsole with exactly env (KEY=VALUE).
// flags are extra CreateProcess flags (for example
// CREATE_NEW_PROCESS_GROUP).
func (p *PTY) Start(argv []string, env []string, flags uint32) (*Proc, error) {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	// The attribute value is the HPCON itself, not a pointer to it.
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&p.hpc)), unsafe.Sizeof(p.hpc)); err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = attrs.List()
	// Without this the child could pick up this test process's redirected
	// std handles instead of the pseudoconsole.
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = windows.InvalidHandle, windows.InvalidHandle, windows.InvalidHandle

	cmdline, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(argv))
	if err != nil {
		return nil, err
	}
	block := envBlock(env)
	var pi windows.ProcessInformation
	err = windows.CreateProcess(nil, cmdline, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|flags,
		&block[0], nil, &si.StartupInfo, &pi)
	if err != nil {
		return nil, fmt.Errorf("CreateProcess %s: %w", argv[0], err)
	}
	windows.CloseHandle(pi.Thread)
	return &Proc{Pid: pi.ProcessId, handle: pi.Process}, nil
}

// envBlock builds a sorted, double-NUL-terminated UTF-16 environment block.
func envBlock(env []string) []uint16 {
	sorted := append([]string(nil), env...)
	sort.Slice(sorted, func(i, j int) bool { return strings.ToUpper(sorted[i]) < strings.ToUpper(sorted[j]) })
	var b []uint16
	for _, kv := range sorted {
		b = append(b, utf16.Encode([]rune(kv))...)
		b = append(b, 0)
	}
	return append(b, 0)
}

// ErrTimeout is returned by Wait when the process is still running.
var ErrTimeout = errors.New("process did not exit in time")

// Wait waits for the process and returns its exit code.
func (pr *Proc) Wait(timeout time.Duration) (int, error) {
	ev, err := windows.WaitForSingleObject(pr.handle, uint32(timeout/time.Millisecond))
	if err != nil {
		return -1, err
	}
	if ev == uint32(windows.WAIT_TIMEOUT) {
		return -1, ErrTimeout
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pr.handle, &code); err != nil {
		return -1, err
	}
	return int(code), nil
}

// Running reports whether the process has not exited.
func (pr *Proc) Running() bool {
	ev, err := windows.WaitForSingleObject(pr.handle, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

// Kill terminates the process (cleanup only).
func (pr *Proc) Kill() {
	_ = windows.TerminateProcess(pr.handle, 1)
	windows.CloseHandle(pr.handle)
}
