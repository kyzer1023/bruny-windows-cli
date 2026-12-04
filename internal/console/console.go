// Package console puts the user's console into VT raw mode for interactive
// sessions (ssh, attach), reads keystrokes, tracks the window size, writes
// remote output byte for byte, and guarantees that the console is put back
// the way it was on every exit path (SPEC §6.1).
//
// The Windows implementation uses ReadConsoleInputW rather than
// os.Stdin.Read, so Ctrl+C (0x03), Ctrl+Z (0x1A), UTF-16 surrogate pairs
// and Alt+Numpad characters all arrive intact. Other systems get a portable
// fallback based on golang.org/x/term.
package console

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrLegacyConsole is returned when the console cannot do VT processing.
var ErrLegacyConsole = errors.New("this console does not support VT sequences; use Windows Terminal, or turn off \"Use legacy console\" in the console window's properties")

// PtyError is returned for interactive commands when stdin is a mintty
// (MSYS2, Git Bash, Cygwin) pty pipe, which is not a Windows console.
type PtyError struct {
	Command string // for example "attach box"
}

func (e *PtyError) Error() string {
	return fmt.Sprintf("this terminal (mintty) is not a Windows console, so an interactive session cannot run in it. Run \"winpty bruny %s\", or use Windows Terminal, PowerShell or cmd", e.Command)
}

// IsMSYSPtyName reports whether a named-pipe file name (as returned by
// GetFileInformationByHandleEx with FileNameInfo, for example
// \msys-1888ae32e00d56aa-pty0-from-master) is an MSYS2/Cygwin pty pipe.
func IsMSYSPtyName(name string) bool {
	name = strings.TrimPrefix(name, `\`)
	if !strings.HasPrefix(name, "msys-") && !strings.HasPrefix(name, "cygwin-") {
		return false
	}
	return strings.Contains(name, "-pty") && (strings.Contains(name, "-from-master") || strings.Contains(name, "-to-master"))
}

// ---- restore registry ---------------------------------------------------

type restoreEntry struct {
	id int
	fn func()
}

var (
	regMu    sync.Mutex
	regNext  int
	restores []restoreEntry
)

// register adds a restore function run by RestoreAll; the returned id
// removes it again.
func register(fn func()) int {
	regMu.Lock()
	defer regMu.Unlock()
	regNext++
	restores = append(restores, restoreEntry{regNext, fn})
	return regNext
}

func unregister(id int) {
	regMu.Lock()
	defer regMu.Unlock()
	for i, e := range restores {
		if e.id == id {
			restores = append(restores[:i], restores[i+1:]...)
			return
		}
	}
}

// RestoreAll puts back every console change this process still has in
// effect, newest first, so layered changes unwind to the original state.
// Each restore is idempotent. cmd/bruny calls it before exiting and on a
// panic, so no exit path leaves the console in raw mode.
func RestoreAll() {
	regMu.Lock()
	fns := make([]func(), 0, len(restores))
	for i := len(restores) - 1; i >= 0; i-- {
		fns = append(fns, restores[i].fn)
	}
	regMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// RestoreOnPanic is deferred at the top of goroutines that run while the
// console is in raw mode: a panic restores the console and then continues.
func RestoreOnPanic() {
	if r := recover(); r != nil {
		RestoreAll()
		panic(r)
	}
}

// ---- key decoding (platform-neutral so it can be tested anywhere) --------

// KeyEvent is the part of a KEY_EVENT_RECORD the reader needs.
type KeyEvent struct {
	KeyDown     bool
	RepeatCount uint16
	VirtualKey  uint16
	Char        uint16 // UTF-16 code unit
}

const vkMenu = 0x12 // Alt

// KeyDecoder turns console key events into UTF-8, joining surrogate pairs
// that arrive in separate records.
type KeyDecoder struct {
	high uint16
}

// Feed appends the bytes for one key event to dst.
func (d *KeyDecoder) Feed(dst []byte, ev KeyEvent) []byte {
	if ev.Char == 0 {
		return dst // a bare modifier or a key with no character
	}
	if !ev.KeyDown {
		// Alt+Numpad composition delivers its character on Alt's key-up.
		if ev.VirtualKey != vkMenu {
			return dst
		}
	}
	n := int(ev.RepeatCount)
	if n < 1 {
		n = 1
	}
	for range n {
		dst = d.unit(dst, ev.Char)
	}
	return dst
}

func (d *KeyDecoder) unit(dst []byte, u uint16) []byte {
	switch {
	case u >= 0xD800 && u <= 0xDBFF:
		if d.high != 0 {
			dst = utf8.AppendRune(dst, utf8.RuneError)
		}
		d.high = u
		return dst
	case u >= 0xDC00 && u <= 0xDFFF:
		if d.high == 0 {
			return utf8.AppendRune(dst, utf8.RuneError)
		}
		r := utf16.DecodeRune(rune(d.high), rune(u))
		d.high = 0
		return utf8.AppendRune(dst, r)
	}
	if d.high != 0 {
		dst = utf8.AppendRune(dst, utf8.RuneError)
		d.high = 0
	}
	return utf8.AppendRune(dst, rune(u))
}
