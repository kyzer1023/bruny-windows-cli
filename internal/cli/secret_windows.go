//go:build windows

package cli

import (
	"context"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// readSecretTerminal reads one line from a console input handle without
// echo. This function is the single owner of the console mode: it turns
// echo off before the reading goroutine starts and restores the saved mode
// (deferred) before it returns, on every path. The goroutine only reads.
// On cancellation (Ctrl+C) the pending ReadConsoleW is cancelled with
// CancelIoEx and briefly awaited before the mode is restored.
func readSecretTerminal(ctx context.Context, f *os.File) (string, error) {
	h := windows.Handle(f.Fd())
	var orig uint32
	if err := windows.GetConsoleMode(h, &orig); err != nil {
		return "", err
	}
	mode := orig&^windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT
	if err := windows.SetConsoleMode(h, mode); err != nil {
		return "", err
	}
	defer windows.SetConsoleMode(h, orig)

	type result struct {
		s   string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var line []uint16
		buf := make([]uint16, 256)
		for {
			var n uint32
			if err := windows.ReadConsole(h, &buf[0], uint32(len(buf)), &n, nil); err != nil {
				ch <- result{err: err}
				return
			}
			if n == 0 {
				ch <- result{err: io.EOF}
				return
			}
			line = append(line, buf[:n]...)
			for i, c := range line {
				if c == '\n' {
					ch <- result{s: strings.TrimRight(string(utf16.Decode(line[:i])), "\r")}
					return
				}
			}
		}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			// Ctrl+C with processed input ends the read (0 characters or
			// ERROR_OPERATION_ABORTED) just before the signal cancels ctx;
			// report that as the interrupt it is.
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
		return r.s, r.err
	case <-ctx.Done():
		_ = windows.CancelIoEx(h, nil)
		select {
		case <-ch:
		case <-time.After(500 * time.Millisecond):
		}
		return "", ctx.Err()
	}
}
