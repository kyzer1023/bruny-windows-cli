package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/kyzer1023/bruny-windows-cli/internal/console"
)

func systemIO(stdin, stdout, stderr *os.File) *IO {
	isTerm := func(f *os.File) func() bool {
		return func() bool { return term.IsTerminal(int(f.Fd())) }
	}
	io := &IO{
		// A redirected stdin is read so that exec can interrupt a blocked
		// read when the command ends (console.CancelableReader).
		Stdin:            console.NewCancelableReader(stdin),
		Stdout:           stdout,
		Stderr:           stderr,
		Getenv:           os.Getenv,
		StdinIsTerminal:  isTerm(stdin),
		StdoutIsTerminal: isTerm(stdout),
		StderrIsTerminal: isTerm(stderr),
		OpenBrowser:      openBrowser,
		OpenTerminal: func(command string) (Terminal, error) {
			t, err := console.Open(command)
			if err != nil {
				return nil, err
			}
			return t, nil
		},
		ExecOutput: func() (io.Writer, io.Writer, func()) { return console.ExecOutput(stdout, stderr) },
	}
	io.ReadSecret = func(ctx context.Context, prompt string) (string, error) {
		fmt.Fprint(stderr, prompt)
		if term.IsTerminal(int(stdin.Fd())) {
			// readSecretTerminal owns the echo-off/restore cycle and
			// cancels its own read, so the mode is always put back.
			s, err := readSecretTerminal(ctx, stdin)
			fmt.Fprintln(stderr)
			return s, err
		}
		line, err := readCtx(ctx, func() (string, error) { return bufio.NewReader(stdin).ReadString('\n') })
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	// https://no-color.org: any non-empty NO_COLOR turns colour off.
	if os.Getenv("NO_COLOR") == "" && io.StdoutIsTerminal() {
		io.Color = enableVT(stdout)
	}
	if io.StderrIsTerminal() {
		enableVT(stderr)
	}
	return io
}
