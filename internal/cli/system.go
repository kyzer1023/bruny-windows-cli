package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

func systemIO(stdin, stdout, stderr *os.File) *IO {
	isTerm := func(f *os.File) func() bool {
		return func() bool { return term.IsTerminal(int(f.Fd())) }
	}
	io := &IO{
		Stdin:            stdin,
		Stdout:           stdout,
		Stderr:           stderr,
		Getenv:           os.Getenv,
		StdinIsTerminal:  isTerm(stdin),
		StdoutIsTerminal: isTerm(stdout),
		StderrIsTerminal: isTerm(stderr),
		OpenBrowser:      openBrowser,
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
