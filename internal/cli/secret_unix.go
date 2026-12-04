//go:build linux || darwin

package cli

import (
	"bufio"
	"context"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// readSecretTerminal reads one line from a terminal without echo. Like the
// Windows version it alone owns the terminal mode: echo goes off before the
// reading goroutine starts and the saved termios is restored (deferred)
// before returning, on every path.
func readSecretTerminal(ctx context.Context, f *os.File) (string, error) {
	fd := int(f.Fd())
	orig, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", err
	}
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &noEcho); err != nil {
		return "", err
	}
	defer unix.IoctlSetTermios(fd, ioctlSetTermios, orig)
	line, err := readCtx(ctx, func() (string, error) { return bufio.NewReader(f).ReadString('\n') })
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
