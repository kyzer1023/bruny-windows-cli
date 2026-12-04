// Command bruny is a native Windows build of the Bruny command-line tool.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/kyzer1023/bruny-windows-cli/internal/cli"
	"github.com/kyzer1023/bruny-windows-cli/internal/console"
	"github.com/kyzer1023/bruny-windows-cli/internal/update"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	update.Cleanup()
	if version != "" {
		cli.Version = version
	}
	// Every exit path puts the console back: a panic in a session goroutine
	// (PanicHook), a panic here (recover, restore, panic on), and the
	// normal exit below. Ctrl+Break arrives as os.Interrupt; closing the
	// window, logoff and shutdown as SIGTERM (the Go runtime holds the
	// process for them while the session closes and the console is
	// restored).
	wsproto.PanicHook = console.RestoreAll
	defer func() {
		if r := recover(); r != nil {
			console.RestoreAll()
			panic(r)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Main(ctx, os.Args[1:], cli.DefaultIO())
	stop()
	console.RestoreAll()
	os.Exit(code)
}
