// Command bruny is a native Windows build of the Bruny command-line tool.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/kyzer1023/bruny-windows-cli/internal/cli"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	if version != "" {
		cli.Version = version
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Main(ctx, os.Args[1:], cli.DefaultIO())
	stop()
	os.Exit(code)
}
