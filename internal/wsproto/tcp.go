package wsproto

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strconv"

	"github.com/coder/websocket"
)

// DefaultTCPPort is the only port the tcp endpoint allows today.
const DefaultTCPPort = 22

// Tunnel relays a raw TCP stream to a port on the machine (the tcp
// endpoint). Bytes from in go out as binary frames; when in ends,
// {"eof":true} half-closes the connection and Tunnel keeps copying the
// remote side to out until the server closes with 1000, which returns nil.
// This is the transport for "ssh --stdio" (OpenSSH ProxyCommand).
func (d *Dialer) Tunnel(ctx context.Context, vmID string, port int, in io.Reader, out io.Writer) error {
	if port == 0 {
		port = DefaultTCPPort
	}
	q := url.Values{"port": {strconv.Itoa(port)}}
	conn, _, err := d.dial(ctx, vmID, TCP, q, nil)
	if err != nil {
		return err
	}
	rctx, rcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer rcancel()

	readDone := make(chan error, 1)
	go func() {
		defer guard()
		for {
			typ, data, err := conn.Read(rctx)
			if err != nil {
				readDone <- asClose(err)
				return
			}
			if typ != websocket.MessageBinary || len(data) == 0 {
				continue
			}
			if _, err := out.Write(data); err != nil {
				readDone <- err
				return
			}
		}
	}()
	inw := startInput(in, func() inputResult { return pumpStdin(rctx, conn, in) })
	defer inw.stop()

	finish := func(err error) error {
		closeNow(conn, d.CloseTimeout, rcancel)
		// A stdin read failure that raced the remote close still counts.
		inw.stop()
		if rerr := inw.readErr(); rerr != nil {
			return fmt.Errorf("reading standard input: %w", rerr)
		}
		if CloseCode(err) == CodeNormal {
			return nil
		}
		return err
	}
	for {
		select {
		case err := <-readDone:
			return finish(err)
		case ir := <-inw.result():
			ir = inw.take(ir)
			switch ir.kind {
			case inputEOF:
				continue // half-closed; keep copying the remote side
			case inputReadErr:
				closeWith(conn, websocket.StatusInternalError, "client stdin failed", d.CloseTimeout, rcancel)
				return fmt.Errorf("reading standard input: %w", ir.err)
			default:
				if err, ok := awaitResult(ctx, readDone, d.CloseTimeout); ok {
					return finish(err)
				}
				closeNow(conn, d.CloseTimeout, rcancel)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("sending standard input: %w", asClose(ir.err))
			}
		case <-ctx.Done():
			closeNow(conn, d.CloseTimeout, rcancel)
			return ctx.Err()
		}
	}
}
