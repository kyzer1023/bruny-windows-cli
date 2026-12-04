// Package wsproto speaks the Bruny WebSocket API (SPEC §3,
// https://docs.bruny.dev/websockets): exec, shell, attach and tcp sessions
// over github.com/coder/websocket.
//
// Common rules it implements:
//   - wss://{host}/v1/vms/{id}/{exec|shell|attach|tcp} with
//     "Authorization: Bearer <key>" and "User-Agent: bruny-cli/<ver>". The key
//     is only sent where api.BearerAllowed allows, and a redirect that leaves
//     the origin is refused (as in internal/api).
//   - A failed upgrade is an ordinary API error (*api.Error).
//   - A read is always pending while a session is open, so the server's 20 s
//     pings get their pongs.
//   - Outgoing binary data is sent in frames of at most 32 KiB (the server's
//     message limit is 1 MiB).
//   - Close codes are mapped to *CloseError, which keeps the server's reason.
package wsproto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

// PanicHook, if set, runs when a session goroutine panics, before the panic
// continues. The CLI sets it to restore the console, because a panic in a
// goroutine does not run main's deferred calls.
var PanicHook func()

func guard() {
	if r := recover(); r != nil {
		if PanicHook != nil {
			PanicHook()
		}
		panic(r)
	}
}

// MaxChunk is the largest binary frame the client sends.
const MaxChunk = 32 << 10

// MaxMessage is the server's message size limit, used as the read limit.
const MaxMessage = 1 << 20

// Endpoint names.
const (
	Exec   = "exec"
	Shell  = "shell"
	Attach = "attach"
	TCP    = "tcp"
)

// Dialer opens WebSocket sessions to one Bruny origin.
type Dialer struct {
	// BaseURL is the API origin, for example https://app.bruny.dev.
	BaseURL   string
	APIKey    string
	UserAgent string
	// HTTP is used for the upgrade request (tests pass the fake's client).
	HTTP *http.Client
	// CloseTimeout bounds the close handshake when a session is ended
	// locally (default 500 ms, so Ctrl+C and console close exit promptly).
	CloseTimeout time.Duration
}

// sessionURL builds the https URL for an endpoint; coder/websocket treats
// https as wss.
func (d *Dialer) sessionURL(vmID, endpoint string, q url.Values) (*url.URL, error) {
	u, err := api.ParseBaseURL(d.BaseURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	u.RawPath = u.EscapedPath() + "/v1/vms/" + url.PathEscape(vmID) + "/" + endpoint
	u.Path += "/v1/vms/" + vmID + "/" + endpoint
	u.RawQuery = q.Encode()
	return u, nil
}

// dial opens a session. extra holds endpoint-specific headers. The response
// headers of the upgrade are returned for the exec fast path.
func (d *Dialer) dial(ctx context.Context, vmID, endpoint string, q url.Values, extra http.Header) (*websocket.Conn, http.Header, error) {
	u, err := d.sessionURL(vmID, endpoint, q)
	if err != nil {
		return nil, nil, err
	}
	if !api.BearerAllowed(u) {
		return nil, nil, &api.Error{Code: "insecure_url", Message: fmt.Sprintf("refusing to send your API key to %s over plain http; the Bruny address must start with https://", u.Host)}
	}
	h := http.Header{}
	for k, v := range extra {
		h[k] = v
	}
	if d.UserAgent != "" {
		h.Set("User-Agent", d.UserAgent)
	}
	if d.APIKey != "" {
		h.Set("Authorization", "Bearer "+d.APIKey)
	}
	hc := d.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	// Same posture as internal/api: never follow a redirect off this origin
	// (coder/websocket rewrites ws/wss to http/https before the check runs).
	hc = api.GuardRedirects(hc, u.Scheme, u.Host)
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(dctx, u.String(), &websocket.DialOptions{HTTPClient: hc, HTTPHeader: h})
	if err != nil {
		if errors.Is(err, api.ErrUnsafeRedirect) {
			return nil, nil, api.ErrUnsafeRedirect
		}
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			var body []byte
			if resp.Body != nil {
				body, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
			}
			return nil, nil, upgradeError(resp.StatusCode, body)
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("could not connect to the machine: %w", err)
	}
	conn.SetReadLimit(MaxMessage)
	return conn, resp.Header, nil
}

func (d Dialer) dialTerminal(ctx context.Context, vmID, endpoint string) (*websocket.Conn, io.Closer, error) {
	var hc http.Client
	if d.HTTP != nil {
		hc = *d.HTTP
	}
	if hc.Transport == nil {
		hc.Transport = http.DefaultTransport
	}
	transport := &upgradeTransport{RoundTripper: hc.Transport}
	hc.Transport = transport
	d.HTTP = &hc
	conn, _, err := d.dial(ctx, vmID, endpoint, nil, nil)
	return conn, transport.upgraded, err
}

// Keep the upgraded stream available to interrupt an in-flight Close.
// In coder/websocket v1.8.15, a concurrent CloseNow only waits for Close.
type upgradeTransport struct {
	http.RoundTripper
	upgraded *upgradedStream
}

func (t *upgradeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		if stream, ok := resp.Body.(io.ReadWriteCloser); ok {
			t.upgraded = &upgradedStream{stream, sync.OnceValue(stream.Close)}
			resp.Body = t.upgraded
		}
	}
	return resp, err
}

type upgradedStream struct {
	io.ReadWriteCloser
	closeOnce func() error
}

func (s *upgradedStream) Close() error { return s.closeOnce() }

// upgradeError decodes a failed upgrade (400, 401, 403, 404, 409, 503) into
// an *api.Error with a message people can act on when the server sent none.
func upgradeError(status int, body []byte) error {
	e := api.DecodeError(status, body)
	if e.Message == "" {
		switch e.Code {
		case "not_running":
			e.Message = "the machine is not running"
		case "host_unreachable", "machine_unreachable":
			e.Message = "the machine cannot be reached right now; try again shortly"
		case "api_key_required":
			e.Message = "this needs an API key; run \"bruny login\""
		}
	}
	return e
}

// closeNow ends conn with a normal close (1000). If the peer has not
// finished the close handshake within timeout, cancelRead is called: it
// cancels the context of the session's pending read, and coder/websocket
// then drops the connection at once. closeNow never waits longer than
// timeout, so Ctrl+C and a console close exit promptly.
func closeNow(conn *websocket.Conn, timeout time.Duration, cancelRead func()) {
	closeWith(conn, websocket.StatusNormalClosure, "", timeout, cancelRead)
}

const defaultCloseTimeout = 500 * time.Millisecond

// closeWith is closeNow with another code, for sessions that end because
// of a local failure (the remote side must not take it for a normal end).
func closeWith(conn *websocket.Conn, code websocket.StatusCode, reason string, timeout time.Duration, cancelRead func()) {
	if timeout <= 0 {
		timeout = defaultCloseTimeout
	}
	done := startClose(conn, code, reason)
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		cancelRead()
	}
}

func startClose(conn *websocket.Conn, code websocket.StatusCode, reason string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer guard()
		_ = conn.Close(code, reason)
		close(done)
	}()
	return done
}

// writeChunks sends p as binary frames of at most MaxChunk bytes.
func writeChunks(ctx context.Context, conn *websocket.Conn, p []byte) error {
	for len(p) > 0 {
		n := min(len(p), MaxChunk)
		if err := conn.Write(ctx, websocket.MessageBinary, p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func writeText(ctx context.Context, conn *websocket.Conn, s string) error {
	return conn.Write(ctx, websocket.MessageText, []byte(s))
}
