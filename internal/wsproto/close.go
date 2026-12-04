package wsproto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/coder/websocket"
)

// Close codes (SPEC §3).
const (
	CodeNormal          = 1000 // exec exited after {"exit"}, or tcp port closed
	CodeSessionEnded    = 4000 // the shell or attach session ended
	CodeTerminalDown    = 4001 // terminal unreachable, retry shortly
	CodeMachineMoved    = 4002 // machine moved hosts, reconnect
	CodeMachinePaused   = 4003 // machine paused; reason says whether reconnecting wakes it
	CodeCommandRequired = 4004 // exec's first message was not a command
)

// CloseError is a session that the server closed with a code other than the
// one the caller expected. Reason is the server's text, shown to the user.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string {
	var what string
	switch e.Code {
	case CodeNormal:
		what = "the connection was closed"
	case CodeSessionEnded:
		what = "the session ended"
	case CodeTerminalDown:
		what = "the machine's terminal cannot be reached; try again in a moment"
	case CodeMachineMoved:
		what = "the machine moved to another host; connect again"
	case CodeMachinePaused:
		what = "the machine paused"
	case CodeCommandRequired:
		what = "the server did not receive the command"
	case 1009:
		what = "the machine sent a message larger than 1 MiB"
	case -1, 1005, 1006:
		what = "the connection to the machine was lost"
	default:
		what = fmt.Sprintf("the connection closed (code %d)", e.Code)
	}
	r := strings.TrimSpace(e.Reason)
	if r == "" {
		return what
	}
	// The reason is the server's own explanation; keep it verbatim.
	return what + ": " + r
}

// Retryable reports whether connecting again is likely to work (4001, 4002).
func (e *CloseError) Retryable() bool {
	return e.Code == CodeTerminalDown || e.Code == CodeMachineMoved
}

// asClose turns a read error into a *CloseError, or returns the error as is
// when it is not about the connection closing.
func asClose(err error) error {
	if err == nil {
		return nil
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return &CloseError{Code: int(ce.Code), Reason: ce.Reason}
	}
	if errors.Is(err, websocket.ErrMessageTooBig) {
		return &CloseError{Code: 1009}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return &CloseError{Code: 1006}
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return &CloseError{Code: 1006, Reason: err.Error()}
}

// CloseCode returns the close code in err, or -1.
func CloseCode(err error) int {
	var ce *CloseError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return -1
}
