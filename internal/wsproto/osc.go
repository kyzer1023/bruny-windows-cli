package wsproto

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"time"
)

// SessionNote is the attach header the server sends on join:
// ESC ] 5379 ; bruny-session ; new BEL, or
// ESC ] 5379 ; bruny-session ; resumed ; <unix-start> BEL.
type SessionNote struct {
	Resumed bool
	// Started is when a resumed session began (zero when unknown).
	Started time.Time
}

var oscPrefix = []byte("\x1b]5379;")

// maxOSCBody bounds how much is held back while looking for the end of an
// OSC 5379 sequence; anything longer is not ours and is passed through.
const maxOSCBody = 512

const (
	oscNormal = iota
	oscMatch
	oscBody
	oscBodyEsc
)

// OSCFilter removes OSC 5379 sequences from a terminal stream, even when a
// sequence is split across writes, and reports bruny-session notes. It
// writes everything else to Out unchanged. Note is called in stream order:
// output before the sequence has been written when it runs.
type OSCFilter struct {
	Out  io.Writer
	Note func(SessionNote)

	state int
	pend  []byte
	body  []byte
}

// Write filters p. It always consumes all of p unless Out fails.
func (f *OSCFilter) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		b := p[i]
		switch f.state {
		case oscNormal:
			if b == 0x1b {
				f.pend = append(f.pend[:0], b)
				f.state = oscMatch
				continue
			}
			out = append(out, b)
		case oscMatch:
			f.pend = append(f.pend, b)
			if bytes.HasPrefix(oscPrefix, f.pend) {
				if len(f.pend) == len(oscPrefix) {
					f.state, f.body, f.pend = oscBody, f.body[:0], f.pend[:0]
				}
				continue
			}
			// Not ours: pass the held bytes and look at b again.
			out = append(out, f.pend[:len(f.pend)-1]...)
			f.pend, f.state = f.pend[:0], oscNormal
			i--
		case oscBody:
			switch b {
			case 0x07:
				var err error
				if out, err = f.finish(out); err != nil {
					return i, err
				}
			case 0x1b:
				f.state = oscBodyEsc
			default:
				f.body = append(f.body, b)
				if len(f.body) > maxOSCBody {
					out = append(append(out, oscPrefix...), f.body...)
					f.body, f.state = f.body[:0], oscNormal
				}
			}
		case oscBodyEsc:
			if b == '\\' { // ST terminator
				var err error
				if out, err = f.finish(out); err != nil {
					return i, err
				}
				continue
			}
			out = append(append(append(out, oscPrefix...), f.body...), 0x1b)
			f.body, f.state = f.body[:0], oscNormal
			i--
		}
	}
	if len(out) > 0 {
		if _, err := f.Out.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// finish writes the output so far, then reports the sequence.
func (f *OSCFilter) finish(out []byte) ([]byte, error) {
	if len(out) > 0 {
		if _, err := f.Out.Write(out); err != nil {
			return out, err
		}
		out = out[:0]
	}
	body := string(f.body)
	f.body, f.state = f.body[:0], oscNormal
	if n, ok := parseNote(body); ok && f.Note != nil {
		f.Note(n)
	}
	return out, nil
}

// Idle delays before held bytes are written anyway: a lone ESC or a
// partial prefix that might still become "ESC ] 5379 ;" waits briefly; a
// started OSC 5379 body waits longer for its terminator.
const (
	OSCPrefixIdle = 50 * time.Millisecond
	OSCBodyIdle   = time.Second
)

// HoldDelay is how long the caller should let the stream sit idle before
// calling Flush, or 0 when nothing is held back.
func (f *OSCFilter) HoldDelay() time.Duration {
	switch f.state {
	case oscMatch:
		return OSCPrefixIdle
	case oscBody, oscBodyEsc:
		return OSCBodyIdle
	}
	return 0
}

// Flush writes any bytes held back (at the end of the stream, or when it
// has been idle for HoldDelay).
func (f *OSCFilter) Flush() error {
	var rest []byte
	switch f.state {
	case oscMatch:
		rest = f.pend
	case oscBody:
		rest = append(append([]byte{}, oscPrefix...), f.body...)
	case oscBodyEsc:
		rest = append(append(append([]byte{}, oscPrefix...), f.body...), 0x1b)
	}
	f.state, f.pend, f.body = oscNormal, f.pend[:0], f.body[:0]
	if len(rest) == 0 {
		return nil
	}
	_, err := f.Out.Write(rest)
	return err
}

func parseNote(body string) (SessionNote, bool) {
	parts := strings.Split(body, ";")
	if len(parts) < 2 || parts[0] != "bruny-session" {
		return SessionNote{}, false
	}
	switch parts[1] {
	case "new":
		return SessionNote{}, true
	case "resumed":
		n := SessionNote{Resumed: true}
		if len(parts) >= 3 {
			if sec, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64); err == nil && sec > 0 {
				n.Started = time.Unix(sec, 0)
			}
		}
		return n, true
	}
	return SessionNote{}, false
}
