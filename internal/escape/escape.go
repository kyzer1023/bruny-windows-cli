// Package escape implements the OpenSSH-style "~." escape scanner that
// interactive sessions run over the keystroke stream (SPEC §4.3).
//
// Rules:
//   - The scanner starts at the beginning of a line.
//   - It is at the beginning of a line again after a '\r' or '\n' has been
//     passed on, and not after any other byte has been passed on.
//   - A '~' at the beginning of a line is held back. If the next byte is '.',
//     the session detaches. If it is '~', a single '~' is passed on. Any other
//     byte passes on the held '~' followed by that byte.
//
// It is a byte-stream scanner: state carries across Scan calls, so an escape
// split over two reads (or arriving inside a paste) behaves the same as one
// typed key by key.
package escape

// Scanner holds the escape state between reads. The zero value is not ready
// for use; call New.
type Scanner struct {
	atLineStart bool
	pending     bool // a '~' at the beginning of a line is being held
}

// New returns a scanner at the beginning of a line.
func New() *Scanner {
	return &Scanner{atLineStart: true}
}

// Scan processes in and appends the bytes that should be sent to dst. When
// it sees "~." at the beginning of a line it returns detach = true; the
// bytes before the escape are in the returned slice and everything after it
// is dropped.
func (s *Scanner) Scan(dst, in []byte) (out []byte, detach bool) {
	out = dst
	for _, b := range in {
		if s.pending {
			s.pending = false
			switch b {
			case '.':
				return out, true
			case '~':
				out = s.emit(out, '~')
				continue
			default:
				out = s.emit(out, '~')
				out = s.emit(out, b)
				continue
			}
		}
		if b == '~' && s.atLineStart {
			s.pending = true
			continue
		}
		out = s.emit(out, b)
	}
	return out, false
}

// Flush returns dst plus any held '~' (for example when input ends).
func (s *Scanner) Flush(dst []byte) []byte {
	if s.pending {
		s.pending = false
		return s.emit(dst, '~')
	}
	return dst
}

// Pending reports whether a '~' is being held back.
func (s *Scanner) Pending() bool { return s.pending }

func (s *Scanner) emit(out []byte, b byte) []byte {
	s.atLineStart = b == '\r' || b == '\n'
	return append(out, b)
}
