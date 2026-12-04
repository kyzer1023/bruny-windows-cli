package escape

import (
	"bytes"
	"testing"
)

func scanAll(chunks ...string) (string, bool) {
	s := New()
	var out []byte
	for _, c := range chunks {
		var det bool
		out, det = s.Scan(out, []byte(c))
		if det {
			return string(out), true
		}
	}
	return string(s.Flush(out)), false
}

func TestScan(t *testing.T) {
	cases := []struct {
		name   string
		chunks []string
		want   string
		detach bool
	}{
		{"plain", []string{"ls -la\r"}, "ls -la\r", false},
		{"detach at start", []string{"~."}, "", true},
		{"detach after CR", []string{"echo hi\r~."}, "echo hi\r", true},
		{"detach after LF", []string{"a\n~."}, "a\n", true},
		{"tilde mid-line passes", []string{"a~.b"}, "a~.b", false},
		{"double tilde sends one", []string{"~~"}, "~", false},
		{"double tilde then dot is not escape", []string{"~~."}, "~.", false},
		{"tilde other", []string{"~x"}, "~x", false},
		{"tilde CR keeps line start", []string{"~\r~."}, "~\r", true},
		{"split across chunks", []string{"abc\r~", "."}, "abc\r", true},
		{"split CR and tilde", []string{"abc\r", "~", "."}, "abc\r", true},
		{"split double tilde", []string{"~", "~", "x"}, "~x", false},
		{"bytes after detach dropped", []string{"~.rest"}, "", true},
		{"paste with escape on later line", []string{"line1\rline2\r~.\rline3"}, "line1\rline2\r", true},
		{"held tilde flushed at end", []string{"~"}, "~", false},
		{"ctrl-c is ordinary", []string{"\x03~."}, "\x03~.", false},
		{"tilde tilde at line start then CR", []string{"~~\r~."}, "~\r", true},
		{"utf8 passes", []string{"héllo 😀\r"}, "héllo 😀\r", false},
		{"empty chunks", []string{"", "~", "", "."}, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, det := scanAll(c.chunks...)
			if got != c.want || det != c.detach {
				t.Fatalf("got %q detach=%v, want %q detach=%v", got, det, c.want, c.detach)
			}
		})
	}
}

// TestByteByByte checks that splitting every input into single bytes gives
// the same result as one chunk.
func TestByteByByte(t *testing.T) {
	inputs := []string{"a\r~.", "~~~.", "~~\r~~x", "\n~?\r~.", "x~\r~~.", "~", "~~~"}
	for _, in := range inputs {
		whole, wd := scanAll(in)
		var chunks []string
		for i := 0; i < len(in); i++ {
			chunks = append(chunks, in[i:i+1])
		}
		split, sd := scanAll(chunks...)
		if whole != split || wd != sd {
			t.Errorf("%q: whole %q/%v, bytewise %q/%v", in, whole, wd, split, sd)
		}
	}
}

func TestPending(t *testing.T) {
	s := New()
	out, _ := s.Scan(nil, []byte("~"))
	if len(out) != 0 || !s.Pending() {
		t.Fatalf("want held tilde, got %q pending=%v", out, s.Pending())
	}
	out, _ = s.Scan(nil, []byte("a"))
	if string(out) != "~a" || s.Pending() {
		t.Fatalf("got %q", out)
	}
}

// reference is a direct, obviously-correct model of the rules used by the
// fuzz target to cross-check Scan with arbitrary chunking.
func reference(in []byte) ([]byte, bool) {
	var out []byte
	lineStart := true
	for i := 0; i < len(in); i++ {
		b := in[i]
		if b == '~' && lineStart {
			if i+1 >= len(in) {
				out = append(out, '~')
				lineStart = false
				break
			}
			n := in[i+1]
			i++
			switch n {
			case '.':
				return out, true
			case '~':
				out = append(out, '~')
				lineStart = false
			default:
				out = append(out, '~', n)
				lineStart = n == '\r' || n == '\n'
			}
			continue
		}
		out = append(out, b)
		lineStart = b == '\r' || b == '\n'
	}
	return out, false
}

func FuzzScan(f *testing.F) {
	f.Add([]byte("hello\r~."), uint8(3))
	f.Add([]byte("~~~.\n~x"), uint8(1))
	f.Add([]byte("\r\n~\r~~"), uint8(2))
	f.Fuzz(func(t *testing.T, in []byte, step uint8) {
		want, wantDet := reference(in)
		s := New()
		var got []byte
		det := false
		n := int(step%7) + 1
		for i := 0; i < len(in) && !det; i += n {
			got, det = s.Scan(got, in[i:min(i+n, len(in))])
		}
		if !det {
			got = s.Flush(got)
		}
		if det != wantDet || !bytes.Equal(got, want) {
			t.Fatalf("in %q step %d: got %q/%v want %q/%v", in, n, got, det, want, wantDet)
		}
	})
}
