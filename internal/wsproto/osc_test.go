package wsproto

import (
	"bytes"
	"testing"
	"time"
)

func filterChunks(chunks ...string) (string, []SessionNote) {
	var out bytes.Buffer
	var notes []SessionNote
	f := &OSCFilter{Out: &out, Note: func(n SessionNote) {
		// Record where in the stream the note landed.
		out.WriteString("<NOTE>")
		notes = append(notes, n)
	}}
	for _, c := range chunks {
		_, _ = f.Write([]byte(c))
	}
	_ = f.Flush()
	return out.String(), notes
}

func TestOSCFilter(t *testing.T) {
	const newHdr = "\x1b]5379;bruny-session;new\x07"
	const resumed = "\x1b]5379;bruny-session;resumed;1700000000\x07"
	cases := []struct {
		name    string
		chunks  []string
		want    string
		resumed []bool
	}{
		{"new", []string{newHdr + "scrollback"}, "<NOTE>scrollback", []bool{false}},
		{"resumed", []string{resumed + "x"}, "<NOTE>x", []bool{true}},
		{"text before", []string{"a" + newHdr + "b"}, "a<NOTE>b", []bool{false}},
		{"other OSC passes", []string{"\x1b]0;title\x07x"}, "\x1b]0;title\x07x", nil},
		{"CSI passes", []string{"\x1b[31mred\x1b[0m"}, "\x1b[31mred\x1b[0m", nil},
		{"lone ESC at end flushed", []string{"abc\x1b"}, "abc\x1b", nil},
		{"ESC ESC", []string{"\x1b\x1b[1m"}, "\x1b\x1b[1m", nil},
		{"near miss", []string{"\x1b]537x"}, "\x1b]537x", nil},
		{"ST terminator", []string{"\x1b]5379;bruny-session;new\x1b\\z"}, "<NOTE>z", []bool{false}},
		{"unknown 5379 stripped silently", []string{"\x1b]5379;other;thing\x07z"}, "z", nil},
		{"ESC in body passes raw", []string{"\x1b]5379;bru\x1b[1mz"}, "\x1b]5379;bru\x1b[1mz", nil},
		{"unterminated flushed", []string{"\x1b]5379;bruny"}, "\x1b]5379;bruny", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, notes := filterChunks(c.chunks...)
			if got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
			if len(notes) != len(c.resumed) {
				t.Fatalf("notes %+v", notes)
			}
			for i, r := range c.resumed {
				if notes[i].Resumed != r {
					t.Fatalf("note %d %+v", i, notes[i])
				}
			}
		})
	}
}

// TestOSCFilterSplitEverywhere splits a stream at every position, and byte
// by byte, and expects the same result.
func TestOSCFilterSplitEverywhere(t *testing.T) {
	stream := "pre\x1b[0m\x1b]5379;bruny-session;resumed;1700000000\x07scroll\x1b]0;t\x07back"
	want, wantNotes := filterChunks(stream)
	if want != "pre\x1b[0m<NOTE>scroll\x1b]0;t\x07back" || len(wantNotes) != 1 {
		t.Fatalf("whole: %q", want)
	}
	if !wantNotes[0].Started.Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("started %v", wantNotes[0].Started)
	}
	for i := 0; i <= len(stream); i++ {
		got, notes := filterChunks(stream[:i], stream[i:])
		if got != want || len(notes) != 1 {
			t.Fatalf("split at %d: %q", i, got)
		}
	}
	var bytewise []string
	for i := range len(stream) {
		bytewise = append(bytewise, stream[i:i+1])
	}
	if got, _ := filterChunks(bytewise...); got != want {
		t.Fatalf("bytewise: %q", got)
	}
}

func TestOSCFilterOversizedBodyPassesThrough(t *testing.T) {
	body := "\x1b]5379;" + string(bytes.Repeat([]byte("a"), maxOSCBody+10))
	got, notes := filterChunks(body, "\x07")
	if got != body+"\x07" || len(notes) != 0 {
		t.Fatalf("got %d bytes, notes %v", len(got), notes)
	}
}

func FuzzOSCFilter(f *testing.F) {
	f.Add([]byte("\x1b]5379;bruny-session;new\x07hello"), uint8(3))
	f.Add([]byte("\x1b\x1b]5379;x\x1b\\"), uint8(1))
	f.Fuzz(func(t *testing.T, in []byte, step uint8) {
		var whole, split bytes.Buffer
		w := &OSCFilter{Out: &whole}
		_, _ = w.Write(in)
		_ = w.Flush()
		s := &OSCFilter{Out: &split}
		n := int(step%9) + 1
		for i := 0; i < len(in); i += n {
			_, _ = s.Write(in[i:min(i+n, len(in))])
		}
		_ = s.Flush()
		if !bytes.Equal(whole.Bytes(), split.Bytes()) {
			t.Fatalf("chunking changed output: %q vs %q", whole.Bytes(), split.Bytes())
		}
		if !bytes.Contains(in, []byte("\x1b]5379;")) && !bytes.Equal(whole.Bytes(), in) {
			t.Fatalf("stream without OSC 5379 changed: %q -> %q", in, whole.Bytes())
		}
	})
}
