package console

import (
	"sync/atomic"
	"testing"
)

func feedAll(evs ...KeyEvent) string {
	var d KeyDecoder
	var out []byte
	for _, e := range evs {
		out = d.Feed(out, e)
	}
	return string(out)
}

func down(c uint16) KeyEvent { return KeyEvent{KeyDown: true, RepeatCount: 1, Char: c} }

func TestKeyDecoder(t *testing.T) {
	cases := []struct {
		name string
		evs  []KeyEvent
		want string
	}{
		{"ascii", []KeyEvent{down('a'), down('b')}, "ab"},
		{"ctrl-c", []KeyEvent{down(0x03)}, "\x03"},
		{"ctrl-z", []KeyEvent{down(0x1A)}, "\x1a"},
		{"enter", []KeyEvent{down('\r')}, "\r"},
		{"bare modifier ignored", []KeyEvent{{KeyDown: true, RepeatCount: 1, VirtualKey: 0x10}}, ""},
		{"key up ignored", []KeyEvent{{KeyDown: false, RepeatCount: 1, VirtualKey: 'A', Char: 'a'}}, ""},
		{"repeat count", []KeyEvent{{KeyDown: true, RepeatCount: 3, Char: 'x'}}, "xxx"},
		{"zero repeat counts once", []KeyEvent{{KeyDown: true, Char: 'x'}}, "x"},
		{"bmp", []KeyEvent{down(0x00E9)}, "é"},
		{"surrogate pair split", []KeyEvent{down(0xD83D), down(0xDE00)}, "😀"},
		{"surrogate pair with key-up between", []KeyEvent{down(0xD83D), {KeyDown: false, VirtualKey: 'A', Char: 'a'}, down(0xDE00)}, "😀"},
		{"lone high then ascii", []KeyEvent{down(0xD83D), down('a')}, "�a"},
		{"lone low", []KeyEvent{down(0xDE00)}, "�"},
		{"two highs", []KeyEvent{down(0xD83D), down(0xD83D), down(0xDE00)}, "�😀"},
		{"alt numpad on alt key-up", []KeyEvent{{KeyDown: false, RepeatCount: 1, VirtualKey: vkMenu, Char: 0x00E9}}, "é"},
		{"vt sequence", []KeyEvent{down(0x1b), down('['), down('A')}, "\x1b[A"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := feedAll(c.evs...); got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
		})
	}
}

func TestIsMSYSPtyName(t *testing.T) {
	yes := []string{
		`\msys-1888ae32e00d56aa-pty0-from-master`,
		`\msys-dd50a72ab4668b33-pty1-to-master`,
		`\cygwin-e022582115c10879-pty4-from-master`,
		`msys-1888ae32e00d56aa-pty12-to-master`,
	}
	no := []string{
		``,
		`\msys-1888ae32e00d56aa-pipe-from-master`,
		`\mypipe-pty0-from-master`,
		`\msys-1888ae32e00d56aa-pty0-something`,
		`\Winsock2\CatalogChangeListener-1a0-0`,
	}
	for _, n := range yes {
		if !IsMSYSPtyName(n) {
			t.Errorf("%q should match", n)
		}
	}
	for _, n := range no {
		if IsMSYSPtyName(n) {
			t.Errorf("%q should not match", n)
		}
	}
}

func TestRestoreRegistry(t *testing.T) {
	var n atomic.Int32
	id := register(func() { n.Add(1) })
	RestoreAll()
	RestoreAll()
	if n.Load() != 2 {
		t.Fatalf("ran %d times", n.Load())
	}
	unregister(id)
	RestoreAll()
	if n.Load() != 2 {
		t.Fatal("unregistered restore ran")
	}
}

func TestRestoreOnPanic(t *testing.T) {
	var ran atomic.Bool
	id := register(func() { ran.Store(true) })
	defer unregister(id)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic was swallowed")
			}
		}()
		defer RestoreOnPanic()
		panic("boom")
	}()
	if !ran.Load() {
		t.Fatal("restore did not run on panic")
	}
}

func TestPtyErrorHint(t *testing.T) {
	err := (&PtyError{Command: "attach box"}).Error()
	if want := `"winpty bruny attach box"`; !contains(err, want) {
		t.Fatalf("%s", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
