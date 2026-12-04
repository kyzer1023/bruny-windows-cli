package termtext

import "testing"

func TestEscape(t *testing.T) {
	const input = "Café\\backup \"v2\"\n\r\t\x00\x1b[2J\x7f\u0085\u009b2J\u2028\u202e\xff"
	const want = `Café\backup "v2"\n\r\t\x00\x1b[2J\x7f\u0085\u009b2J\u2028\u202e\xff`
	if got := Escape(input); got != want {
		t.Fatalf("terminal text = %q, want %q", got, want)
	}
}

func TestEscapeDirectionalControls(t *testing.T) {
	const input = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u2028\u2029"
	const want = `\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u2028\u2029`
	if got := Escape(input); got != want {
		t.Fatalf("terminal text = %q, want %q", got, want)
	}
}
