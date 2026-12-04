package termtext

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Escape escapes controls in data displayed beside CLI text.
func Escape(s string) string {
	var escaped strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		part := s[:size]
		if unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp, unicode.Bidi_Control) || (r == utf8.RuneError && size == 1) {
			quoted := strconv.Quote(part)
			part = quoted[1 : len(quoted)-1]
		}
		escaped.WriteString(part)
		s = s[size:]
	}
	return escaped.String()
}
