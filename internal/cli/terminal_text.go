package cli

import (
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// terminalText escapes controls in data displayed beside CLI text.
func terminalText(s string) string {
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

// terminalErrorText escapes server diagnostics while keeping local error formatting.
func terminalErrorText(err error) string {
	switch err := err.(type) {
	case *api.Error, *wsproto.CloseError:
		return terminalText(err.Error())
	case interface{ Unwrap() []error }:
		causes := err.Unwrap()
		messages := make([]string, 0, len(causes))
		for _, cause := range causes {
			messages = append(messages, terminalErrorText(cause))
		}
		return strings.Join(messages, "\n")
	default:
		if cause := errors.Unwrap(err); cause != nil {
			return strings.Replace(err.Error(), cause.Error(), terminalErrorText(cause), 1)
		}
		return err.Error()
	}
}
