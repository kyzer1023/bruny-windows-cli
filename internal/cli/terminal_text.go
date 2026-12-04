package cli

import (
	"errors"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// terminalErrorText escapes server diagnostics while keeping local error formatting.
func terminalErrorText(err error) string {
	switch err := err.(type) {
	case *api.Error, *wsproto.CloseError:
		return termtext.Escape(err.Error())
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
