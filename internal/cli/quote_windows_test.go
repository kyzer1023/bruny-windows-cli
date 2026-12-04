//go:build windows

package cli

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestExecArgvGolden pins how "bruny exec box -- …" typed in each shell
// reaches the machine. cmdline is the command line that shell builds for
// bruny.exe (cmd passes what was typed; Windows PowerShell 5.1 uses its
// legacy native-argument passing, which drops empty arguments and does not
// escape embedded quotes; PowerShell 7.3+ uses
// $PSNativeCommandArgumentPassing = 'Standard'). The command line is split
// with the Windows rules (CommandLineToArgvW), then joined by joinCommand.
func TestExecArgvGolden(t *testing.T) {
	cases := []struct {
		shell, typed, cmdline, want string
	}{
		{"cmd", `bruny exec box -- echo "hello world"`, `bruny.exe exec box -- echo "hello world"`, `'echo' 'hello world'`},
		{"cmd", `bruny exec box -- ls -la "my dir"`, `bruny.exe exec box -- ls -la "my dir"`, `'ls' -la 'my dir'`},
		{"cmd", `bruny exec box -- echo "it's"`, `bruny.exe exec box -- echo "it's"`, `'echo' 'it'\''s'`},
		{"cmd", `bruny exec box -- echo \"quoted\"`, `bruny.exe exec box -- echo \"quoted\"`, `'echo' '"quoted"'`},
		{"cmd", `bruny exec box -- echo $HOME`, `bruny.exe exec box -- echo $HOME`, `'echo' '$HOME'`},
		{"cmd", `bruny exec box "echo $HOME | wc -c"`, `bruny.exe exec box "echo $HOME | wc -c"`, `echo $HOME | wc -c`},
		{"cmd", `bruny exec box -- grep -r "a\\b" .`, `bruny.exe exec box -- grep -r "a\\b" .`, `'grep' -r 'a\\b' .`},
		{"ps5.1", `bruny exec box -- echo 'a "b" c'`, `bruny.exe exec box -- echo "a "b" c"`, `'echo' 'a b c'`},
		{"ps5.1", `bruny exec box -- echo ''`, `bruny.exe exec box -- echo`, `echo`},
		{"ps5.1", `bruny exec box -- grep -r 'foo bar' .`, `bruny.exe exec box -- grep -r "foo bar" .`, `'grep' -r 'foo bar' .`},
		{"ps5.1", `bruny exec box 'echo $HOME | wc -c'`, `bruny.exe exec box "echo $HOME | wc -c"`, `echo $HOME | wc -c`},
		{"ps7", `bruny exec box -- echo 'a "b" c'`, `bruny.exe exec box -- echo "a \"b\" c"`, `'echo' 'a "b" c'`},
		{"ps7", `bruny exec box -- echo ''`, `bruny.exe exec box -- echo ""`, `'echo' ''`},
		{"ps7", `bruny exec box -- grep -r 'foo bar' .`, `bruny.exe exec box -- grep -r "foo bar" .`, `'grep' -r 'foo bar' .`},
		{"ps7", `bruny exec box -- printf '%s\n' "it's"`, `bruny.exe exec box -- printf %s\n "it's"`, `'printf' '%s\n' 'it'\''s'`},
		// The command word is always quoted: reserved words and
		// assignments run as commands, not as shell syntax.
		{"cmd", `bruny exec box -- if true`, `bruny.exe exec box -- if true`, `'if' true`},
		{"cmd", `bruny exec box -- time ls`, `bruny.exe exec box -- time ls`, `'time' ls`},
		{"cmd", `bruny exec box -- FOO=bar env`, `bruny.exe exec box -- FOO=bar env`, `'FOO=bar' env`},
		{"ps7", `bruny exec box -- for x in a`, `bruny.exe exec box -- for x in a`, `'for' x in a`},
		{"ps7", `bruny exec box -- "it's" x`, `bruny.exe exec box -- "it's" x`, `'it'\''s' x`},
	}
	for _, c := range cases {
		argv, err := windows.DecomposeCommandLine(c.cmdline)
		if err != nil {
			t.Fatalf("%s %s: %v", c.shell, c.typed, err)
		}
		// argv: bruny.exe exec [opts] NAME [--] COMMAND...
		rest := argv[3:]
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		if got := joinCommand(rest); got != c.want {
			t.Errorf("%s: %s\n got  %s\n want %s", c.shell, c.typed, got, c.want)
		}
	}
}
