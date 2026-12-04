// Package cli implements the bruny command line (SPEC §1) with the standard
// library flag package, following the upstream synopses.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/config"
)

// Exit codes (SPEC §4.5).
const (
	ExitOK        = 0
	ExitError     = 1
	ExitUsage     = 2
	ExitInterrupt = 130
)

// IO is everything a command touches outside the process, so tests can
// replace it.
type IO struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string

	StdinIsTerminal  func() bool
	StdoutIsTerminal func() bool
	StderrIsTerminal func() bool
	// ReadSecret prompts on stderr and reads a line without echo. It
	// returns ctx.Err() when ctx ends first, with the console restored.
	ReadSecret func(ctx context.Context, prompt string) (string, error)
	// OpenBrowser opens a URL in the default browser.
	OpenBrowser func(url string) error
	// HTTPClient is used for API calls (tests pass the fake's client).
	HTTPClient *http.Client
	// Waiter overrides operation polling (tests make it fast).
	Waiter *api.Waiter
	// Color enables ANSI styling on stdout (already false for NO_COLOR or a
	// non-terminal).
	Color bool
	// OpenTerminal opens the console for ssh and attach; command (for
	// example "attach box") is used in the mintty hint.
	OpenTerminal func(command string) (Terminal, error)
	// ExecOutput prepares stdout and stderr for exec output (VT processing
	// and raw writes on a console); restore runs when exec ends.
	ExecOutput func() (stdout, stderr io.Writer, restore func())
	// ProxyPath is the bruny executable written into ProxyCommand
	// (default sshcfg.ProxyPath).
	ProxyPath func() (string, error)
}

// Version is set by cmd/bruny from -ldflags.
var Version = "0.0.0-dev"

type command struct {
	name    string
	aliases []string
	summary string
	usage   string
	run     func(ctx context.Context, e *env, args []string) error
}

// env is the per-invocation state shared by commands.
type env struct {
	io      *IO
	cfgPath string
	cfg     *config.Config
	eff     config.Effective
}

// usageError makes Main exit 2 and print the command's usage line.
type usageError struct {
	cmd string
	msg string
}

func (u *usageError) Error() string { return u.msg }

func usagef(cmd, format string, a ...any) error {
	return &usageError{cmd: cmd, msg: fmt.Sprintf(format, a...)}
}

// silentExit carries an exit code without printing anything more.
type silentExit struct{ code int }

func (s *silentExit) Error() string { return fmt.Sprintf("exit %d", s.code) }

var commands []*command

func init() {
	commands = []*command{
		{name: "login", summary: "sign in", usage: "login [--api-key KEY] [--no-browser] [--url URL]", run: cmdLogin},
		{name: "logout", summary: "forget the saved API key", usage: "logout", run: cmdLogout},
		{name: "whoami", summary: "show who you are signed in as", usage: "whoami [--json]", run: cmdWhoami},
		{name: "list", aliases: []string{"ls"}, summary: "list your machines", usage: "list [--json]", run: cmdList},
		{name: "create", summary: "make a machine", usage: "create [NAME] [--size SIZE] [--region REGION] [--image IMAGE] [--starter PACKAGE] [--no-agent-logins] [--from SNAPSHOT] [--no-wait] [--json]", run: cmdCreate},
		{name: "pause", aliases: []string{"stop"}, summary: "pause a machine", usage: "pause NAME [--no-wait]", run: cmdPause},
		{name: "resume", aliases: []string{"start"}, summary: "resume a paused machine", usage: "resume NAME [--no-wait]", run: cmdResume},
		{name: "delete", aliases: []string{"rm"}, summary: "delete a machine", usage: "delete NAME [--yes|-y] [--no-wait]", run: cmdDelete},
		{name: "ssh", summary: "open a shell on a machine (--stdio: OpenSSH ProxyCommand)", usage: "ssh NAME [--no-wake] | ssh NAME --stdio [--port 22] [--no-wake]", run: cmdSSH},
		{name: "ssh-config", summary: "set up OpenSSH (ssh, scp, VS Code) for your machines", usage: "ssh-config [NAME...] | ssh-config --remove NAME... | ssh-config --check", run: cmdSSHConfig},
		{name: "exec", summary: "run a command on a machine", usage: "exec [--no-wake] NAME [--] COMMAND [ARGUMENTS...]", run: cmdExec},
		{name: "attach", summary: "join a machine's lasting terminal session (\"~.\" leaves it running)", usage: "attach NAME [--no-wake]", run: cmdAttach},
		{name: "push", summary: "sync local files to a machine", usage: "push NAME PATH [TO] [--exclude PATTERN]... [--delete] [--dry-run|-n] [--no-wake]", run: cmdPush},
		{name: "pull", summary: "sync files from a machine", usage: "pull NAME PATH [TO] [--exclude PATTERN]... [--delete] [--dry-run|-n] [--no-wake]", run: cmdPull},
		{name: "set", summary: "show or change a machine's auto-pause and auto-wake", usage: "set NAME [--idle MINUTES|never|default] [--auto-wake on|off|default]", run: cmdSet},
		{name: "host", summary: "manage links to machine ports", usage: hostUsage, run: cmdHost},
		{name: "snapshot", aliases: []string{"snapshots"}, summary: "create and manage machine snapshots", usage: "snapshot [create|list|show|rename|share|unshare|delete] [arguments]", run: cmdSnapshot},
		{name: "fork", summary: "make machines from a machine or snapshot", usage: "fork MACHINE|SNAPSHOT [--machine|--snapshot] [--name NAME] [--count N] [--no-wait] [--json]", run: cmdFork},
		{name: "restore", summary: "restore a machine from a snapshot", usage: "restore MACHINE [SNAPSHOT] [--no-undo] [--yes|-y] [--no-wait] [--json]", run: cmdRestore},
		{name: "version", summary: "print the version", usage: "version", run: cmdVersion},
		{name: "help", summary: "show help for a command", usage: "help [COMMAND [SUBCOMMAND]]", run: cmdHelp},
	}
}

// notYet lists upstream commands that later phases add (PLAN §4).
var notYet = map[string]string{
	"update": "P7",
}

func lookup(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
		for _, a := range c.aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

// Main runs bruny with args (without the program name) and returns the
// exit code.
func Main(ctx context.Context, args []string, io *IO) int {
	if len(args) == 0 {
		printUsage(io.Stdout)
		return ExitOK
	}
	name := args[0]
	switch name {
	case "-h", "--help", "-help":
		printUsage(io.Stdout)
		return ExitOK
	case "--version", "-version":
		name = "version"
	}
	c := lookup(name)
	if c == nil {
		if phase, ok := notYet[name]; ok {
			fmt.Fprintf(io.Stderr, "bruny: %q is not in this build of bruny for Windows yet (planned for %s)\n", name, phase)
			return ExitError
		}
		fmt.Fprintf(io.Stderr, "bruny: unknown command %q. \"bruny help\" lists the commands\n", name)
		return ExitUsage
	}
	e := &env{io: io}
	err := c.run(ctx, e, args[1:])
	return report(io, c, err)
}

func report(io *IO, c *command, err error) int {
	if err == nil {
		return ExitOK
	}
	// codeError comes first: its code wins over any code it wraps (ssh
	// --stdio exits 255 even when interrupted while waking). A wrapped
	// silentExit has already said what happened, so nothing more is printed.
	var ce *codeError
	if errors.As(err, &ce) {
		var se *silentExit
		if errors.As(ce.err, &se) {
			return ce.code
		}
		msg := friendly(ce.err)
		if errors.Is(ce.err, context.Canceled) {
			msg = "interrupted"
		}
		fmt.Fprintln(io.Stderr, "bruny: "+msg)
		return ce.code
	}
	var se *silentExit
	if errors.As(err, &se) {
		return se.code
	}
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	var ue *usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(io.Stderr, "bruny: %s\nusage: bruny %s\n", ue.msg, c.usage)
		return ExitUsage
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(io.Stderr, "\nbruny: interrupted")
		return ExitInterrupt
	}
	fmt.Fprintf(io.Stderr, "bruny: %s\n", friendly(err))
	return ExitError
}

func friendly(err error) string {
	var ae *api.Error
	if errors.As(err, &ae) {
		switch ae.Code {
		case "unauthenticated":
			return "your API key was not accepted. Run \"bruny login\" to sign in again"
		}
		if ae.Message == "" {
			switch ae.Code {
			case "snapshots_off":
				return "snapshots are disabled for this account"
			case "link_limit":
				return "a machine can have at most 10 links"
			case "link_rename_off":
				return "renaming a link requires a paid plan"
			}
		}
		return terminalErrorText(err)
	}
	return err.Error()
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "bruny %s: cloud machines from the command line (Windows %s)\n\n", Version, runtime.GOARCH)
	fmt.Fprintln(w, "Usage: bruny <command> [arguments]")
	fmt.Fprintln(w, "\nCommands:")
	for _, c := range commands {
		name := c.name
		if len(c.aliases) > 0 {
			name += ", " + strings.Join(c.aliases, ", ")
		}
		fmt.Fprintf(w, "  %-18s %s\n", name, c.summary)
	}
	var later []string
	for k := range notYet {
		later = append(later, k)
	}
	sort.Strings(later)
	fmt.Fprintf(w, "\nComing in later versions: %s\n", strings.Join(later, ", "))
	fmt.Fprintln(w, "\nRun \"bruny <command> -h\" for a command's options.")
	fmt.Fprintln(w, "Environment: BRUNY_API_KEY, BRUNY_URL, BRUNY_CONFIG, NO_COLOR.")
}

// newFlags makes a FlagSet whose -h output is the command's usage.
func newFlags(c string) *flag.FlagSet {
	fs := flag.NewFlagSet(c, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse parses flags and positionals in any order ("create box --size
// small" and "create --size small box" both work). Everything after a bare
// "--" is positional.
func parse(e *env, c string, fs *flag.FlagSet, args []string) ([]string, error) {
	return parseCommand(e, lookup(c), fs, args)
}

func parseCommand(e *env, c *command, fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		// Split off a literal "--" ourselves so we know where it was.
		idx := -1
		for i, a := range args {
			if a == "--" {
				idx = i
				break
			}
		}
		var rest []string
		if idx >= 0 {
			rest = args[idx+1:]
			args = args[:idx]
		}
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printCommandHelp(e.io.Stdout, c, fs)
				return nil, flag.ErrHelp
			}
			msg := err.Error()
			if opt, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
				msg = "unknown option " + opt
			}
			return nil, usagef(c.name, "%s", msg)
		}
		left := fs.Args()
		if len(left) > 0 {
			pos = append(pos, left[0])
			args = append(left[1:], prepend("--", rest, idx >= 0)...)
			continue
		}
		if idx >= 0 {
			pos = append(pos, rest...)
		}
		return pos, nil
	}
}

func prepend(sep string, rest []string, had bool) []string {
	if !had {
		return nil
	}
	return append([]string{sep}, rest...)
}

func printCommandHelp(w io.Writer, c *command, fs *flag.FlagSet) {
	fmt.Fprintf(w, "usage: bruny %s\n\n%s.\n", c.usage, capitalize(c.summary))
	if len(c.aliases) > 0 {
		fmt.Fprintf(w, "Also: %s\n", strings.Join(c.aliases, ", "))
	}
	n := 0
	fs.VisitAll(func(*flag.Flag) { n++ })
	if n > 0 {
		fmt.Fprintln(w, "\nOptions:")
		fs.VisitAll(func(f *flag.Flag) {
			fmt.Fprintf(w, "  --%-16s %s\n", f.Name, f.Usage)
		})
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// load reads the config and resolves the effective key and URL.
func (e *env) load() error {
	p, err := config.Path(e.io.Getenv)
	if err != nil {
		return err
	}
	c, err := config.Load(p)
	if err != nil {
		return err
	}
	// Resolve only. The address is not validated here, so local commands
	// (logout) work and "login --url" can replace a bad saved address; the
	// API client refuses to send the key over plain http (api.BearerAllowed).
	e.cfgPath, e.cfg, e.eff = p, c, config.Resolve(e.io.Getenv, c)
	return nil
}

func userAgent() string {
	return "bruny-cli/" + Version + " (" + runtime.GOOS + "; " + runtime.GOARCH + ")"
}

func (e *env) client(key string) *api.Client {
	c := api.New(e.eff.URL, key, userAgent())
	if e.io.HTTPClient != nil {
		c.HTTP = e.io.HTTPClient // the api client adds its redirect guard per request
	}
	return c
}

// authed loads config and returns a client with the API key, or a
// not-signed-in error.
func (e *env) authed() (*api.Client, error) {
	if err := e.load(); err != nil {
		return nil, err
	}
	if e.eff.APIKey == "" {
		return nil, errors.New("you are not signed in. Run \"bruny login\" first, or set BRUNY_API_KEY")
	}
	return e.client(e.eff.APIKey), nil
}

func (e *env) waiter(tick func(time.Duration)) api.Waiter {
	w := api.Waiter{}
	if e.io.Waiter != nil {
		w = *e.io.Waiter
	}
	w.Tick = tick
	return w
}

func (e *env) printJSON(v any) error {
	enc := json.NewEncoder(e.io.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (e *env) outf(format string, a ...any) { fmt.Fprintf(e.io.Stdout, format, a...) }
func (e *env) errf(format string, a ...any) { fmt.Fprintf(e.io.Stderr, format, a...) }

// style wraps s in an SGR sequence when colour is on.
func (e *env) style(code, s string) string {
	if !e.io.Color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// readCtx runs a blocking read in a goroutine so that Ctrl+C (which
// cancels ctx) can abandon it; the process exits soon after, so the
// goroutine does not outlive it.
func readCtx[T any](ctx context.Context, read func() (T, error)) (T, error) {
	type res struct {
		v   T
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := read()
		ch <- res{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// DefaultIO is the real console.
func DefaultIO() *IO {
	return systemIO(os.Stdin, os.Stdout, os.Stderr)
}
