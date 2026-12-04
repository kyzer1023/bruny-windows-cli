package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/console"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// Terminal is the local side of ssh and attach (see internal/console).
type Terminal interface {
	wsproto.Terminal
	// Dumb is true when stdin is not a console: no escape, EOF detaches.
	Dumb() bool
	// Close stops reading and restores the console; it is idempotent.
	Close() error
}

func (e *env) dialer() *wsproto.Dialer {
	return &wsproto.Dialer{BaseURL: e.eff.URL, APIKey: e.eff.APIKey, UserAgent: userAgent(), HTTP: e.io.HTTPClient}
}

// ready resolves a machine and wakes it when it is paused (SPEC §1.3). With
// noWake a paused machine is an error instead.
func (e *env) ready(ctx context.Context, c *api.Client, ref string, noWake bool) (*api.VM, error) {
	vm, err := resolve(ctx, c, ref)
	if err != nil {
		return nil, err
	}
	if vm.Status == "running" && vm.DesiredState == "running" {
		return vm, nil
	}
	paused := vm.Status == "stopped" || vm.Status == "stopping" || vm.DesiredState == "stopped"
	name := termtext.Escape(vm.Name)
	if noWake {
		if paused {
			return nil, fmt.Errorf("%s is %s, and --no-wake was given. \"bruny resume %s\" starts it", name, termtext.Escape(api.StateWord(vm.Status)), name)
		}
		return vm, nil
	}
	res, err := c.Wake(ctx, vm.ID)
	if err != nil {
		if api.IsCode(err, "auto_wake_off") {
			return nil, fmt.Errorf("%s is %s, and auto-wake is off for it. \"bruny resume %s\" starts it", name, termtext.Escape(api.StateWord(vm.Status)), name)
		}
		return nil, err
	}
	if res.Operation != nil {
		if err := e.wait(ctx, c, res.Operation, "Waking "+name); err != nil {
			return nil, err
		}
	}
	return vm, nil
}

// connErr makes WebSocket errors read well.
func connErr(vm *api.VM, err error) error {
	var ae *api.Error
	if errors.As(err, &ae) {
		switch ae.Code {
		case "not_running":
			name := termtext.Escape(vm.Name)
			return fmt.Errorf("%s is not running. \"bruny resume %s\" starts it", name, name)
		case "api_key_required":
			return errors.New("connecting to a machine needs an API key, not a browser session. Run \"bruny login\"")
		}
	}
	return err
}

// ---- exec -------------------------------------------------------------------

func cmdExec(ctx context.Context, e *env, args []string) error {
	fs := newFlags("exec")
	noWake := fs.Bool("no-wake", false, "fail instead of waking a paused machine")
	// Options come before NAME; everything after NAME is the command, so
	// "bruny exec box ls -la" passes -la to ls.
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCommandHelp(e.io.Stdout, lookup("exec"), fs)
			return flag.ErrHelp
		}
		msg := err.Error()
		if opt, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
			msg = "unknown option " + opt
		}
		return usagef("exec", "%s", msg)
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return usagef("exec", "name the machine")
	}
	ref, argv := rest[0], rest[1:]
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return usagef("exec", "give the command to run")
	}
	command := joinCommand(argv)

	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := e.ready(ctx, c, ref, *noWake)
	if err != nil {
		return err
	}
	// Stdin is forwarded only when it is not a terminal (SPEC §6.2).
	var stdin io.Reader
	if e.io.StdinIsTerminal == nil || !e.io.StdinIsTerminal() {
		stdin = e.io.Stdin
	}
	stdout, stderr := e.io.Stdout, e.io.Stderr
	if e.io.ExecOutput != nil {
		o, er, restore := e.io.ExecOutput()
		defer restore()
		stdout, stderr = o, er
	}
	code, err := e.dialer().Exec(ctx, vm.ID, wsproto.ExecOptions{Command: command, Stdin: stdin, Stdout: stdout, Stderr: stderr})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err // exit 130 (report)
		}
		return connErr(vm, err)
	}
	if code != 0 {
		return &silentExit{code}
	}
	return nil
}

// joinCommand turns exec's COMMAND [ARGUMENTS…] into shell code: one
// argument is run as written; several are POSIX-quoted and joined, so each
// reaches the remote command as one argument. The command word is always
// quoted, so a word like "if", "time" or "FOO=bar" names a command instead
// of being read as shell syntax or a variable assignment.
func joinCommand(argv []string) string {
	if len(argv) == 1 {
		return argv[0]
	}
	q := make([]string, len(argv))
	q[0] = singleQuote(argv[0])
	for i, a := range argv[1:] {
		q[i+1] = shellQuote(a)
	}
	return strings.Join(q, " ")
}

// singleQuote always wraps s in single quotes.
func singleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuote quotes s for a POSIX shell. Words made only of safe characters
// are left alone; anything else is wrapped in single quotes, and each single
// quote inside is closed, escaped with a backslash and reopened.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("-_./:=+,@%", b) >= 0) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---- ssh and attach -------------------------------------------------------

func cmdSSH(ctx context.Context, e *env, args []string) error {
	fs := newFlags("ssh")
	noWake := fs.Bool("no-wake", false, "fail instead of waking a paused machine")
	stdio := fs.Bool("stdio", false, "relay the machine's SSH port on stdin/stdout (OpenSSH ProxyCommand)")
	port := fs.String("port", strconv.Itoa(wsproto.DefaultTCPPort), "port for --stdio")
	// With --stdio, bruny is ssh's ProxyCommand: stdout carries only
	// tunnel bytes and connection failures exit 255.
	proxyMode := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--stdio" || a == "-stdio" || strings.HasPrefix(a, "--stdio=") || strings.HasPrefix(a, "-stdio=") {
			proxyMode = true
		}
	}
	pos, err := parse(e, "ssh", fs, args)
	if err != nil {
		if proxyMode && !errors.Is(err, flag.ErrHelp) {
			return &codeError{ExitProxy, err}
		}
		return err
	}
	portSet := false
	fs.Visit(func(f *flag.Flag) { portSet = portSet || f.Name == "port" })
	if *stdio {
		ref, err := oneName("ssh", pos)
		if err != nil {
			return &codeError{ExitProxy, err}
		}
		p, perr := strconv.Atoi(strings.TrimSpace(*port))
		if perr != nil || p < 1 || p > 65535 {
			err := fmt.Errorf("--port %q is not a port number (1-65535)", *port)
			if perr != nil && !errors.Is(perr, strconv.ErrRange) {
				return &codeError{ExitProxy, err}
			}
			return err
		}
		if p != wsproto.DefaultTCPPort {
			e.errf("bruny: Only port %d can be tunnelled.\n", wsproto.DefaultTCPPort)
			return &silentExit{ExitError}
		}
		if err := e.sshStdio(ctx, ref, *noWake); err != nil {
			return &codeError{ExitProxy, err}
		}
		return nil
	}
	if portSet {
		return usagef("ssh", "--port only applies with --stdio")
	}
	ref, err := oneName("ssh", pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := e.ready(ctx, c, ref, *noWake)
	if err != nil {
		return err
	}
	return e.interactive(ctx, vm, wsproto.Shell)
}

func cmdAttach(ctx context.Context, e *env, args []string) error {
	fs := newFlags("attach")
	noWake := fs.Bool("no-wake", false, "fail instead of waking a paused machine")
	pos, err := parse(e, "attach", fs, args)
	if err != nil {
		return err
	}
	ref, err := oneName("attach", pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := e.ready(ctx, c, ref, *noWake)
	if err != nil {
		return err
	}
	return e.interactive(ctx, vm, wsproto.Attach)
}

// interactive runs a shell or attach session in the console.
func (e *env) interactive(ctx context.Context, vm *api.VM, endpoint string) (err error) {
	if e.io.OpenTerminal == nil {
		return errors.New("an interactive session needs a terminal")
	}
	name := termtext.Escape(vm.Name)
	t, err := e.io.OpenTerminal(map[string]string{wsproto.Shell: "ssh ", wsproto.Attach: "attach "}[endpoint] + name)
	if err != nil {
		return err
	}
	// Restore on every way out, including a panic (restore, then panic on).
	defer t.Close()
	defer func() {
		if r := recover(); r != nil {
			_ = t.Close()
			panic(r)
		}
	}()

	opts := wsproto.TermOptions{
		Endpoint: endpoint,
		Started:  func() { console.TestHook("raw") },
	}
	if endpoint == wsproto.Attach {
		opts.Escape = !t.Dumb()
		opts.Note = func(n wsproto.SessionNote) {
			line := sessionNote(name, n, time.Now())
			if e.io.StderrIsTerminal != nil && e.io.StderrIsTerminal() {
				e.errf("%s\r\n", e.style("2", line))
				return
			}
			e.errf("%s\n", line)
		}
	}
	res, err := e.dialer().Terminal(ctx, vm.ID, t, opts)
	// Put the console back before printing anything more.
	_ = t.Close()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return connErr(vm, err)
	}
	switch {
	case res.Detached && endpoint == wsproto.Attach:
		e.errf("Left %s's session running. \"bruny attach %s\" or the dashboard picks it up.\n", name, name)
	case res.Detached:
		e.errf("Connection to %s closed.\n", name)
	case res.Ended && endpoint == wsproto.Attach:
		e.errf("The session on %s ended.\n", name)
	}
	return nil
}

// sessionNote is the line shown for the attach header.
func sessionNote(name string, n wsproto.SessionNote, now time.Time) string {
	if !n.Resumed {
		return fmt.Sprintf("Started a new session on %s.", name)
	}
	if n.Started.IsZero() {
		return fmt.Sprintf("Resumed the session on %s.", name)
	}
	return fmt.Sprintf("Resumed the session on %s, started %s ago.", name, ago(now.Sub(n.Started)))
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
