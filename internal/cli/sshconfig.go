package cli

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/sshcfg"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// ExitProxy is the exit status of "ssh --stdio" on connection failure,
// following OpenSSH's ProxyCommand convention.
const ExitProxy = 255

// codeError prints err and exits with code.
type codeError struct {
	code int
	err  error
}

func (c *codeError) Error() string { return c.err.Error() }
func (c *codeError) Unwrap() error { return c.err }

func (e *env) sshPaths() (sshcfg.Paths, error) {
	home, err := sshcfg.Home(e.io.Getenv)
	if err != nil {
		return sshcfg.Paths{}, err
	}
	return sshcfg.PathsForEnv(home, e.io.Getenv), nil
}

func (e *env) proxyPath() (string, error) {
	if e.io.ProxyPath != nil {
		return e.io.ProxyPath()
	}
	return sshcfg.ProxyPath()
}

// running reports whether a machine can take exec and tcp sessions now.
func running(vm *api.VM) bool {
	return vm.Status == "running" && vm.DesiredState == "running"
}

// retryable reports whether a connection failure is worth another try a
// moment later: the machine just woke and sshd or its terminal is not up
// yet. A refused upgrade is judged by its HTTP status: any 503 (whatever
// its body says, or with none), and 409 with code port_closed. Close codes
// 4001/4002 are retried for exec, which is idempotent here.
func retryable(err error) bool {
	var nr *noRetry
	if errors.As(err, &nr) {
		return false
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae.Status == 503 || ae.Status == 409 && ae.Code == "port_closed"
	}
	var ce *wsproto.CloseError
	return errors.As(err, &ce) && ce.Retryable()
}

// retryDelays is the backoff for retryable connection failures (about
// 30 s in all).
var retryDelays = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second, 8 * time.Second, 10 * time.Second}

// noRetry stops withRetry.
type noRetry struct{ err error }

func (n *noRetry) Error() string { return n.err.Error() }

func withRetry(ctx context.Context, f func() error) error {
	for i := 0; ; i++ {
		err := f()
		if err == nil || !retryable(err) || i >= len(retryDelays) {
			return err
		}
		t := time.NewTimer(retryDelays[i])
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// setUpMachine installs bruny's public key on a running machine and
// returns its host keys for known_hosts.
func (e *env) setUpMachine(ctx context.Context, d *wsproto.Dialer, vm *api.VM, key sshcfg.Key) ([]string, error) {
	if err := withRetry(ctx, func() error { return sshcfg.InstallKey(ctx, d, vm.ID, key.AuthorizedLine()) }); err != nil {
		return nil, connErr(vm, err)
	}
	var keys []string
	err := withRetry(ctx, func() error {
		var err error
		keys, err = sshcfg.FetchHostKeys(ctx, d, vm.ID)
		return err
	})
	if err != nil {
		return nil, connErr(vm, err)
	}
	return keys, nil
}

// ---- ssh-config -------------------------------------------------------------

func cmdSSHConfig(ctx context.Context, e *env, args []string) error {
	fs := newFlags("ssh-config")
	remove := fs.Bool("remove", false, "drop the named machines from ~/.bruny/ssh_config and ~/.bruny/known_hosts")
	check := fs.Bool("check", false, "find the OpenSSH clients and check bruny's SSH files and their permissions")
	pos, err := parse(e, "ssh-config", fs, args)
	if err != nil {
		return err
	}
	switch {
	case *remove && *check:
		return usagef("ssh-config", "use --remove or --check, not both")
	case *remove:
		if len(pos) == 0 {
			return usagef("ssh-config", "name the machine to remove")
		}
		return e.sshRemove(pos)
	case *check:
		if len(pos) > 0 {
			return usagef("ssh-config", "--check takes no machine names")
		}
		return e.sshCheck(ctx)
	}
	return e.sshUpdate(ctx, pos)
}

// sshUpdate writes the SSH setup for the named machines, or for every
// machine (pruning deleted ones) when names is empty.
func (e *env) sshUpdate(ctx context.Context, refs []string) error {
	c, err := e.authed()
	if err != nil {
		return err
	}
	paths, err := e.sshPaths()
	if err != nil {
		return err
	}
	proxy, err := e.proxyPath()
	if err != nil {
		return err
	}
	// Refuse an unusable bruny path before touching anything.
	if _, err := sshcfg.RenderConfig(proxy, paths.Ref, nil); err != nil {
		return fmt.Errorf("bruny cannot be used as an OpenSSH ProxyCommand from where it is installed: %w", err)
	}
	if _, err := paths.IncludeLine(); err != nil {
		return err
	}
	vms, err := c.ListVMs(ctx)
	if err != nil {
		return err
	}
	full := len(refs) == 0

	var targets []*api.VM
	seen := map[string]bool{}
	if full {
		for i := range vms {
			vm := &vms[i]
			// Same rule as the resolver: deleted machines are gone.
			if vm.DesiredState == "deleted" || vm.DeletedAt != nil {
				continue
			}
			if err := sshcfg.ValidName(vm.Name); err != nil {
				e.errf("bruny: skipping %q: %v\n", vm.Name, err)
				continue
			}
			targets = append(targets, vm)
		}
	} else {
		for _, ref := range refs {
			vm, err := api.ResolveVM(vms, ref)
			if err != nil {
				return err
			}
			if err := sshcfg.ValidName(vm.Name); err != nil {
				return err
			}
			if !seen[vm.ID] {
				seen[vm.ID] = true
				targets = append(targets, vm)
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })

	var targetNames []string
	inAccount := map[string]bool{}
	liveIDs := map[string]bool{}
	for _, vm := range targets {
		targetNames = append(targetNames, vm.Name)
		inAccount[vm.Name] = true
		liveIDs[vm.ID] = true
	}
	// ssh_config is re-read under the ~/.bruny lock when it is written: a
	// full refresh replaces its hosts, a named one adds to them.
	merge := func(existing []string) []string {
		if full {
			return targetNames
		}
		return append(existing, targetNames...)
	}

	if full && len(targets) == 0 {
		// Drop what is left of deleted machines, then stop. Missing files
		// stay missing.
		none := func(string) bool { return false }
		_, err := paths.Apply(sshcfg.Commit{
			Proxy:       proxy,
			Hosts:       func([]string) []string { return nil },
			KeepHost:    none,
			KeepMachine: func(string, string) bool { return false },
		})
		if err != nil {
			return err
		}
		e.outf("No machines yet. \"bruny create\" makes one, then run \"bruny ssh-config\" again.\n")
		return nil
	}

	key, err := paths.EnsureKey()
	if err != nil {
		return err
	}
	if key.Created {
		e.outf("Made a new SSH key, ~/.bruny/%s.\n", sshcfg.KeyFile)
	}

	// The remote work (installing the key, reading host keys) comes first
	// and writes nothing; the result is then committed to ssh_config,
	// known_hosts and ssh_state.json together under the ~/.bruny lock, so a
	// concurrent "ssh-config --remove" is either undone by this whole
	// setup or undoes it whole, never half.
	set := sshcfg.KnownHosts{}
	installed := map[string]sshcfg.Installed{}
	d := e.dialer()
	var failed []string
	width := 0
	for _, vm := range targets {
		width = max(width, len(vm.Name))
	}
	for _, vm := range targets {
		if !running(vm) {
			e.outf("  %-*s  %s; its key is installed on the first \"ssh %s\", which wakes it\n", width, vm.Name, termtext.Escape(api.StateWord(vm.Status)), vm.Name)
			continue
		}
		keys, err := e.setUpMachine(ctx, d, vm, key)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return err
			}
			e.outf("  %-*s  not set up: %s\n", width, vm.Name, terminalErrorText(err))
			failed = append(failed, vm.Name)
			continue
		}
		set[vm.Name] = keys
		installed[vm.ID] = sshcfg.Installed{Name: vm.Name, Fingerprint: key.Fingerprint()}
		e.outf("  %-*s  ready: ssh %s\n", width, vm.Name, vm.Name)
	}
	commit := sshcfg.Commit{Proxy: proxy, Hosts: merge, HostKeys: set, Installed: installed}
	if full {
		commit.KeepHost = func(n string) bool { return inAccount[n] }
		commit.KeepMachine = func(id, _ string) bool { return liveIDs[id] }
	}
	names, err := paths.Apply(commit)
	if err != nil {
		return err
	}
	e.outf("Wrote ~/.bruny/%s (%s).\n", sshcfg.ConfigFile, plural(len(names), "machine"))

	inc, err := paths.EnsureInclude()
	if err != nil {
		return err
	}
	if inc.Added {
		e.outf("Added %q to the top of ~/.ssh/config.\n", inc.Line)
		if inc.Backup != "" {
			e.outf("The original is saved as ~/.ssh/%s.\n", sshcfg.BackupFile)
		}
	}
	if note := paths.RedirectNote(); note != "" {
		e.outf("Note: %s.\n", note)
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not set up %s; run \"bruny ssh-config %s\" to try again", strings.Join(failed, ", "), strings.Join(failed, " "))
	}
	return nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// sshRemove drops machines from ssh_config and known_hosts. It needs no
// API access: the machine may already be deleted.
func (e *env) sshRemove(names []string) error {
	paths, err := e.sshPaths()
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := sshcfg.ValidName(n); err != nil {
			return usagef("ssh-config", "%v", err)
		}
	}
	drop := map[string]bool{}
	for _, n := range names {
		drop[n] = true
	}
	proxy, err := e.proxyPath()
	if err != nil {
		return err
	}
	// One commit under the ~/.bruny lock drops the machine from all three
	// files, as they are at that moment: a concurrent "ssh-config NAME"
	// either commits before (and is removed whole) or after (and stays
	// whole). Files that would not change are left alone.
	found := map[string]bool{}
	_, err = paths.Apply(sshcfg.Commit{
		Proxy: proxy,
		Hosts: func(cur []string) []string {
			var keep []string
			for _, n := range cur {
				if drop[n] {
					found[n] = true
					continue
				}
				keep = append(keep, n)
			}
			return keep
		},
		KeepHost: func(n string) bool {
			if drop[n] {
				found[n] = true
			}
			return !drop[n]
		},
		KeepMachine: func(_, n string) bool { return !drop[n] },
	})
	if err != nil {
		return err
	}
	var missing []string
	for _, n := range names {
		if !found[n] {
			missing = append(missing, n)
		}
	}
	for _, n := range names {
		if found[n] {
			e.outf("Removed %s from ~/.bruny/%s and ~/.bruny/%s.\n", n, sshcfg.ConfigFile, sshcfg.KnownHostsFile)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s %s not in ~/.bruny/%s", strings.Join(missing, ", "), map[bool]string{true: "is", false: "are"}[len(missing) == 1], sshcfg.ConfigFile)
	}
	return nil
}

// sshCheck reports the OpenSSH clients and the state of bruny's files.
func (e *env) sshCheck(ctx context.Context) error {
	problems := 0
	clients := sshcfg.DiscoverClients(ctx, e.io.Getenv)
	e.outf("OpenSSH clients:\n")
	if len(clients) == 0 {
		problems++
		e.outf("  none found. Install the Windows one from PowerShell run as administrator:\n    %s\n", sshcfg.InstallHint)
	}
	for _, cl := range clients {
		mark := ""
		// A client VS Code is configured to use must work; the others are
		// listed for information.
		if cl.Unusable && cl.Kind == sshcfg.VSCodeKind {
			problems++
			mark = "!! "
		}
		e.outf("  %-16s %s\n  %-16s %s%s\n", cl.Kind, cl.Path, "", mark, cl.Version)
	}
	paths, err := e.sshPaths()
	if err != nil {
		return err
	}
	proxy, perr := e.proxyPath()
	e.outf("\nbruny's SSH files (%s):\n", paths.Bruny)
	for _, f := range paths.Check(proxy) {
		mark := "ok"
		if !f.OK {
			mark = "!!"
			problems++
		}
		e.outf("  %s %-22s %s\n", mark, f.What, f.Detail)
	}
	if perr != nil {
		problems++
		e.outf("  !! %-22s %v\n", "ProxyCommand", perr)
	} else if _, err := sshcfg.RenderConfig(proxy, paths.Ref, nil); err != nil {
		problems++
		e.outf("  !! %-22s %v\n", "ProxyCommand", err)
	} else {
		e.outf("  ok %-22s %q ssh --stdio %%n\n", "ProxyCommand", proxy)
	}
	if problems > 0 {
		e.errf("bruny: found %s.\n", plural(problems, "problem"))
		return &silentExit{ExitError}
	}
	return nil
}

// ---- ssh --stdio --------------------------------------------------------------

// sshStdio relays the machine's SSH port over stdin and stdout for
// OpenSSH's ProxyCommand (SPEC §6.3). Nothing but tunnel bytes is written
// to stdout. The first time a machine is used with this key (no host keys
// recorded, or this key's fingerprint not recorded as installed on that
// machine id), bruny's key is installed and the host keys are recorded
// before the tunnel opens, so ssh can verify the machine.
func (e *env) sshStdio(ctx context.Context, ref string, noWake bool) error {
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := e.ready(ctx, c, ref, noWake)
	if err != nil {
		return err
	}
	d := e.dialer()
	if sshcfg.ValidName(vm.Name) == nil {
		paths, err := e.sshPaths()
		if err != nil {
			return err
		}
		// Set the machine up unless its host keys are recorded and this
		// very key (by fingerprint) is known to be installed on it: a key
		// made since the last setup must be installed again.
		key, err := paths.EnsureKey()
		if err != nil {
			return err
		}
		fp := key.Fingerprint()
		known, err := paths.HasKnownHost(vm.Name)
		if err != nil {
			return err
		}
		installed, err := paths.KeyInstalled(vm.ID, fp)
		if err != nil {
			return err
		}
		if !known || !installed {
			keys, err := e.setUpMachine(ctx, d, vm, key)
			if err != nil {
				return err
			}
			// Host keys and the installed-key record are committed together.
			_, err = paths.Apply(sshcfg.Commit{
				HostKeys:  sshcfg.KnownHosts{vm.Name: keys},
				Installed: map[string]sshcfg.Installed{vm.ID: {Name: vm.Name, Fingerprint: fp}},
			})
			if err != nil {
				return err
			}
		}
	}
	// Only a refused upgrade is retried: then no input has been read and
	// no output written, so a second try cannot corrupt the SSH stream.
	err = withRetry(ctx, func() error {
		err := d.Tunnel(ctx, vm.ID, wsproto.DefaultTCPPort, e.io.Stdin, e.io.Stdout)
		var ae *api.Error
		if err != nil && !errors.As(err, &ae) {
			return &noRetry{err}
		}
		return err
	})
	var nr *noRetry
	if errors.As(err, &nr) {
		err = nr.err
	}
	if err != nil {
		return connErr(vm, err)
	}
	return nil
}
