package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/config"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
	"github.com/kyzer1023/bruny-windows-cli/internal/update"
)

func cmdUpdate(ctx context.Context, e *env, args []string) error {
	fs := newFlags("update")
	check := fs.Bool("check", false, "report the available version without installing it")
	force := fs.Bool("force", false, "allow updating a development build or reinstalling the release")
	pos, err := parse(e, "update", fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef("update", "update takes no positional arguments")
	}
	msg, err := update.Run(ctx, Version, e.io.Getenv("BRUNY_UPDATE_URL"), *check, *force)
	if err != nil {
		return err
	}
	e.outf("%s\n", msg)
	return nil
}

func cmdVersion(ctx context.Context, e *env, args []string) error {
	fs := newFlags("version")
	if pos, err := parse(e, "version", fs, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usagef("version", "version takes no arguments")
	}
	e.outf("%s\n", Version)
	return nil
}

func cmdHelp(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		printUsage(e.io.Stdout)
		return nil
	}
	c := lookup(args[0])
	if c == nil {
		return usagef("help", "unknown command %q", args[0])
	}
	if len(args) > 1 {
		if len(args) != 2 || (c.name != "host" && c.name != "snapshot") || strings.HasPrefix(args[1], "-") {
			return usagef("help", "specify one command and optionally a subcommand")
		}
		if c.name == "host" && args[1] != "ls" && hostSubcommands[args[1]] == nil {
			return usagef("help", "unknown host subcommand %q", args[1])
		}
		return c.run(ctx, e, []string{args[1], "-h"})
	}
	return c.run(ctx, e, []string{"-h"})
}

// ---- account -------------------------------------------------------------

var sixDigits = regexp.MustCompile(`^\d{6}$`)

func cmdLogin(ctx context.Context, e *env, args []string) error {
	fs := newFlags("login")
	apiKey := fs.String("api-key", "", "save this API key instead of signing in through the browser")
	noBrowser := fs.Bool("no-browser", false, "print the sign-in link instead of opening it")
	rawURL := fs.String("url", "", "Bruny address to sign in to (saved for later commands)")
	pos, err := parse(e, "login", fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("login", "login takes no arguments")
	}
	var emptyOption string
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "api-key" || f.Name == "url") && strings.TrimSpace(f.Value.String()) == "" {
			emptyOption = f.Name
		}
	})
	if emptyOption != "" {
		return usagef("login", "--%s requires a value", emptyOption)
	}
	if err := e.load(); err != nil {
		return err
	}
	base := e.eff.URL
	if *rawURL != "" {
		base = *rawURL
	}
	u, err := checkURL(base)
	if err != nil {
		if *rawURL != "" {
			return usagef("login", "%v", err)
		}
		return err
	}
	e.eff.URL = u

	key := strings.TrimSpace(*apiKey)
	switch {
	case key != "":
	case !e.io.StdinIsTerminal():
		b, err := readCtx(ctx, func() ([]byte, error) { return io.ReadAll(io.LimitReader(e.io.Stdin, 4096)) })
		if err != nil {
			return err
		}
		key = strings.TrimSpace(string(b))
		if key == "" {
			return errors.New("standard input is not a terminal and had no API key on it. Pipe a key in, or pass --api-key")
		}
	default:
		key, err = deviceLogin(ctx, e, *noBrowser)
		if err != nil {
			return err
		}
	}

	me, err := e.client(key).Me(ctx)
	if err != nil {
		if api.IsCode(err, "unauthenticated") {
			return fmt.Errorf("that API key was not accepted. Make a new one at %s/api-keys, or run \"bruny login\" again", e.eff.URL)
		}
		return err
	}
	e.cfg.APIKey = key
	e.cfg.Account = me.Account.DisplayName()
	if e.eff.URL == config.DefaultURL {
		e.cfg.URL = ""
	} else {
		e.cfg.URL = e.eff.URL
	}
	if err := config.Save(e.cfgPath, e.cfg); err != nil {
		return fmt.Errorf("saving the key to %s: %w", e.cfgPath, err)
	}
	e.outf("Welcome to Bruny! You are signed in as %s (%s).\n", termtext.Escape(me.User.Email), termtext.Escape(me.Account.DisplayName()))
	e.outf("\nWhat's next:\n  bruny create        make a machine\n  bruny list          see your machines\n  bruny help          everything else\n")
	if e.eff.KeyFromEnv {
		e.errf("\nNote: BRUNY_API_KEY is set, so commands use it instead of the key just saved.\n")
	}
	return nil
}

func checkURL(raw string) (string, error) {
	u, err := api.ParseBaseURL(raw)
	if err != nil {
		return "", err
	}
	if !api.BearerAllowed(u) {
		return "", fmt.Errorf("the Bruny address %s must start with https://. Run \"bruny login --url https://app.bruny.dev\" (or fix BRUNY_URL)", u.Host)
	}
	return u.String(), nil
}

func deviceLogin(ctx context.Context, e *env, noBrowser bool) (string, error) {
	dc, err := e.client("").DeviceCode(ctx)
	if err != nil {
		return "", fmt.Errorf("starting sign-in: %w", err)
	}
	link := e.eff.URL + "/device/auth"
	e.errf("Your sign-in code: %s\n\n", e.style("1", dc.Code))
	opened := false
	if !noBrowser && e.io.OpenBrowser != nil {
		opened = e.io.OpenBrowser(link) == nil
	}
	if opened {
		e.errf("Your browser is opening %s.\n", link)
	} else {
		e.errf("Open this link in a browser: %s\n", link)
	}
	e.errf("Enter the code there. The page then shows an API key: copy it, paste it here and press Enter.\n\n")
	for range 3 {
		s, err := e.io.ReadSecret(ctx, "API key: ")
		if err != nil {
			return "", err
		}
		s = strings.TrimSpace(s)
		switch {
		case s == "":
			e.errf("Nothing was pasted. ")
		case sixDigits.MatchString(s):
			e.errf("That is the sign-in code, which goes in the browser page. Paste the API key the page shows instead.\n")
		default:
			return s, nil
		}
	}
	return "", errors.New("no API key was entered")
}

func cmdLogout(ctx context.Context, e *env, args []string) error {
	fs := newFlags("logout")
	if pos, err := parse(e, "logout", fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return usagef("logout", "logout takes no arguments")
	}
	if err := e.load(); err != nil {
		return err
	}
	// Rewrite the file when it holds a key under any spelling: a case
	// variant such as "API_KEY" is ignored when reading but is still a
	// plaintext credential on disk (and older readers may honour it).
	if e.cfg.APIKey == "" && !e.cfg.HasStaleKeys() {
		e.outf("You are not signed in.\n")
	} else {
		e.cfg.APIKey, e.cfg.Account = "", ""
		if err := config.Save(e.cfgPath, e.cfg); err != nil {
			return err
		}
		e.outf("Signed out. To stop the key working everywhere, revoke it at %s/api-keys.\n", e.eff.URL)
	}
	if e.eff.KeyFromEnv {
		e.errf("Note: BRUNY_API_KEY is still set, so commands keep using it.\n")
	}
	return nil
}

func cmdWhoami(ctx context.Context, e *env, args []string) error {
	fs := newFlags("whoami")
	asJSON := fs.Bool("json", false, "print JSON")
	if pos, err := parse(e, "whoami", fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return usagef("whoami", "whoami takes no arguments")
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	me, err := c.Me(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return e.printJSON(me)
	}
	e.outf("%s (%s) on %s\n", termtext.Escape(me.User.Email), termtext.Escape(me.Account.DisplayName()), termtext.Escape(e.eff.URL))
	return nil
}

// ---- machines ------------------------------------------------------------

func cmdList(ctx context.Context, e *env, args []string) error {
	fs := newFlags("list")
	asJSON := fs.Bool("json", false, "print JSON")
	if pos, err := parse(e, "list", fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return usagef("list", "list takes no arguments")
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vms, err := c.ListVMs(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		if vms == nil {
			vms = []api.VM{}
		}
		return e.printJSON(vms)
	}
	if len(vms) == 0 {
		e.outf("No machines yet. \"bruny create\" makes one.\n")
		return nil
	}
	plans, _ := c.Plans(ctx)
	tw := tabwriter.NewWriter(e.io.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, e.style("1", "NAME")+"\t"+e.style("1", "STATUS")+"\t"+e.style("1", "SIZE")+"\t"+e.style("1", "REGION")+"\t"+e.style("1", "CREATED"))
	for _, v := range vms {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", termtext.Escape(v.Name), e.statusStyle(&v), termtext.Escape(api.PlanClass(plans, v.Plan)), termtext.Escape(v.Region), v.CreatedAt.Local().Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

func (e *env) statusStyle(v *api.VM) string {
	s := termtext.Escape(v.DisplayStatus())
	switch {
	case v.Status == "running" && !v.Transitioning():
		return e.style("32", s)
	case v.Status == "error":
		return e.style("31", s)
	case v.Transitioning():
		return e.style("33", s)
	}
	return s
}

var starters = []string{"default", "laravel", "typescript", "java", "motion", "marketing"}

func cmdCreate(ctx context.Context, e *env, args []string) error {
	fs := newFlags("create")
	size := fs.String("size", "", "tiny, small (default), medium, large, or a machine type id")
	region := fs.String("region", "", "region id (default: the first available)")
	image := fs.String("image", "", "image id (default: the first one)")
	starter := fs.String("starter", "", "starter package: "+strings.Join(starters, ", "))
	noAgent := fs.Bool("no-agent-logins", false, "do not copy your coding-agent sign-ins to the machine")
	from := fs.String("from", "", "fork a snapshot by name, ID or unique ID prefix (inherits size, region, image and contents)")
	noWait := fs.Bool("no-wait", false, "return once the machine is reserved")
	asJSON := fs.Bool("json", false, "print the machine as JSON")
	pos, err := parse(e, "create", fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usagef("create", "create takes at most one NAME")
	}
	name := ""
	if len(pos) == 1 {
		name = pos[0]
		if !api.NameRE.MatchString(name) {
			return usagef("create", "%q is not a valid name: use 1 to 63 lowercase letters, digits and hyphens, not starting or ending with a hyphen", name)
		}
	}
	var hasFrom bool
	var incompatibleFlag string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "from":
			hasFrom = true
		case "size", "region", "image", "starter":
			incompatibleFlag = f.Name
		}
	})
	if hasFrom {
		if strings.TrimSpace(*from) == "" {
			return usagef("create", "--from needs a snapshot name or ID")
		}
		if incompatibleFlag != "" {
			return usagef("create", "--from cannot be combined with --%s", incompatibleFlag)
		}
		req := api.ForkRequest{AgentLogins: !*noAgent, Count: 1, Name: name}
		return forkFromSnapshot(ctx, e, *from, req, *noWait, *asJSON)
	}
	st := strings.ToLower(strings.TrimSpace(*starter))
	if st != "" && !contains(starters, st) {
		return usagef("create", "there is no starter package %q. Choose one of: %s", *starter, strings.Join(starters, ", "))
	}
	if st == "default" {
		st = ""
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	var (
		regions          []api.Region
		plans            []api.Plan
		images           []api.Image
		rErr, pErr, iErr error
		wg               sync.WaitGroup
	)
	wg.Go(func() { regions, rErr = c.Regions(ctx) })
	wg.Go(func() { plans, pErr = c.Plans(ctx) })
	wg.Go(func() { images, iErr = c.Images(ctx) })
	wg.Wait()
	if err := errors.Join(rErr, pErr, iErr); err != nil {
		return fmt.Errorf("reading the catalogue: %w", err)
	}
	planID, err := api.ResolvePlan(plans, *size)
	if err != nil {
		return err
	}
	regionID, err := api.ResolveRegion(regions, *region)
	if err != nil {
		return err
	}
	imageID, err := api.ResolveImage(images, *image)
	if err != nil {
		return err
	}
	req := api.CreateVMRequest{Name: name, Region: regionID, Plan: planID, Image: imageID, AgentLogins: !*noAgent, Starter: st}
	res, err := c.CreateVM(ctx, req, api.NewIdempotencyKey())
	if err != nil {
		return err
	}
	if res.VM == nil {
		return errors.New("the server did not return the new machine")
	}
	vm := res.VM
	if !*noWait {
		label := fmt.Sprintf("Creating %s (%s, %s)", termtext.Escape(vm.Name), termtext.Escape(api.PlanClass(plans, planID)), termtext.Escape(regionID))
		if err := e.wait(ctx, c, res.Operation, label); err != nil {
			return err
		}
		if v, err := c.GetVM(ctx, vm.ID); err == nil {
			vm = v
		}
	}
	if *asJSON {
		return e.printJSON(vm)
	}
	if *noWait {
		e.outf("Creating %s. \"bruny list\" shows when it is running.\n", termtext.Escape(vm.Name))
		return nil
	}
	e.outf("%s is %s.\n", termtext.Escape(vm.Name), termtext.Escape(vm.DisplayStatus()))
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// resolve finds the machine named by ref.
func resolve(ctx context.Context, c *api.Client, ref string) (*api.VM, error) {
	vms, err := c.ListVMs(ctx)
	if err != nil {
		return nil, err
	}
	return api.ResolveVM(vms, ref)
}

func oneName(cmd string, pos []string) (string, error) {
	switch len(pos) {
	case 0:
		return "", usagef(cmd, "name the machine")
	case 1:
		return pos[0], nil
	}
	return "", usagef(cmd, "%s takes one machine name", cmd)
}

func cmdPause(ctx context.Context, e *env, args []string) error {
	return lifecycle(ctx, e, "pause", api.ActionStop, "Pausing", "paused", args)
}

func cmdResume(ctx context.Context, e *env, args []string) error {
	return lifecycle(ctx, e, "resume", api.ActionStart, "Resuming", "running", args)
}

func lifecycle(ctx context.Context, e *env, cmd string, action api.VMAction, progress, want string, args []string) error {
	fs := newFlags(cmd)
	noWait := fs.Bool("no-wait", false, "return without waiting for it to finish")
	pos, err := parse(e, cmd, fs, args)
	if err != nil {
		return err
	}
	ref, err := oneName(cmd, pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := resolve(ctx, c, ref)
	if err != nil {
		return err
	}
	res, err := c.Action(ctx, vm.ID, action)
	if err != nil {
		return err
	}
	name := termtext.Escape(vm.Name)
	if res.Operation == nil {
		e.outf("%s is already %s.\n", name, want)
		return nil
	}
	if *noWait {
		e.outf("%s %s.\n", progress, name)
		return nil
	}
	if err := e.wait(ctx, c, res.Operation, progress+" "+name); err != nil {
		return err
	}
	e.outf("%s is %s.\n", name, want)
	return nil
}

func cmdDelete(ctx context.Context, e *env, args []string) error {
	fs := newFlags("delete")
	yes := fs.Bool("yes", false, "delete without asking")
	fs.BoolVar(yes, "y", false, "same as --yes")
	noWait := fs.Bool("no-wait", false, "return without waiting for it to finish")
	pos, err := parse(e, "delete", fs, args)
	if err != nil {
		return err
	}
	ref, err := oneName("delete", pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := resolve(ctx, c, ref)
	if err != nil {
		return err
	}
	name := termtext.Escape(vm.Name)
	if !*yes {
		prompt := fmt.Sprintf("This deletes %s and everything on it. Type its name to confirm: ", name)
		if err := confirmName(ctx, e, vm.Name, "deleted", prompt); err != nil {
			return err
		}
	}
	res, err := c.DeleteVM(ctx, vm.ID)
	if err != nil {
		if api.IsCode(err, "machine_locked") {
			return fmt.Errorf("%s is locked, so it cannot be deleted. Unlock it in the dashboard first", name)
		}
		return err
	}
	if *noWait || res.Operation == nil {
		if *noWait {
			e.outf("Deleting %s.\n", name)
		} else {
			e.outf("Deleted %s.\n", name)
		}
		return nil
	}
	if err := e.wait(ctx, c, res.Operation, "Deleting "+name); err != nil {
		return err
	}
	e.outf("Deleted %s.\n", name)
	return nil
}

func cmdSet(ctx context.Context, e *env, args []string) error {
	fs := newFlags("set")
	idle := fs.String("idle", "", "auto-pause after 10, 20, 30, 40, 50 or 60 idle minutes, never, or default")
	wake := fs.String("auto-wake", "", "on, off, or default")
	pos, err := parse(e, "set", fs, args)
	if err != nil {
		return err
	}
	ref, err := oneName("set", pos)
	if err != nil {
		return err
	}
	fields := map[string]any{}
	if *idle != "" {
		v, err := parseIdle(*idle)
		if err != nil {
			return usagef("set", "%v", err)
		}
		fields["idle_pause_minutes"] = v
	}
	if *wake != "" {
		switch strings.ToLower(*wake) {
		case "on", "true", "yes":
			fields["auto_wake"] = true
		case "off", "false", "no":
			fields["auto_wake"] = false
		case "default":
			fields["auto_wake"] = nil
		default:
			return usagef("set", "--auto-wake is on, off or default, not %q", *wake)
		}
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := resolve(ctx, c, ref)
	if err != nil {
		return err
	}
	if len(fields) > 0 {
		if vm, err = c.PatchVM(ctx, vm.ID, fields); err != nil {
			return err
		}
		e.outf("Updated %s.\n", termtext.Escape(vm.Name))
	}
	e.outf("auto-pause  %s\n", describeIdle(vm))
	e.outf("auto-wake   %s\n", describeWake(vm))
	return nil
}

// parseIdle maps --idle to the API value: minutes, 0 for never, nil for the
// account default.
func parseIdle(s string) (any, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "never", "off", "0":
		return 0, nil
	case "default":
		return nil, nil
	}
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(s), "m"))
	if err != nil || n < 10 || n > 60 || n%10 != 0 {
		return nil, fmt.Errorf("--idle is 10, 20, 30, 40, 50 or 60 minutes, never, or default, not %q", s)
	}
	return n, nil
}

func describeIdle(v *api.VM) string {
	src := "account default"
	if v.IdlePauseMinutes != nil {
		src = "set on this machine"
	}
	var n *int = v.EffectiveIdlePauseMinutes
	if n == nil {
		n = v.IdlePauseMinutes
	}
	switch {
	case n == nil:
		return "account default"
	case *n == 0:
		return "never (" + src + ")"
	}
	return fmt.Sprintf("after %d idle minutes (%s)", *n, src)
}

func describeWake(v *api.VM) string {
	src := "account default"
	if v.AutoWake != nil {
		src = "set on this machine"
	}
	b := v.EffectiveAutoWake
	if b == nil {
		b = v.AutoWake
	}
	if b == nil {
		return "account default"
	}
	if *b {
		return "on (" + src + ")"
	}
	return "off (" + src + ")"
}

func confirmName(ctx context.Context, e *env, name, action, prompt string) error {
	if !e.io.StdinIsTerminal() {
		return fmt.Errorf("%s needs confirmation; add --yes when there is no terminal to type into", termtext.Escape(name))
	}
	line, err := readConfirmation(ctx, e, prompt)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("could not read confirmation, so nothing was %s", action)
	}
	if name == "" || line != name {
		return fmt.Errorf("the name did not match, so nothing was %s", action)
	}
	return nil
}

func readConfirmation(ctx context.Context, e *env, prompt string) (string, error) {
	fmt.Fprint(e.io.Stderr, prompt)
	line, err := readCtx(ctx, func() (string, error) { return bufio.NewReader(e.io.Stdin).ReadString('\n') })
	if line != "" && errors.Is(err, io.EOF) {
		err = nil
	}
	return strings.TrimSpace(line), err
}

func (e *env) wait(ctx context.Context, c *api.Client, op *api.Operation, label string) error {
	_, err := e.waitOperation(ctx, c, op, label)
	return err
}

// waitOperation follows an operation with a spinner on a terminal.
func (e *env) waitOperation(ctx context.Context, c *api.Client, op *api.Operation, label string) (*api.Operation, error) {
	sp := newSpinner(e, label)
	defer sp.stop()
	final, err := c.WaitOperation(ctx, op, e.waiter(nil))
	if errors.Is(err, api.ErrWaitTimeout) {
		return nil, fmt.Errorf("%s is taking longer than expected. It carries on in the background; \"bruny list\" shows progress", strings.ToLower(label[:1])+label[1:])
	}
	if errors.Is(err, context.Canceled) {
		sp.stop()
		e.errf("Stopped waiting. The change carries on in the background; \"bruny list\" shows progress.\n")
		return nil, &silentExit{ExitInterrupt}
	}
	return final, err
}

// spinner draws "label… 12s" on stderr while waiting, only on a terminal.
type spinner struct {
	e     *env
	label string
	start time.Time
	done  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup
}

func newSpinner(e *env, label string) *spinner {
	s := &spinner{e: e, label: label, start: time.Now(), done: make(chan struct{})}
	if e.io.StderrIsTerminal == nil || !e.io.StderrIsTerminal() {
		close(s.done)
		return s
	}
	frames := []string{"|", "/", "-", "\\"}
	s.wg.Go(func() {
		t := time.NewTicker(120 * time.Millisecond)
		defer t.Stop()
		width := 0
		for i := 0; ; i++ {
			line := fmt.Sprintf("%s %s… %ds ", frames[i%len(frames)], s.label, int(time.Since(s.start).Seconds()))
			width = max(width, len([]rune(line)))
			fmt.Fprintf(e.io.Stderr, "\r%s", line)
			select {
			case <-s.done:
				// Plain spaces, so this works without VT processing.
				fmt.Fprintf(e.io.Stderr, "\r%s\r", strings.Repeat(" ", width))
				return
			case <-t.C:
			}
		}
	})
	return s
}

func (s *spinner) stop() {
	s.once.Do(func() {
		select {
		case <-s.done:
		default:
			close(s.done)
		}
	})
	s.wg.Wait()
}
