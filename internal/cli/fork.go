package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
)

type forkSource struct {
	id       string
	name     string
	snapshot bool
}

type forkOutcome struct {
	*api.VM
	Error string `json:"error,omitempty"`
}

func cmdFork(ctx context.Context, e *env, args []string) error {
	fs := newFlags("fork")
	name := fs.String("name", "", "name for the new machine (numbered when making multiple machines)")
	count := fs.Int("count", 1, "number of machines to make, from 1 to 10")
	machine := fs.Bool("machine", false, "use a machine as the source")
	snapshot := fs.Bool("snapshot", false, "use a snapshot as the source")
	noAgentLogins := fs.Bool("no-agent-logins", false, "do not sign in the coding agents with your saved sign-ins")
	noWait := fs.Bool("no-wait", false, "return once the machines are requested")
	asJSON := fs.Bool("json", false, "print the new machine as JSON, or an array for multiple machines")
	pos, err := parse(e, "fork", fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return usagef("fork", "specify one machine or snapshot to fork")
	}
	if *count < 1 || *count > 10 {
		return usagef("fork", "--count takes 1 to 10")
	}
	if *machine && *snapshot {
		return usagef("fork", "use only one of --machine and --snapshot")
	}
	if *name != "" {
		if !api.NameRE.MatchString(*name) {
			return usagef("fork", "%q is not a valid machine name. Use up to 63 lowercase letters, digits and hyphens, with a letter or digit at each end", *name)
		}
		if *count > 1 && !api.NameRE.MatchString(*name+"-"+strconv.Itoa(*count)) {
			return usagef("fork", "--name is too long for %d numbered machine names", *count)
		}
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	source, err := resolveForkSource(ctx, c, pos[0], *machine, *snapshot)
	if err != nil {
		return err
	}
	req := api.ForkRequest{AgentLogins: !*noAgentLogins, Count: *count, Name: *name}
	return runFork(ctx, e, c, source, req, *noWait, *asJSON)
}

func forkFromSnapshot(ctx context.Context, e *env, ref string, req api.ForkRequest, noWait, asJSON bool) error {
	c, err := e.authed()
	if err != nil {
		return err
	}
	source, err := resolveForkSource(ctx, c, ref, false, true)
	if err != nil {
		return err
	}
	return runFork(ctx, e, c, source, req, noWait, asJSON)
}

func resolveForkSource(ctx context.Context, c *api.Client, ref string, machine, snapshot bool) (forkSource, error) {
	var vm *api.VM
	if !snapshot {
		vms, err := c.ListVMs(ctx)
		if err != nil {
			return forkSource{}, err
		}
		vm, err = api.ResolveVM(vms, ref)
		if err != nil && (machine || !api.IsCode(err, "not_found")) {
			return forkSource{}, err
		}
	}
	if !machine {
		s, err := c.ResolveSnapshot(ctx, ref)
		switch {
		case err == nil && vm != nil:
			return forkSource{}, fmt.Errorf("%q matches both a machine and a snapshot. Use --machine or --snapshot to choose", ref)
		case err == nil:
			return forkSource{id: s.ID, name: s.Name, snapshot: true}, nil
		case snapshot || !api.IsCode(err, "not_found"):
			return forkSource{}, err
		}
	}
	if vm == nil {
		return forkSource{}, fmt.Errorf("no machine or snapshot matches %q. \"bruny list\" and \"bruny snapshot list --all\" show the available sources", ref)
	}
	return forkSource{id: vm.ID, name: vm.Name}, nil
}

func runFork(ctx context.Context, e *env, c *api.Client, source forkSource, req api.ForkRequest, noWait, asJSON bool) error {
	key := api.NewIdempotencyKey()
	var res *api.ForkResult
	var err error
	if source.snapshot {
		res, err = c.ForkSnapshot(ctx, source.id, req, key)
	} else {
		res, err = c.ForkVM(ctx, source.id, req, key)
	}
	if err != nil {
		return err
	}
	if len(res.Items) == 0 {
		return errors.New("the server did not return any forked machines")
	}
	if asked := max(req.Count, res.Asked); len(res.Items) < asked {
		e.errf("Only %d of the %d requested machines were created.\n", len(res.Items), asked)
	}
	outcomes := make([]forkOutcome, 0, len(res.Items))
	failed := false
	for i, item := range res.Items {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := fmt.Sprintf("fork #%d", i+1)
		if item.VM != nil && item.VM.Name != "" {
			name = termtext.Escape(item.VM.Name)
		}
		label := fmt.Sprintf("Forking %s as %s", termtext.Escape(source.name), name)
		vm, err := finishFork(ctx, e, c, item, label, noWait)
		if ctxErr := ctx.Err(); ctxErr != nil {
			if _, interrupted := err.(*silentExit); interrupted {
				return err
			}
			return ctxErr
		}
		outcome := forkOutcome{VM: vm}
		if err != nil {
			if req.Count == 1 {
				return err
			}
			outcome.Error = err.Error()
			failed = true
			if !asJSON {
				e.errf("%s failed: %s\n", name, termtext.Escape(friendly(err)))
			}
		} else if !asJSON {
			if noWait {
				e.outf("Creating %s. \"bruny list\" shows when it is running.\n", termtext.Escape(vm.Name))
			} else {
				e.outf("%s is %s.\n", termtext.Escape(vm.Name), termtext.Escape(vm.DisplayStatus()))
			}
		}
		outcomes = append(outcomes, outcome)
	}
	if asJSON {
		if req.Count == 1 {
			return e.printJSON(outcomes[0].VM)
		}
		if err := e.printJSON(outcomes); err != nil {
			return err
		}
	}
	if failed {
		return &silentExit{ExitError}
	}
	return nil
}

func finishFork(ctx context.Context, e *env, c *api.Client, item api.ForkedVM, label string, noWait bool) (*api.VM, error) {
	vm := item.VM
	if op := item.Operation; noWait && op != nil && op.Failed() {
		_, err := c.WaitOperation(ctx, op, api.Waiter{}) // Terminal failures need no poll.
		return vm, err
	}
	if !noWait {
		if err := e.wait(ctx, c, item.Operation, label); err != nil {
			return vm, err
		}
	}
	if vm == nil || strings.TrimSpace(vm.ID) == "" || vm.ID == "." || vm.ID == ".." {
		return vm, errors.New("the server did not identify a forked machine")
	}
	if !noWait {
		if current, err := c.GetVM(ctx, vm.ID); err == nil && current.ID == vm.ID {
			vm = current
		}
	}
	return vm, nil
}
