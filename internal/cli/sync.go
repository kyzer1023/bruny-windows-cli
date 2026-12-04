package cli

import (
	"context"

	"github.com/kyzer1023/bruny-windows-cli/internal/sync"
)

func cmdPush(ctx context.Context, e *env, args []string) error {
	return cmdSync(ctx, e, "push", args)
}

func cmdPull(ctx context.Context, e *env, args []string) error {
	return cmdSync(ctx, e, "pull", args)
}

func cmdSync(ctx context.Context, e *env, cmd string, args []string) error {
	fs := newFlags(cmd)
	opts := sync.Options{Out: e.io.Stdout, Warn: e.io.Stderr}
	switch {
	case e.io.StderrIsTerminal != nil && e.io.StderrIsTerminal():
		opts.Progress = e.io.Stderr
	case e.io.StdoutIsTerminal != nil && e.io.StdoutIsTerminal():
		opts.Progress = e.io.Stdout
	}
	fs.Func("exclude", "skip paths matching PATTERN (repeatable)", func(pattern string) error {
		opts.Exclude = append(opts.Exclude, pattern)
		return nil
	})
	fs.BoolVar(&opts.Delete, "delete", false, "remove destination entries missing from the source")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "show the plan without copying or deleting files")
	fs.BoolVar(&opts.DryRun, "n", false, "alias for --dry-run")
	noWake := fs.Bool("no-wake", false, "fail instead of waking a paused machine")
	pos, err := parse(e, cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 || pos[0] == "" {
		return usagef(cmd, "name the machine")
	}
	if len(pos) < 2 || pos[1] == "" {
		return usagef(cmd, "give the source path")
	}
	if len(pos) > 3 {
		return usagef(cmd, "%s takes a machine name, a source path and at most one destination", cmd)
	}
	destination := ""
	if len(pos) == 3 {
		destination = pos[2]
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := e.ready(ctx, c, pos[0], *noWake)
	if err != nil {
		return err
	}
	opts.Machine = pos[0]
	return connErr(vm, sync.Run(ctx, e.dialer(), vm.ID, cmd == "push", pos[1], destination, opts))
}
