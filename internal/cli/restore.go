package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
)

func cmdRestore(ctx context.Context, e *env, args []string) error {
	fs := newFlags("restore")
	noUndo := fs.Bool("no-undo", false, "skip the undo snapshot")
	yes := fs.Bool("yes", false, "restore without asking for confirmation")
	fs.BoolVar(yes, "y", false, "same as --yes")
	noWait := fs.Bool("no-wait", false, "return once the restore is requested")
	asJSON := fs.Bool("json", false, "print the restore operation and undo snapshot as JSON")
	pos, err := parse(e, "restore", fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || strings.TrimSpace(pos[0]) == "" {
		return usagef("restore", "specify a machine and optionally a snapshot")
	}
	if len(pos) == 2 && strings.TrimSpace(pos[1]) == "" {
		return usagef("restore", "name the snapshot or omit it to use the latest ready snapshot")
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := resolve(ctx, c, pos[0])
	if err != nil {
		return err
	}
	var snapshot api.Snapshot
	if len(pos) == 2 {
		snapshot, err = c.ResolveSnapshot(ctx, pos[1])
	} else {
		snapshot, err = newestRestoreSnapshot(ctx, c, vm)
	}
	if err != nil {
		return err
	}
	vmName, snapshotName := termtext.Escape(vm.Name), termtext.Escape(snapshot.Name)
	restoreLabel := "Restoring " + vmName + " to the snapshot " + snapshotName
	if !*yes {
		prompt := restoreLabel + " discards changes made since that snapshot.\n"
		switch {
		case *noUndo:
			prompt += "With --no-undo, no undo snapshot will be taken.\n"
		case vm.Status == "running":
			prompt += "An undo snapshot of the running machine is kept for 7 days.\n"
		}
		prompt += "Type its name to confirm: "
		if err := confirmName(ctx, e, vm.Name, "restored", prompt); err != nil {
			return err
		}
	}
	res, err := c.RestoreVM(ctx, vm.ID, api.RestoreRequest{SnapshotID: snapshot.ID, Undo: !*noUndo})
	if err != nil {
		return err
	}
	if undo := res.UndoSnapshot; !*asJSON && undo != nil && undo.ID != "" {
		e.outf("To undo within 7 days, run \"bruny restore %s %s\".\n", vmName, termtext.Escape(undo.ID))
	}
	if !*noWait {
		if res.Accepted && (res.Operation == nil || strings.TrimSpace(res.Operation.ID) == "") {
			return errors.New("the server accepted the restore without an operation ID. Completion could not be confirmed")
		}
		res.Operation, err = e.waitOperation(ctx, c, res.Operation, restoreLabel)
		if err != nil {
			return err
		}
	}
	if *asJSON {
		return e.printJSON(res)
	}
	if *noWait {
		e.outf("Requested restore of %s to the snapshot %s.\n", vmName, snapshotName)
		return nil
	}
	e.outf("Restored %s to the snapshot %s.\n", vmName, snapshotName)
	return nil
}

func newestRestoreSnapshot(ctx context.Context, c *api.Client, vm *api.VM) (api.Snapshot, error) {
	snapshots, err := c.ListSnapshots(ctx, api.SnapshotScopeAll, vm.ID)
	if err != nil {
		return api.Snapshot{}, err
	}
	var newest api.Snapshot
	for _, s := range snapshots {
		if s.SourceVMID == vm.ID && s.Status == "ready" && (newest.ID == "" || s.CreatedAt.After(newest.CreatedAt)) {
			newest = s
		}
	}
	if newest.ID == "" {
		name := termtext.Escape(vm.Name)
		return api.Snapshot{}, fmt.Errorf("%s has no ready snapshot to restore. Run \"bruny snapshot create %s\" to take one", name, name)
	}
	return newest, nil
}
