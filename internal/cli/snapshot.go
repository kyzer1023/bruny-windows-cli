package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
)

type snapshotCommand struct {
	command
	handle func(context.Context, *env, *command, []string) error
}

var snapshotCommands = map[string]snapshotCommand{
	"create": {
		command: command{
			name: "snapshot create", summary: "save a machine as a snapshot",
			usage: "snapshot create MACHINE [--name NAME] [--description TEXT] [--share] [--pause] [--no-wait] [--json]",
		},
		handle: cmdSnapshotCreate,
	},
	"list": {
		command: command{
			name: "snapshot list", summary: "list snapshots",
			usage: "snapshot list [--org|--all] [--machine MACHINE] [--json]", aliases: []string{"snapshot ls", "snapshots"},
		},
		handle: cmdSnapshotList,
	},
	"show": {
		command: command{
			name: "snapshot show", summary: "show snapshot details",
			usage: "snapshot show SNAPSHOT [--json]",
		},
		handle: cmdSnapshotShow,
	},
	"rename": {
		command: command{
			name: "snapshot rename", summary: "change a snapshot's name",
			usage: "snapshot rename SNAPSHOT NEW-NAME",
		},
		handle: cmdSnapshotPatch,
	},
	"share": {
		command: command{
			name: "snapshot share", summary: "share a snapshot with the organization",
			usage: "snapshot share SNAPSHOT [--yes|-y]",
		},
		handle: cmdSnapshotPatch,
	},
	"unshare": {
		command: command{
			name: "snapshot unshare", summary: "make a snapshot private",
			usage: "snapshot unshare SNAPSHOT",
		},
		handle: cmdSnapshotPatch,
	},
	"delete": {
		command: command{
			name: "snapshot delete", summary: "delete a snapshot",
			usage: "snapshot delete SNAPSHOT [--yes|-y]", aliases: []string{"snapshot rm"},
		},
		handle: cmdSnapshotDelete,
	},
}

func cmdSnapshot(ctx context.Context, e *env, args []string) error {
	sub := "list"
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "-help", "help":
			printCommandHelp(e.io.Stdout, lookup("snapshot"), newFlags("snapshot"))
			e.outf("\nRun \"bruny snapshot <subcommand> -h\" for its options.\n")
			return nil
		}
		if !strings.HasPrefix(args[0], "-") {
			sub, args = args[0], args[1:]
		}
	}
	switch sub {
	case "ls":
		sub = "list"
	case "rm":
		sub = "delete"
	}
	cmd, ok := snapshotCommands[sub]
	if !ok {
		return usagef("snapshot", "unknown snapshot subcommand %q", sub)
	}
	err := cmd.handle(ctx, e, &cmd.command, args)
	var usage *usageError
	if errors.As(err, &usage) {
		return &silentExit{report(e.io, &cmd.command, err)}
	}
	return err
}

func cmdSnapshotList(ctx context.Context, e *env, cmd *command, args []string) error {
	fs := newFlags(cmd.name)
	org := fs.Bool("org", false, "list snapshots shared with the organization")
	all := fs.Bool("all", false, "list all accessible snapshots")
	machine := fs.String("machine", "", "list only snapshots taken from this machine")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseCommand(e, cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef(cmd.name, "snapshot list takes no arguments")
	}
	if *org && *all {
		return usagef(cmd.name, "use either --org or --all")
	}
	scope := api.SnapshotScopeMine
	if *org {
		scope = api.SnapshotScopeOrg
	}
	if *all {
		scope = api.SnapshotScopeAll
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	var vmID string
	if *machine != "" {
		vm, err := resolve(ctx, c, *machine)
		if err != nil {
			return err
		}
		vmID = vm.ID
	}
	snapshots, err := c.ListSnapshots(ctx, scope, vmID)
	if err != nil {
		return err
	}
	if *asJSON {
		if snapshots == nil {
			snapshots = []api.Snapshot{}
		}
		return e.printJSON(snapshots)
	}
	if len(snapshots) == 0 {
		e.outf("No snapshots. \"bruny snapshot create MACHINE\" makes one.\n")
		return nil
	}
	tw := tabwriter.NewWriter(e.io.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, e.style("1", "NAME")+"\t"+e.style("1", "STATUS")+"\t"+e.style("1", "START")+"\t"+e.style("1", "MACHINE")+"\t"+e.style("1", "ID"))
	for _, snap := range snapshots {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", termtext.Escape(snap.Name), termtext.Escape(snap.Status), snapshotStart(snap), termtext.Escape(snap.SourceVMName), termtext.Escape(snap.ID))
	}
	return tw.Flush()
}

func snapshotStart(snap api.Snapshot) string {
	if snap.Instant {
		return "instant"
	}
	return "boots"
}

func cmdSnapshotShow(ctx context.Context, e *env, cmd *command, args []string) error {
	fs := newFlags(cmd.name)
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseCommand(e, cmd, fs, args)
	if err != nil {
		return err
	}
	ref, err := oneSnapshot(cmd.name, pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	match, err := c.ResolveSnapshot(ctx, ref)
	if err != nil {
		return err
	}
	snap, err := c.GetSnapshot(ctx, match.ID)
	if err != nil {
		return err
	}
	if *asJSON {
		return e.printJSON(snap)
	}
	e.outf("Name: %s\nID: %s\nMachine: %s\nStatus: %s\nStart: %s\nVisibility: %s\n",
		termtext.Escape(snap.Name), termtext.Escape(snap.ID), termtext.Escape(snap.SourceVMName), termtext.Escape(snap.Status), snapshotStart(snap), termtext.Escape(snap.Visibility))
	if !snap.CreatedAt.IsZero() {
		e.outf("Created: %s\n", snap.CreatedAt.Local().Format("2006-01-02 15:04"))
	}
	if snap.Description != "" {
		e.outf("Description: %s\n", termtext.Escape(snap.Description))
	}
	if snap.Error != "" {
		e.outf("Error: %s\n", termtext.Escape(snap.Error))
	}
	return nil
}

func oneSnapshot(cmd string, pos []string) (string, error) {
	switch len(pos) {
	case 0:
		return "", usagef(cmd, "name the snapshot")
	case 1:
		return pos[0], nil
	default:
		return "", usagef(cmd, "%s takes one snapshot reference", cmd)
	}
}

func cmdSnapshotCreate(ctx context.Context, e *env, cmd *command, args []string) error {
	fs := newFlags(cmd.name)
	name := fs.String("name", "", "name for the snapshot")
	desc := fs.String("description", "", "description for the snapshot")
	share := fs.Bool("share", false, "share with the organization")
	pause := fs.Bool("pause", false, "pause the machine while saving")
	noWait := fs.Bool("no-wait", false, "return once saving starts")
	asJSON := fs.Bool("json", false, "print the snapshot as JSON")
	pos, err := parseCommand(e, cmd, fs, args)
	if err != nil {
		return err
	}
	ref, err := oneName(cmd.name, pos)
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
	req := api.CreateSnapshotRequest{
		Name: strings.TrimSpace(*name), Description: strings.TrimSpace(*desc),
		Pause: *pause,
	}
	if *share {
		req.Visibility = api.SnapshotOrganization
	}
	res, err := c.CreateSnapshot(ctx, vm.ID, req)
	if err != nil {
		return err
	}
	if res.Snapshot == nil || res.Snapshot.ID == "" {
		return errors.New("the server did not return the new snapshot")
	}
	snap := *res.Snapshot
	if !*noWait {
		snap, err = waitForCreatedSnapshot(ctx, e, c, snap, res.Operation)
		if err != nil {
			return err
		}
	}
	if snap.Status == "failed" {
		if snap.Error != "" {
			return fmt.Errorf("snapshot %q failed: %s", snap.Name, termtext.Escape(snap.Error))
		}
		return fmt.Errorf("snapshot %q failed", snap.Name)
	}
	if snap.Status != "ready" && (!*noWait || snap.Status != "creating") {
		return fmt.Errorf("snapshot %q has unexpected status %q", snap.Name, snap.Status)
	}
	if *asJSON {
		return e.printJSON(snap)
	}
	if snap.Status == "creating" {
		e.outf("Creating snapshot %s. \"bruny snapshots\" shows progress.\n", termtext.Escape(snap.Name))
		return nil
	}
	e.outf("Snapshot %s is ready.\n", termtext.Escape(snap.Name))
	return nil
}

func waitForCreatedSnapshot(ctx context.Context, e *env, c *api.Client, snap api.Snapshot, op *api.Operation) (api.Snapshot, error) {
	if op == nil && snap.Status != "creating" {
		return snap, nil
	}
	sp := newSpinner(e, "Creating snapshot "+termtext.Escape(snap.Name))
	defer sp.stop()
	w := e.waiter(nil)
	if w.Timeout == 0 {
		w.Timeout = 10 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, w.Timeout)
	defer cancel()

	_, err := c.WaitOperation(waitCtx, op, w)
	if err == nil && snap.Status != "ready" && snap.Status != "failed" {
		interval := w.MinInterval
		if interval <= 0 {
			interval = 1500 * time.Millisecond
		}
		snap, err = pollCreatedSnapshot(waitCtx, c, snap.ID, interval)
	}
	if err == nil {
		return snap, nil
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		sp.stop()
		e.errf("Stopped waiting. The snapshot carries on in the background. \"bruny snapshots\" shows progress.\n")
		return api.Snapshot{}, &silentExit{ExitInterrupt}
	}
	if errors.Is(err, api.ErrWaitTimeout) || ctx.Err() == nil && waitCtx.Err() != nil {
		return api.Snapshot{}, errors.New("the snapshot is taking longer than expected. \"bruny snapshots\" shows progress")
	}
	return snap, err
}

func pollCreatedSnapshot(ctx context.Context, c *api.Client, id string, interval time.Duration) (api.Snapshot, error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		snap, err := c.GetSnapshot(ctx, id)
		if err != nil || snap.Status != "creating" {
			return snap, err
		}
		select {
		case <-ctx.Done():
			return api.Snapshot{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func cmdSnapshotPatch(ctx context.Context, e *env, cmd *command, args []string) error {
	fs := newFlags(cmd.name)
	share := cmd.name == "snapshot share"
	var yes bool
	if share {
		fs.BoolVar(&yes, "yes", false, "share without asking")
		fs.BoolVar(&yes, "y", false, "same as --yes")
	}
	pos, err := parseCommand(e, cmd, fs, args)
	if err != nil {
		return err
	}
	var ref, name string
	fields := map[string]any{}
	if cmd.name == "snapshot rename" {
		if len(pos) != 2 || strings.TrimSpace(pos[1]) == "" {
			return usagef(cmd.name, "snapshot rename needs a snapshot and a new name")
		}
		ref, name = pos[0], strings.TrimSpace(pos[1])
		fields["name"] = name
	} else {
		ref, err = oneSnapshot(cmd.name, pos)
		if err != nil {
			return err
		}
		visibility := api.SnapshotPrivate
		if share {
			visibility = api.SnapshotOrganization
		}
		fields["visibility"] = visibility
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	snap, err := c.ResolveSnapshot(ctx, ref)
	if err != nil {
		return err
	}
	if share && !yes {
		snapshotName := termtext.Escape(snap.Name)
		if !e.io.StdinIsTerminal() {
			return fmt.Errorf("sharing %s lets everyone in the organization fork it, with everything that was on the machine and in its memory; add --yes to confirm", snapshotName)
		}
		prompt := fmt.Sprintf("Share the snapshot %s?\nEveryone in the organization will be able to fork it. A fork contains\neverything that was on the machine and in its memory: files, logged-in\nbrowser sessions, SSH keys and tokens.\nShare it? [y/N] ", snapshotName)
		answer, err := readConfirmation(ctx, e, prompt)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || (!strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes")) {
			return errors.New("not shared")
		}
	}
	if _, err := c.PatchSnapshot(ctx, snap.ID, fields); err != nil {
		return err
	}
	switch cmd.name {
	case "snapshot rename":
		e.outf("Renamed snapshot %s to %s.\n", termtext.Escape(snap.Name), termtext.Escape(name))
	case "snapshot share":
		e.outf("%s is shared: everyone in the organization can fork it.\n", termtext.Escape(snap.Name))
	case "snapshot unshare":
		e.outf("Snapshot %s is private.\n", termtext.Escape(snap.Name))
	}
	return nil
}

func cmdSnapshotDelete(ctx context.Context, e *env, cmd *command, args []string) error {
	fs := newFlags(cmd.name)
	yes := fs.Bool("yes", false, "delete without asking")
	fs.BoolVar(yes, "y", false, "same as --yes")
	pos, err := parseCommand(e, cmd, fs, args)
	if err != nil {
		return err
	}
	ref, err := oneSnapshot(cmd.name, pos)
	if err != nil {
		return err
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	snap, err := c.ResolveSnapshot(ctx, ref)
	if err != nil {
		return err
	}
	if !*yes {
		name, field := snap.Name, "name"
		if name == "" {
			name, field = snap.ID, "ID"
		}
		prompt := fmt.Sprintf("This deletes snapshot %q. Type its %s to confirm: ", name, field)
		if err := confirmName(ctx, e, name, "deleted", prompt); err != nil {
			return err
		}
	}
	if err := c.DeleteSnapshot(ctx, snap.ID); err != nil {
		return err
	}
	e.outf("Deleted snapshot %s.\n", termtext.Escape(snap.Name))
	return nil
}
