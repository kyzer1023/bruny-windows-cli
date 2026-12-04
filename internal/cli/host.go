package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"text/tabwriter"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/termtext"
)

const (
	hostListUsage    = "host list [MACHINE] [--json]"
	hostPublicUsage  = "host public MACHINE PORT [--json]"
	hostProtectUsage = "host protect MACHINE PORT [--json]"
	hostRenameUsage  = "host rename MACHINE PORT NAME [--json]"
	hostRemoveUsage  = "host rm MACHINE PORT"
	hostUsage        = "host MACHINE PORT [--json]\n" +
		"       bruny " + hostListUsage + " (alias: ls)\n" +
		"       bruny " + hostPublicUsage + "\n" +
		"       bruny " + hostProtectUsage + "\n" +
		"       bruny " + hostRenameUsage + "\n" +
		"       bruny " + hostRemoveUsage + "\n" +
		"       bruny host -- MACHINE PORT (when the machine name is a subcommand)"
)

var hostNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

var hostSubcommands = map[string]*command{
	"list":    {name: "host list", usage: hostListUsage, summary: "list links and their visits", aliases: []string{"host ls"}},
	"public":  {name: "host public", usage: hostPublicUsage, summary: "allow anyone with the address to open the link"},
	"protect": {name: "host protect", usage: hostProtectUsage, summary: "require a token to open the link"},
	"rename":  {name: "host rename", usage: hostRenameUsage, summary: "change the link address (paid plans)"},
	"rm":      {name: "host rm", usage: hostRemoveUsage, summary: "revoke the link address"},
}

func cmdHost(ctx context.Context, e *env, args []string) error {
	action := "create"
	subcmd := lookup("host")
	if len(args) > 0 {
		sub := args[0]
		if sub == "ls" {
			sub = "list"
		}
		if c := hostSubcommands[sub]; c != nil {
			action, subcmd, args = sub, c, args[1:]
		}
	}
	fs := newFlags(subcmd.name)
	var asJSON bool
	if action != "rm" {
		fs.BoolVar(&asJSON, "json", false, "print JSON")
	}
	pos, err := parseCommand(e, subcmd, fs, args)
	if err != nil {
		return err
	}
	if action == "list" {
		return listHostLinks(ctx, e, pos, asJSON)
	}

	var name string
	if action == "rename" {
		if len(pos) != 3 {
			return usagef(subcmd.name, "host rename needs a machine, port and new link name")
		}
		name = pos[2]
		if !hostNameRE.MatchString(name) {
			return usagef(subcmd.name, "link name %q must be 3 to 40 lowercase letters, digits or hyphens, and start and end with a letter or digit", name)
		}
	} else if len(pos) != 2 {
		return usagef(subcmd.name, "%s needs a machine and port", subcmd.name)
	}
	port, err := strconv.Atoi(pos[1])
	if err != nil || port < 1 || port > 65535 {
		return usagef(subcmd.name, "%q is not a port number (1-65535)", pos[1])
	}
	client, err := e.authed()
	if err != nil {
		return err
	}
	vm, err := resolve(ctx, client, pos[0])
	if err != nil {
		return err
	}
	links, err := client.ListLinks(ctx, vm.ID)
	if err != nil {
		return err
	}
	link := hostLinkAtPort(links.Items, vm.ID, port)
	if action == "create" {
		if link == nil {
			link, err = createHostLink(ctx, client, vm.ID, port)
			if err != nil {
				return err
			}
		}
	} else {
		if link == nil {
			return fmt.Errorf("there is no link for port %d on machine %q", port, vm.Name)
		}
		if link.ID == "" {
			return fmt.Errorf("the server did not identify the link for port %d on machine %q", port, vm.Name)
		}
		if action == "rm" {
			if err := client.DeleteLink(ctx, link.ID); err != nil {
				return err
			}
			e.outf("Removed the link for port %d on %s.\n", port, termtext.Escape(vm.Name))
			return nil
		}
		fields := api.PatchLinkRequest{Name: name}
		if action != "rename" {
			public := action == "public"
			fields.Public = &public
		}
		link, err = client.PatchLink(ctx, link.ID, fields)
		if err != nil {
			return err
		}
	}
	if link.URL == "" {
		// A successful mutation may return no link body. Read the current
		// address so a renewed token or a renamed address isn't lost.
		links, err = client.ListLinks(ctx, vm.ID)
		if err != nil {
			return err
		}
		link = hostLinkAtPort(links.Items, vm.ID, port)
		if link == nil || link.URL == "" {
			return fmt.Errorf("the server did not return an address for port %d on machine %q", port, vm.Name)
		}
	}
	if asJSON {
		return e.printJSON(link)
	}
	e.outf("%s\n", termtext.Escape(link.URL))
	return nil
}

func hostLinkAtPort(links []api.Link, vmID string, port int) *api.Link {
	for i := range links {
		if links[i].VMID == vmID && links[i].Port == port {
			return &links[i]
		}
	}
	return nil
}

func createHostLink(ctx context.Context, c *api.Client, vmID string, port int) (*api.Link, error) {
	link, err := c.CreateLink(ctx, vmID, port)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusConflict {
		// Another host command may have exposed the port after our list call.
		if links, listErr := c.ListLinks(ctx, vmID); listErr == nil {
			if existing := hostLinkAtPort(links.Items, vmID, port); existing != nil {
				return existing, nil
			}
		}
	}
	return link, err
}

func listHostLinks(ctx context.Context, e *env, pos []string, asJSON bool) error {
	if len(pos) > 1 {
		return usagef("host list", "host list takes at most one machine name")
	}
	c, err := e.authed()
	if err != nil {
		return err
	}
	var vmID string
	if len(pos) == 1 {
		vm, err := resolve(ctx, c, pos[0])
		if err != nil {
			return err
		}
		vmID = vm.ID
	}
	links, err := c.ListLinks(ctx, vmID)
	if err != nil {
		return err
	}
	if asJSON {
		return e.printJSON(links.Items)
	}
	if len(links.Items) == 0 {
		e.outf("No links yet. \"bruny host MACHINE PORT\" makes one.\n")
		return nil
	}
	tw := tabwriter.NewWriter(e.io.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.style("1", "MACHINE"), e.style("1", "PORT"), e.style("1", "VISIBILITY"), e.style("1", "VISITS"), e.style("1", "URL"))
	for _, link := range links.Items {
		visibility := "protected"
		if link.IsPublic() {
			visibility = "public"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%d\t%s\n", termtext.Escape(link.VMName), link.Port, visibility, link.Visits, termtext.Escape(link.URL))
	}
	return tw.Flush()
}
