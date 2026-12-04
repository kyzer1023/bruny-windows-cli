package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Link is a public address for a port on a machine.
type Link struct {
	ID          string     `json:"id"`
	VMID        string     `json:"vm_id"`
	VMName      string     `json:"vm_name"`
	VMStatus    string     `json:"vm_status,omitempty"`
	Port        int        `json:"port"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Public      *bool      `json:"public,omitempty"`
	Visibility  string     `json:"visibility,omitempty"`
	Visits      int64      `json:"visits"`
	LastVisitAt *time.Time `json:"last_visit_at"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
}

// IsPublic reports whether the link can be opened without a token.
func (l Link) IsPublic() bool {
	if l.Public != nil {
		return *l.Public
	}
	return l.Visibility == "public"
}

// LinkList contains the links and the account's link settings.
type LinkList struct {
	Items         []Link `json:"items"`
	Domain        string `json:"domain"`
	CanRename     bool   `json:"can_rename"`
	MaxPerMachine int    `json:"max_per_machine"`
}

// ListLinks follows every page, optionally filtering by machine id.
func (c *Client) ListLinks(ctx context.Context, vmID string) (*LinkList, error) {
	q := make(url.Values)
	if vmID != "" {
		q.Set("vm", vmID)
	}
	all := &LinkList{Items: []Link{}}
	seen := make(map[string]bool)
	for i := 0; i < maxPages; i++ {
		var p struct {
			LinkList
			NextCursor string `json:"next_cursor"`
		}
		if err := c.do(ctx, request{method: http.MethodGet, path: "/links", query: q}, &p); err != nil {
			return nil, err
		}
		if p.Items == nil {
			return nil, &Error{Code: "invalid_response", Message: "the link list must contain an items array"}
		}
		if i == 0 {
			all.Domain, all.CanRename, all.MaxPerMachine = p.Domain, p.CanRename, p.MaxPerMachine
		}
		all.Items = append(all.Items, p.Items...)
		if p.NextCursor == "" {
			return all, nil
		}
		if seen[p.NextCursor] {
			return nil, errors.New("the server repeated a page of the link list; try again")
		}
		seen[p.NextCursor] = true
		q.Set("cursor", p.NextCursor)
	}
	return nil, fmt.Errorf("the link list did not end after %d pages", maxPages)
}

// CreateLink exposes port on the specified machine.
func (c *Client) CreateLink(ctx context.Context, vmID string, port int) (*Link, error) {
	body := struct {
		Port int `json:"port"`
	}{Port: port}
	return c.linkMutation(ctx, request{method: http.MethodPost, path: "/vms/" + url.PathEscape(vmID) + "/links", body: body})
}

// PatchLinkRequest changes the link name or whether it requires a token.
type PatchLinkRequest struct {
	Name   string `json:"name,omitempty"`
	Public *bool  `json:"public,omitempty"`
}

// PatchLink updates the link by id.
func (c *Client) PatchLink(ctx context.Context, id string, fields PatchLinkRequest) (*Link, error) {
	return c.linkMutation(ctx, request{method: http.MethodPatch, path: "/links/" + url.PathEscape(id), body: fields})
}

func (c *Client) linkMutation(ctx context.Context, req request) (*Link, error) {
	var result struct {
		Link
		Wrapped *Link `json:"link"`
	}
	if err := c.do(ctx, req, &result); err != nil {
		return nil, err
	}
	if result.Wrapped != nil {
		return result.Wrapped, nil
	}
	return &result.Link, nil
}

// DeleteLink revokes the link by id.
func (c *Client) DeleteLink(ctx context.Context, id string) error {
	return c.do(ctx, request{method: http.MethodDelete, path: "/links/" + url.PathEscape(id)}, nil)
}
