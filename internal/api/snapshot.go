package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	SnapshotScopeMine = "mine"
	SnapshotScopeOrg  = "org"
	SnapshotScopeAll  = "all"

	SnapshotPrivate      = "private"
	SnapshotOrganization = "organization"
)

// Snapshot is a saved machine state. Status is creating, ready or failed.
type Snapshot struct {
	ID               string     `json:"id"`
	AccountID        string     `json:"account_id,omitempty"`
	Name             string     `json:"name"`
	Description      string     `json:"description,omitempty"`
	Status           string     `json:"status"`
	Visibility       string     `json:"visibility"`
	Kind             string     `json:"kind,omitempty"`
	Plan             string     `json:"plan,omitempty"`
	Region           string     `json:"region,omitempty"`
	Image            string     `json:"image,omitempty"`
	Instant          bool       `json:"instant"`
	SourceVMID       string     `json:"source_vm_id"`
	SourceVMName     string     `json:"source_vm_name"`
	ParentSnapshotID string     `json:"parent_snapshot_id,omitempty"`
	CreatedBy        string     `json:"created_by,omitempty"`
	CreatedByEmail   string     `json:"created_by_email,omitempty"`
	StateBytes       int64      `json:"state_bytes"`
	DiskBytes        int64      `json:"disk_bytes"`
	PauseMS          int64      `json:"pause_ms,omitempty"`
	Error            string     `json:"error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	ReadyAt          *time.Time `json:"ready_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

// CreateSnapshotRequest is the body of POST /v1/vms/{id}/snapshots.
type CreateSnapshotRequest struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Visibility  string `json:"visibility,omitempty"`
	Pause       bool   `json:"pause"`
}

// SnapshotResult holds the new snapshot and its operation, when returned.
type SnapshotResult struct {
	Snapshot  *Snapshot  `json:"snapshot,omitempty"`
	Operation *Operation `json:"operation,omitempty"`
}

// Snapshot responses can carry the snapshot directly or inside an envelope.
type snapshotResponse struct {
	Snapshot
	Result    *Snapshot  `json:"snapshot"`
	Operation *Operation `json:"operation"`
}

func (r *snapshotResponse) snapshot() *Snapshot {
	if r.Result != nil {
		return r.Result
	}
	if r.ID != "" {
		return &r.Snapshot
	}
	return nil
}

// ListSnapshots returns all pages of snapshots in the requested scope.
// An empty scope defaults to mine.
func (c *Client) ListSnapshots(ctx context.Context, scope string) ([]Snapshot, error) {
	return c.listSnapshots(ctx, scope, "")
}

// ListSnapshotsForVM returns all snapshots of a machine accessible to the caller.
func (c *Client) ListSnapshotsForVM(ctx context.Context, vmID string) ([]Snapshot, error) {
	return c.listSnapshots(ctx, SnapshotScopeAll, vmID)
}

func (c *Client) listSnapshots(ctx context.Context, scope, vmID string) ([]Snapshot, error) {
	if scope == "" {
		scope = SnapshotScopeMine
	}
	q := url.Values{"limit": {"200"}, "scope": {scope}}
	if vmID != "" {
		q.Set("vm", vmID)
	}
	var all []Snapshot
	seen := map[string]bool{}
	for i := 0; i < maxPages; i++ {
		var p page[Snapshot]
		if err := c.do(ctx, request{method: http.MethodGet, path: "/snapshots", query: q}, &p); err != nil {
			return nil, err
		}
		if p.Items == nil {
			return nil, &Error{Code: "invalid_response", Message: "the snapshot list must contain an items array"}
		}
		all = append(all, p.Items...)
		if p.NextCursor == nil || *p.NextCursor == "" {
			return all, nil
		}
		if seen[*p.NextCursor] {
			return nil, errors.New("the server repeated a page of the snapshot list; try again")
		}
		seen[*p.NextCursor] = true
		q.Set("cursor", *p.NextCursor)
	}
	return nil, fmt.Errorf("the snapshot list did not end after %d pages", maxPages)
}

// GetSnapshot returns a snapshot by full ID.
func (c *Client) GetSnapshot(ctx context.Context, id string) (Snapshot, error) {
	var r snapshotResponse
	if err := c.do(ctx, request{method: http.MethodGet, path: "/snapshots/" + url.PathEscape(id)}, &r); err != nil {
		return Snapshot{}, err
	}
	if snap := r.snapshot(); snap != nil && snap.ID != "" {
		return *snap, nil
	}
	return Snapshot{}, errors.New("the server did not return the snapshot")
}

// CreateSnapshot saves a machine by full machine ID.
func (c *Client) CreateSnapshot(ctx context.Context, vmID string, req CreateSnapshotRequest) (*SnapshotResult, error) {
	var r snapshotResponse
	if err := c.do(ctx, request{method: http.MethodPost, path: "/vms/" + url.PathEscape(vmID) + "/snapshots", body: req}, &r); err != nil {
		return nil, err
	}
	return &SnapshotResult{Snapshot: r.snapshot(), Operation: r.Operation}, nil
}

// PatchSnapshot changes a snapshot's name or visibility.
func (c *Client) PatchSnapshot(ctx context.Context, id string, fields map[string]any) (Snapshot, error) {
	var r snapshotResponse
	if err := c.do(ctx, request{method: http.MethodPatch, path: "/snapshots/" + url.PathEscape(id), body: fields}, &r); err != nil {
		return Snapshot{}, err
	}
	if snap := r.snapshot(); snap != nil {
		return *snap, nil
	}
	return Snapshot{}, nil
}

// DeleteSnapshot removes a snapshot by full ID.
func (c *Client) DeleteSnapshot(ctx context.Context, id string) error {
	return c.do(ctx, request{method: http.MethodDelete, path: "/snapshots/" + url.PathEscape(id)}, nil)
}

// ResolveSnapshot finds a snapshot by exact ID, exact name or unique ID prefix
// among all snapshots visible to the caller.
func (c *Client) ResolveSnapshot(ctx context.Context, ref string) (Snapshot, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Snapshot{}, &Error{Status: http.StatusNotFound, Code: "not_found", Message: "name the snapshot"}
	}
	snapshots, err := c.ListSnapshots(ctx, SnapshotScopeAll)
	if err != nil {
		return Snapshot{}, err
	}
	lowerRef := strings.ToLower(ref)
	var names, prefixes []Snapshot
	for _, s := range snapshots {
		id := strings.ToLower(s.ID)
		if id == lowerRef {
			return s, nil
		}
		if s.Name == ref {
			names = append(names, s)
		}
		if strings.HasPrefix(id, lowerRef) {
			prefixes = append(prefixes, s)
		}
	}
	matches := names
	if len(names) == 0 {
		matches = prefixes
	}
	switch len(matches) {
	case 0:
		return Snapshot{}, &Error{Status: http.StatusNotFound, Code: "not_found",
			Message: fmt.Sprintf("there is no snapshot called %q. \"bruny snapshots --all\" shows them", ref)}
	case 1:
		if matches[0].ID == "" {
			return Snapshot{}, fmt.Errorf("the server did not return an id for snapshot %q", ref)
		}
		return matches[0], nil
	default:
		choices := make([]string, len(matches))
		for i, s := range matches {
			choices[i] = fmt.Sprintf("%s (%s)", s.Name, s.ID)
		}
		sort.Strings(choices)
		return Snapshot{}, &Error{Status: http.StatusConflict, Code: "ambiguous_ref",
			Message: fmt.Sprintf("%q matches more than one snapshot (%s); use its full id", ref, strings.Join(choices, ", "))}
	}
}
