package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// RestoreRequest names a full snapshot ID and controls whether to save an undo snapshot.
type RestoreRequest struct {
	SnapshotID string `json:"snapshot_id"`
	Undo       bool   `json:"undo"`
}

// RestoreResult contains the asynchronous operation and the optional undo snapshot.
type RestoreResult struct {
	Operation    *Operation `json:"operation"`
	UndoSnapshot *Snapshot  `json:"undo_snapshot"`
	Accepted     bool       `json:"-"` // HTTP 202: completion must be verified by polling
}

// RestoreVM starts restoring a machine by full machine ID.
func (c *Client) RestoreVM(ctx context.Context, id string, req RestoreRequest) (*RestoreResult, error) {
	var r RestoreResult
	var status int
	err := c.do(ctx, request{method: http.MethodPost, path: "/vms/" + url.PathEscape(id) + "/restore", body: req, responseStatus: &status}, &r)
	r.Accepted = status == http.StatusAccepted
	if r.Accepted && err != nil {
		return &r, fmt.Errorf("the server accepted the restore (HTTP 202), but completion could not be confirmed: %w", err)
	}
	return &r, err
}
