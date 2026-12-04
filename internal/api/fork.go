package api

import (
	"context"
	"net/http"
	"net/url"
)

// ForkRequest is the body of either fork endpoint.
type ForkRequest struct {
	AgentLogins bool   `json:"agent_logins"`
	Count       int    `json:"count"`
	Name        string `json:"name,omitempty"`
}

// ForkResult contains the machines the server could reserve and how many were requested.
type ForkResult struct {
	Items []ForkedVM `json:"items"`
	Asked int        `json:"asked"`
}

// ForkedVM pairs each new machine with its own operation.
type ForkedVM struct {
	VM        *VM        `json:"vm"`
	Operation *Operation `json:"operation"`
}

// ForkVM makes new machines from a machine's current state.
func (c *Client) ForkVM(ctx context.Context, id string, req ForkRequest, idemKey string) (*ForkResult, error) {
	return c.fork(ctx, "/vms/"+url.PathEscape(id), req, idemKey)
}

// ForkSnapshot makes new machines from a saved snapshot.
func (c *Client) ForkSnapshot(ctx context.Context, id string, req ForkRequest, idemKey string) (*ForkResult, error) {
	return c.fork(ctx, "/snapshots/"+url.PathEscape(id), req, idemKey)
}

func (c *Client) fork(ctx context.Context, sourcePath string, req ForkRequest, idemKey string) (*ForkResult, error) {
	var r ForkResult
	err := c.do(ctx, request{method: http.MethodPost, path: sourcePath + "/fork", body: req,
		headers: map[string]string{"Idempotency-Key": idemKey}}, &r)
	return &r, err
}
