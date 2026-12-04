package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Me returns the signed-in account and user.
func (c *Client) Me(ctx context.Context) (*Me, error) {
	var m Me
	if err := c.do(ctx, request{method: http.MethodGet, path: "/me"}, &m); err != nil {
		return nil, err
	}
	// login saves a key only after this succeeds, so an empty or
	// unexpected body must not count as a valid identity.
	if m.Account.ID == "" || m.User.Email == "" {
		return nil, errors.New("the server's answer to /v1/me did not identify an account; is this a Bruny address?")
	}
	return &m, nil
}

// DeviceCode starts a CLI sign-in and returns the six-digit code.
func (c *Client) DeviceCode(ctx context.Context) (*DeviceCode, error) {
	var d DeviceCode
	if err := c.do(ctx, request{method: http.MethodPost, path: "/device/codes", body: struct{}{}}, &d); err != nil {
		return nil, err
	}
	if len(d.Code) != 6 || strings.Trim(d.Code, "0123456789") != "" {
		return nil, &Error{Code: "invalid_response", Message: "the server did not return a six-digit sign-in code"}
	}
	return &d, nil
}

type page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// maxPages stops a server that keeps returning cursors from looping forever.
const maxPages = 100

// ListVMs returns every machine, newest first, following next_cursor.
func (c *Client) ListVMs(ctx context.Context) ([]VM, error) {
	var all []VM
	cursor := ""
	seen := map[string]bool{}
	for i := 0; i < maxPages; i++ {
		q := url.Values{"limit": {"200"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var p page[VM]
		if err := c.do(ctx, request{method: http.MethodGet, path: "/vms", query: q}, &p); err != nil {
			return nil, err
		}
		if p.Items == nil {
			return nil, &Error{Code: "invalid_response", Message: "the machine list must contain an items array"}
		}
		all = append(all, p.Items...)
		if p.NextCursor == nil || *p.NextCursor == "" {
			return all, nil
		}
		// A repeated cursor means the list is incomplete; resolving a
		// machine name against a partial list could pick the wrong one.
		if seen[*p.NextCursor] {
			return nil, errors.New("the server repeated a page of the machine list; try again")
		}
		seen[*p.NextCursor] = true
		cursor = *p.NextCursor
	}
	return all, errors.New("the machine list did not end after 100 pages")
}

// GetVM returns one machine by full id.
func (c *Client) GetVM(ctx context.Context, id string) (*VM, error) {
	var v VM
	return &v, c.do(ctx, request{method: http.MethodGet, path: "/vms/" + url.PathEscape(id)}, &v)
}

// CreateVM creates a machine. idemKey makes retries of the same request safe.
func (c *Client) CreateVM(ctx context.Context, req CreateVMRequest, idemKey string) (*VMResult, error) {
	return c.mutateVM(ctx, request{method: http.MethodPost, path: "/vms", body: req,
		headers: map[string]string{"Idempotency-Key": idemKey}})
}

// VMAction is an action sent to POST /v1/vms/{id}/actions.
type VMAction string

const (
	ActionStop  VMAction = "stop"
	ActionStart VMAction = "start"
)

// Action stops or starts a machine.
func (c *Client) Action(ctx context.Context, id string, action VMAction) (*VMResult, error) {
	return c.mutateVM(ctx, request{method: http.MethodPost, path: "/vms/" + url.PathEscape(id) + "/actions",
		body: map[string]VMAction{"action": action}})
}

// Wake starts a paused machine for a connection (POST /vms/{id}/wake). It
// fails with 409 auto_wake_off when auto-wake is off for the machine. A
// running machine gives a result without an operation.
func (c *Client) Wake(ctx context.Context, id string) (*VMResult, error) {
	return c.mutateVM(ctx, request{method: http.MethodPost, path: "/vms/" + url.PathEscape(id) + "/wake", body: struct{}{}})
}

// DeleteVM deletes a machine. The result may be empty (204).
func (c *Client) DeleteVM(ctx context.Context, id string) (*VMResult, error) {
	return c.mutateVM(ctx, request{method: http.MethodDelete, path: "/vms/" + url.PathEscape(id)})
}

func (c *Client) mutateVM(ctx context.Context, req request) (*VMResult, error) {
	var r VMResult
	var status int
	req.responseStatus = &status
	err := c.do(ctx, req, &r)
	if err == nil && status == http.StatusAccepted && (r.Operation == nil || strings.TrimSpace(r.Operation.ID) == "") {
		err = &Error{Status: status, Code: "invalid_response", Message: "the server accepted the machine change without an operation ID. Completion could not be confirmed"}
	}
	return &r, err
}

// PatchVM changes name, locked, idle_pause_minutes or auto_wake. Use a
// map so that an explicit null ("use the account default") can be sent.
func (c *Client) PatchVM(ctx context.Context, id string, fields map[string]any) (*VM, error) {
	var v VM
	return &v, c.do(ctx, request{method: http.MethodPatch, path: "/vms/" + url.PathEscape(id), body: fields}, &v)
}

// Settings returns the account defaults.
func (c *Client) Settings(ctx context.Context) (*Settings, error) {
	var s Settings
	return &s, c.do(ctx, request{method: http.MethodGet, path: "/settings"}, &s)
}

// Regions, Plans and Images return the public catalogue.
func (c *Client) Regions(ctx context.Context) ([]Region, error) {
	var p page[Region]
	return p.Items, c.do(ctx, request{method: http.MethodGet, path: "/regions"}, &p)
}

func (c *Client) Plans(ctx context.Context) ([]Plan, error) {
	var p page[Plan]
	return p.Items, c.do(ctx, request{method: http.MethodGet, path: "/plans"}, &p)
}

func (c *Client) Images(ctx context.Context) ([]Image, error) {
	var p page[Image]
	return p.Items, c.do(ctx, request{method: http.MethodGet, path: "/images"}, &p)
}

// GetOperation long-polls an operation for up to wait seconds (0 = no wait,
// at most 30).
func (c *Client) GetOperation(ctx context.Context, id string, wait int) (*Operation, error) {
	wait = min(max(wait, 0), 30)
	var q url.Values
	if wait > 0 {
		q = url.Values{"wait": {strconv.Itoa(wait)}}
	}
	var o Operation
	if err := c.do(ctx, request{method: http.MethodGet, path: "/operations/" + url.PathEscape(id), query: q,
		timeout: time.Duration(wait+30) * time.Second}, &o); err != nil {
		return nil, err
	}
	if o.ID != id || (strings.TrimSpace(o.Status) == "" && !o.Failed()) {
		return nil, &Error{Code: "invalid_response", Message: "the server did not return the status of the requested operation"}
	}
	return &o, nil
}

// Waiter controls WaitOperation.
type Waiter struct {
	// Wait is the long-poll length in seconds (default 20).
	Wait int
	// MinInterval is the shortest gap between polls (default 1.5 s), so a
	// server that answers at once is not hammered.
	MinInterval time.Duration
	// Timeout bounds the whole wait (default 10 minutes).
	Timeout time.Duration
	// Tick is called after each poll with the elapsed time.
	Tick func(elapsed time.Duration)
}

// ErrWaitTimeout is returned when an operation has not finished in time.
var ErrWaitTimeout = errors.New("the operation is still running")

// WaitOperation polls until op finishes. It returns the final operation, and
// an error if the operation failed.
func (c *Client) WaitOperation(ctx context.Context, op *Operation, w Waiter) (*Operation, error) {
	if op == nil {
		return op, nil
	}
	if op.Pending() && strings.TrimSpace(op.ID) == "" {
		return op, &Error{Code: "invalid_response", Message: "the server did not identify the pending operation"}
	}
	if w.Wait == 0 {
		w.Wait = 20
	}
	if w.MinInterval == 0 {
		w.MinInterval = 1500 * time.Millisecond
	}
	if w.Timeout == 0 {
		w.Timeout = 10 * time.Minute
	}
	start := time.Now()
	// One deadline bounds polls, retries and the gaps between them.
	wctx, cancel := context.WithTimeout(ctx, w.Timeout)
	defer cancel()
	timedOut := func() bool { return ctx.Err() == nil && wctx.Err() != nil }
	cur := op
	for cur.Pending() {
		t0 := time.Now()
		next, err := c.GetOperation(wctx, cur.ID, min(w.Wait, max(1, int(time.Until(start.Add(w.Timeout)).Seconds()))))
		if err != nil {
			if timedOut() {
				return cur, ErrWaitTimeout
			}
			return cur, err
		}
		cur = next
		if w.Tick != nil {
			w.Tick(time.Since(start))
		}
		if !cur.Pending() {
			break
		}
		if d := w.MinInterval - time.Since(t0); d > 0 {
			select {
			case <-wctx.Done():
			case <-time.After(d):
			}
		}
		if wctx.Err() != nil {
			if timedOut() {
				return cur, ErrWaitTimeout
			}
			return cur, ctx.Err()
		}
	}
	if cur.Failed() {
		msg := cur.ErrorMessage()
		if msg == "" {
			msg = fmt.Sprintf("the operation ended with status %q", cur.Status)
		}
		return cur, &Error{Code: "operation_failed", Message: msg}
	}
	return cur, nil
}
