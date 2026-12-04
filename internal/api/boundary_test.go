package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestResourceListsRequireItemsArray(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		secondPage bool
		wantError  bool
	}{
		{name: "empty", body: `{"items":[]}`},
		{name: "missing", body: `{}`, wantError: true},
		{name: "null on second page", body: `{"items":null}`, secondPage: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.secondPage && r.URL.Query().Get("cursor") == "" {
					fmt.Fprint(w, `{"items":[{"id":"first"}],"next_cursor":"next"}`)
					return
				}
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			c := api.New(s.URL, "test-key", "")
			check := func(resource string, count int, err error) {
				t.Helper()
				if count != 0 || (tc.wantError && !api.IsCode(err, "invalid_response")) || (!tc.wantError && err != nil) {
					t.Errorf("%s returned %d items, error %v (want invalid_response: %v)", resource, count, err, tc.wantError)
				}
			}
			vms, err := c.ListVMs(t.Context())
			check("machines", len(vms), err)
			snapshots, err := c.ListSnapshots(t.Context(), "", "")
			check("snapshots", len(snapshots), err)
			links, err := c.ListLinks(t.Context(), "")
			if err == nil && links == nil {
				t.Fatal("link list is missing")
			}
			if links == nil {
				check("links", 0, err)
			} else {
				check("links", len(links.Items), err)
			}
		})
	}
}

func TestRejectsMalformedAPIBaseBeforeRequest(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"account":{"id":"account-1"},"user":{"email":"user@example.com"}}`)
	}))
	defer s.Close()

	c := api.New(s.URL+"?locale=en", "test-key", "")
	if _, err := c.Me(t.Context()); !api.IsCode(err, "invalid_url") {
		t.Fatalf("Me error = %v, want invalid_url", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("server received %d requests", got)
	}
}

func TestWaitOperationRejectsUnidentifiedPollResponse(t *testing.T) {
	for _, body := range []string{`null`, `{"id":"op-1"}`, `{"id":"op-2","status":"succeeded"}`} {
		t.Run(body, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/operations/op-1" {
					t.Errorf("unexpected poll path %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer s.Close()

			c := api.New(s.URL, "", "")
			_, err := c.WaitOperation(t.Context(), &api.Operation{ID: "op-1", Status: "running"}, api.Waiter{MinInterval: time.Second, Timeout: 500 * time.Millisecond})
			if !api.IsCode(err, "invalid_response") {
				t.Fatalf("WaitOperation error = %v, want invalid_response", err)
			}
		})
	}
}

func TestAcceptedMachineChangeRequiresOperation(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"vm":{"id":"vm-1"},"operation":null}`)
	}))
	defer s.Close()
	c := api.New(s.URL, "", "")
	for _, tc := range []struct {
		name string
		run  func(context.Context) (*api.VMResult, error)
	}{
		{"create", func(ctx context.Context) (*api.VMResult, error) { return c.CreateVM(ctx, api.CreateVMRequest{}, "key") }},
		{"stop", func(ctx context.Context) (*api.VMResult, error) { return c.Action(ctx, "vm-1", api.ActionStop) }},
		{"wake", func(ctx context.Context) (*api.VMResult, error) { return c.Wake(ctx, "vm-1") }},
		{"delete", func(ctx context.Context) (*api.VMResult, error) { return c.DeleteVM(ctx, "vm-1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.run(t.Context()); !api.IsCode(err, "invalid_response") {
				t.Fatalf("%s error = %v, want invalid_response", tc.name, err)
			}
		})
	}
}
