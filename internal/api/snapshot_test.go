package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestSnapshotResolutionAcrossPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/v1/snapshots" || q.Get("scope") != "all" || q.Get("limit") != "200" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch q.Get("cursor") {
		case "":
			fmt.Fprint(w, `{"items":[{"id":"ab11","name":"before deploy"},{"id":"cd12","name":"daily"}],"next_cursor":"next +/="}`)
		case "next +/=":
			fmt.Fprint(w, `{"items":[{"id":"ab22","name":"after deploy"},{"id":"cd13","name":"daily"},{"id":"ef11","name":"ab22"},{"id":"ef12","name":"ab1"},{"name":"missing-id"}],"next_cursor":null}`)
		default:
			t.Errorf("unknown cursor: %q", q.Get("cursor"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "test")
	ctx := context.Background()
	for _, tc := range []struct {
		ref, id, code string
		status        int
	}{
		{ref: " after deploy ", id: "ab22"},
		{ref: "AB22", id: "ab22"},
		{ref: "ab22", id: "ab22"},
		{ref: "ab1", id: "ef12"},
		{ref: "ab2", id: "ab22"},
		{ref: "ab", code: "ambiguous_ref", status: http.StatusConflict},
		{ref: "daily", code: "ambiguous_ref", status: http.StatusConflict},
		{ref: "unknown", code: "not_found", status: http.StatusNotFound},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			snap, err := c.ResolveSnapshot(ctx, tc.ref)
			if tc.code == "" {
				if err != nil || snap.ID != tc.id {
					t.Fatalf("ResolveSnapshot(%q) = (%+v, %v), want ID %q", tc.ref, snap, err, tc.id)
				}
				return
			}
			var apiErr *api.Error
			if !errors.As(err, &apiErr) || apiErr.Code != tc.code || apiErr.Status != tc.status {
				t.Fatalf("ResolveSnapshot(%q) = (%+v, %v), want %s with status %d", tc.ref, snap, err, tc.code, tc.status)
			}
		})
	}
	if snap, err := c.ResolveSnapshot(ctx, "missing-id"); err == nil || snap.ID != "" {
		t.Fatalf("ResolveSnapshot returned a match without an ID: (%+v, %v)", snap, err)
	}
}

func TestSnapshotListRepeatedCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scope := r.URL.Query().Get("scope"); scope != "mine" {
			t.Errorf("scope = %q, want mine", scope)
		}
		if vm := r.URL.Query().Get("vm"); vm != "vm-1" {
			t.Errorf("vm = %q, want vm-1", vm)
		}
		fmt.Fprint(w, `{"items":[{"id":"123","name":"backup"}],"next_cursor":"same"}`)
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "test")
	list, err := c.ListSnapshots(context.Background(), "", "vm-1")
	if err == nil || !strings.Contains(err.Error(), "repeated") || len(list) != 0 {
		t.Fatalf("ListSnapshots = (%+v, %v), want repeated cursor error with no partial results", list, err)
	}
}

func TestSnapshotGetAndPatchResponseShapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/snapshots/snap-id" {
			t.Errorf("path = %q, want /v1/snapshots/snap-id", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			fmt.Fprint(w, `{"snapshot":{"id":"snap-id","name":"backup","status":"ready"}}`)
		case http.MethodPatch:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "test")
	ctx := context.Background()
	snap, err := c.GetSnapshot(ctx, "snap-id")
	if err != nil || snap.ID != "snap-id" || snap.Name != "backup" || snap.Status != "ready" {
		t.Fatalf("GetSnapshot = (%+v, %v)", snap, err)
	}
	if _, err := c.PatchSnapshot(ctx, "snap-id", map[string]any{"name": "renamed"}); err != nil {
		t.Fatalf("PatchSnapshot with a 204 response: %v", err)
	}
}
