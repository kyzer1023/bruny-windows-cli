package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestRestoreRequestAndUndoSnapshot(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/v1/vms/target%2Fid/restore" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
		}
		var req struct {
			SnapshotID string `json:"snapshot_id"`
			Undo       *bool  `json:"undo"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SnapshotID != "source" || req.Undo == nil {
			t.Errorf("request body = %+v, decode error = %v", req, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if *req.Undo {
			fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":{"id":"undo-id","name":"before-restore","status":"creating"}}`)
			return
		}
		fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":null}`)
	}))
	defer server.Close()
	c := api.New(server.URL, key, "bruny-cli/test")
	for _, undo := range []bool{true, false} {
		res, err := c.RestoreVM(t.Context(), "target/id", api.RestoreRequest{SnapshotID: "source", Undo: undo})
		if err != nil {
			t.Fatal(err)
		}
		if res.Operation == nil || res.Operation.ID != "restore-op" {
			t.Fatalf("operation = %+v", res.Operation)
		}
		if undo && (res.UndoSnapshot == nil || res.UndoSnapshot.ID != "undo-id") || !undo && res.UndoSnapshot != nil {
			t.Fatalf("undo = %t, response snapshot = %+v", undo, res.UndoSnapshot)
		}
	}
}

func TestRestoreDoesNotRetryWrite(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"error":{"code":"busy","message":"Try again later."}}`)
	}))
	defer server.Close()
	c := api.New(server.URL, key, "bruny-cli/test")
	_, err := c.RestoreVM(t.Context(), "target", api.RestoreRequest{SnapshotID: "source", Undo: true})
	if attempts.Load() != 1 || !api.IsCode(err, "busy") {
		t.Fatalf("attempts = %d, error = %v", attempts.Load(), err)
	}
}
