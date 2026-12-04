package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

const restoreSnapshotList = `{"items":[{"id":"snap-uuid","name":"baseline","source_vm_id":"vm-box","status":"ready"}]}`

func TestRestoreUndoSnapshotCanBeRestored(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.run("snapshot", "create", "box", "--name", "before").want(t, ExitOK)
	r := h.run("restore", "box", "--yes", "--json")
	r.want(t, ExitOK)
	var res api.RestoreResult
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil {
		t.Fatal(err)
	}
	if res.UndoSnapshot == nil || res.UndoSnapshot.ID == "" || res.UndoSnapshot.ExpiresAt == nil {
		t.Fatalf("missing undo snapshot or expiration: %s", r.stdout)
	}
	h.run("restore", "box", res.UndoSnapshot.ID, "--no-undo", "-y", "--json").want(t, ExitOK, `"undo_snapshot": null`)
}

func restoreFixture(t *testing.T, scope, snapshots string, restore func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms":
			fmt.Fprint(w, `{"items":[{"id":"vm-box","name":"box","status":"running"}]}`)
		case "GET /v1/snapshots":
			if got := r.URL.Query().Get("scope"); got != scope {
				t.Errorf("snapshot scope = %q, want %q", got, scope)
			}
			fmt.Fprint(w, snapshots)
		case "POST /v1/vms/vm-box/restore", "GET /v1/operations/restore-op":
			if restore != nil {
				restore(w, r)
				return
			}
			fallthrough
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}
}

func checkRestoreRequest(t *testing.T, r *http.Request, snapshot string, undo bool) {
	t.Helper()
	var req api.RestoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SnapshotID != snapshot || req.Undo != undo {
		t.Errorf("restore request = %+v, want snapshot %q, undo %t (error = %v)", req, snapshot, undo, err)
	}
}

func TestRestoreConfirmationAndUndo(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input       string
		terminal    bool
		args        []string
		accept      bool
		confirmHint string
	}{
		{name: "confirmed", input: "box\r\n", terminal: true, accept: true, confirmHint: "kept for 7 days"},
		{name: "wrong name", input: "other\n", terminal: true, confirmHint: "nothing was restored"},
		{name: "EOF", terminal: true, confirmHint: "nothing was restored"},
		{name: "piped confirmation", input: "box\n", confirmHint: "--yes"},
		{name: "yes without terminal", args: []string{"--yes"}, accept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, polls atomic.Int32
			handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					checkRestoreRequest(t, r, "snap-uuid", true)
					fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":{"id":"undo-uuid"}}`)
					return
				}
				polls.Add(1)
				fmt.Fprint(w, `{"id":"restore-op","status":"succeeded"}`)
			})
			args := append([]string{"restore", "box", "baseline"}, tc.args...)
			r := runForkRestore(t, t.Context(), handler, strings.NewReader(tc.input), tc.terminal, args...)
			if tc.accept {
				r.want(t, ExitOK, "Restored box to the snapshot baseline", "bruny restore box undo-uuid")
				if posts.Load() != 1 || polls.Load() != 1 {
					t.Fatalf("restore requests = %d, polls = %d", posts.Load(), polls.Load())
				}
			} else {
				r.want(t, ExitError)
				if posts.Load() != 0 || polls.Load() != 0 || r.stdout != "" {
					t.Fatalf("restore requests = %d, polls = %d, stdout = %q", posts.Load(), polls.Load(), r.stdout)
				}
			}
			if !strings.Contains(r.stderr, tc.confirmHint) || tc.confirmHint == "" && r.stderr != "" {
				t.Fatalf("confirmation stderr = %q, want %q", r.stderr, tc.confirmHint)
			}
		})
	}
}

type restorePromptReader struct {
	io.Reader
	started chan struct{}
}

func (r restorePromptReader) Read(p []byte) (int, error) {
	close(r.started)
	return r.Reader.Read(p)
}

func TestRestoreInterruptWhileConfirming(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	started := make(chan struct{})
	go func() {
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
		}
	}()
	handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, nil)
	r := runForkRestore(t, ctx, handler, restorePromptReader{pr, started}, true, "restore", "box", "baseline")
	r.want(t, ExitInterrupt, "Type its name to confirm", "interrupted")
}

func TestRestoreDefaultsToNewestReadySnapshotFromMachine(t *testing.T) {
	snapshots := `{"items":[
		{"id":"first","name":"first","source_vm_id":"vm-box","status":"ready","created_at":"2026-12-01T12:00:00Z"},
		{"id":"pending","name":"pending","source_vm_id":"vm-box","status":"creating","created_at":"2026-12-04T12:00:00Z"},
		{"id":"outside","name":"outside","source_vm_id":"another-vm","status":"ready","created_at":"2026-12-04T12:00:00Z"},
		{"id":"latest","name":"latest","source_vm_id":"vm-box","status":"ready","created_at":"2026-12-02T12:00:00Z"}
	]}`
	handler := restoreFixture(t, api.SnapshotScopeAll, snapshots, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		checkRestoreRequest(t, r, "latest", false)
		fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":null}`)
	})
	r := runForkRestore(t, t.Context(), handler, nil, false, "restore", "vm-b", "-y", "--no-undo", "--no-wait", "--json")
	r.want(t, ExitOK)
	var res api.RestoreResult
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || res.Operation == nil || res.Operation.Status != "queued" || res.UndoSnapshot != nil {
		t.Fatalf("restore JSON = %s (decode error: %v)", r.stdout, err)
	}
}

func TestRestoreWithNoReadySnapshots(t *testing.T) {
	handler := restoreFixture(t, api.SnapshotScopeAll, `{"items":[]}`, nil)
	r := runForkRestore(t, t.Context(), handler, nil, false, "restore", "box", "--yes")
	r.want(t, ExitError, "box has no ready snapshot", "bruny snapshot create box")
}

func TestRestoreSelectsNewerSharedSnapshot(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	vmID := h.fb.AddVM("box", "default-4g")
	h.run("snapshot", "create", "box", "--name", "older-owned").want(t, ExitOK)
	shared := h.fb.AddOrgSnapshot("newer-shared", vmID)
	h.run("restore", "box", "-y").want(t, ExitOK, "newer-shared")
	if body := lastBody(t, h.fb, http.MethodPost, "/v1/vms/"+vmID+"/restore"); body["snapshot_id"] != shared {
		t.Fatalf("restore body = %v, want shared snapshot %q", body, shared)
	}
}

func TestRestoreAcceptedWithoutOperationID(t *testing.T) {
	for _, body := range []string{`{}`, `{"operation":{}}`, `{"operation":{"id":"  "}}`} {
		handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("unexpected poll %s", r.URL.Path)
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, body)
		})
		for _, opt := range [][]string{nil, {"--json"}} {
			args := append([]string{"restore", "box", "baseline", "--yes"}, opt...)
			r := runForkRestore(t, t.Context(), handler, nil, false, args...)
			r.want(t, ExitError, "without an operation ID")
			if r.stdout != "" {
				t.Fatalf("indeterminate restore printed success: %s", r.stdout)
			}
		}
		runForkRestore(t, t.Context(), handler, nil, false, "restore", "box", "baseline", "--yes", "--no-wait").want(t, ExitOK, "Requested restore")
	}
}

func TestRestoreAcceptedWithMalformedOperation(t *testing.T) {
	handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected poll %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"operation":{"id":7}}`)
	})
	r := runForkRestore(t, t.Context(), handler, nil, false, "restore", "box", "baseline", "--yes", "--json")
	r.want(t, ExitError, "accepted the restore", "completion could not be confirmed")
	if r.stdout != "" {
		t.Fatalf("indeterminate restore printed success: %s", r.stdout)
	}
}

func TestRestoreJSONReportsFinishedOperation(t *testing.T) {
	handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			checkRestoreRequest(t, r, "snap-uuid", true)
			fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":{"id":"undo-uuid"}}`)
			return
		}
		fmt.Fprint(w, `{"id":"restore-op","status":"succeeded"}`)
	})
	r := runForkRestore(t, t.Context(), handler, nil, false, "restore", "box", "snap-u", "--yes", "--json")
	r.want(t, ExitOK)
	var res api.RestoreResult
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || res.Operation == nil || res.Operation.Status != "succeeded" || res.UndoSnapshot == nil || res.UndoSnapshot.ID != "undo-uuid" {
		t.Fatalf("restore JSON = %s (decode error: %v)", r.stdout, err)
	}
}

func TestRestoreReportsOperationFailure(t *testing.T) {
	handler := restoreFixture(t, api.SnapshotScopeAll, restoreSnapshotList, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			fmt.Fprint(w, `{"operation":{"id":"restore-op","status":"queued"},"undo_snapshot":{"id":"undo-uuid"}}`)
			return
		}
		fmt.Fprint(w, `{"id":"restore-op","status":"failed","error":{"message":"Host could not finish restoring."}}`)
	})
	r := runForkRestore(t, t.Context(), handler, nil, false, "restore", "box", "baseline", "--yes")
	r.want(t, ExitError, "Host could not finish restoring.", "bruny restore box undo-uuid")
	if strings.Contains(r.stdout, "Restored box") {
		t.Fatalf("stdout reported a failed restore as successful: %s", r.stdout)
	}
}
