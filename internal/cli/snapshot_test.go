package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestSnapshotCLI(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.MaxPage = 1
	vmID := h.fb.AddVM("box", "default-4g")
	noSnapshots := h.run("snapshots", "--json")
	noSnapshots.want(t, ExitOK)
	if strings.TrimSpace(noSnapshots.stdout) != "[]" {
		t.Fatalf("empty JSON list = %q", noSnapshots.stdout)
	}
	h.fb.AddOrgSnapshot("team backup", vmID)

	r := h.run("snapshot", "create", "--share", "box", "--name", "before deploy", "--description", "saves the build", "--pause", "--json")
	snap := snapshotJSON(t, r)
	if snap.Name != "before deploy" || snap.Description != "saves the build" || snap.Visibility != "organization" ||
		snap.Status != "ready" || !snap.Instant || snap.SourceVMID != vmID {
		t.Fatalf("created snapshot = %+v", snap)
	}
	path := "/v1/vms/" + vmID + "/snapshots"
	if body := lastBody(t, h.fb, http.MethodPost, path); body["pause"] != true || body["visibility"] != "organization" ||
		body["name"] != "before deploy" || body["description"] != "saves the build" {
		t.Fatalf("create request = %+v", body)
	}
	polled := false
	for _, req := range h.fb.Requests() {
		if strings.HasPrefix(req.Path, "/v1/operations/") && strings.Contains(req.Query, "wait=") {
			polled = true
		}
	}
	if !polled {
		t.Fatal("snapshot create did not wait for the operation")
	}
	requestCount := len(h.fb.Requests())
	pending := snapshotJSON(t, h.run("snapshot", "create", "box", "--name", "later", "--no-wait", "--json"))
	if pending.Status != "creating" {
		t.Fatalf("no-wait snapshot status = %q, want creating", pending.Status)
	}
	for _, req := range h.fb.Requests()[requestCount:] {
		if strings.HasPrefix(req.Path, "/v1/operations/") || strings.HasPrefix(req.Path, "/v1/snapshots/") {
			t.Fatalf("no-wait creation polled %s", req.Path)
		}
	}

	mine := h.run("snapshots")
	mine.want(t, ExitOK, "START", "instant", "before deploy", "later")
	if strings.Contains(mine.stdout, "team backup") {
		t.Fatalf("mine includes organization snapshot:\n%s", mine.stdout)
	}
	org := h.run("snapshot", "ls", "--org")
	org.want(t, ExitOK, "team backup", "boots")
	if strings.Contains(org.stdout, "later") {
		t.Fatalf("org includes private snapshot:\n%s", org.stdout)
	}
	all := h.run("snapshot", "list", "--all", "--json")
	all.want(t, ExitOK)
	var listed []api.Snapshot
	if err := json.Unmarshal([]byte(all.stdout), &listed); err != nil || len(listed) != 3 {
		t.Fatalf("all list = %s, err %v", all.stdout, err)
	}
	h.run("snapshot", "list", "--org", "--all").want(t, ExitUsage, "use either --org or --all", "snapshot list")
	h.run("snapshot", "create", "-h").want(t, ExitOK, "snapshot create MACHINE", "--pause", "--no-wait")
	h.run("snapshot", "bogus").want(t, ExitUsage, "unknown snapshot subcommand")

	shown := snapshotJSON(t, h.run("snapshots", "show", snap.ID, "--json"))
	if shown.ID != snap.ID || shown.Name != snap.Name {
		t.Fatalf("show by ID = %+v, want %s", shown, snap.ID)
	}
	h.run("snapshot", "show", "before deploy").want(t, ExitOK, "Status: ready", "Description: saves the build")
	h.run("snapshot", "rename", "before deploy", "before release").want(t, ExitOK, "before release")
	h.run("snapshot", "unshare", "before release").want(t, ExitOK, "is private")
	if shown := snapshotJSON(t, h.run("snapshot", "show", "before release", "--json")); shown.Visibility != "private" || shown.Name != "before release" {
		t.Fatalf("renamed and unshared snapshot = %+v", shown)
	}
	h.run("snapshot", "share", "before release").want(t, ExitOK, "Shared")
	if shown := snapshotJSON(t, h.run("snapshot", "show", "before release", "--json")); shown.Visibility != "organization" {
		t.Fatalf("shared snapshot = %+v", shown)
	}
	h.run("snapshot", "delete", "before release", "--yes").want(t, ExitOK, "Deleted snapshot before release.")
	h.run("snapshot", "show", snap.ID).want(t, ExitError, "there is no snapshot")

	h.fb.FailNextOp = "Disk could not be saved."
	h.run("snapshot", "create", "box", "--json").want(t, ExitError, "Disk could not be saved.")
	h.fb.SnapshotsOff = true
	h.run("snapshots").want(t, ExitError, "Snapshots are not available for this account.")
	h.run("snapshot", "create", "box").want(t, ExitError, "Snapshots are not available for this account.")
}

func TestSnapshotDeleteConfirmation(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	snap := snapshotJSON(t, h.run("snapshot", "create", "box", "--name", "backup", "--json"))
	h.run("snapshot", "delete", "backup").want(t, ExitError, "add --yes")
	h.tty = true
	h.stdin = "other\r\n"
	h.run("snapshot", "rm", "backup").want(t, ExitError, "Type its name to confirm", "did not match")
	h.stdin = ""
	h.run("snapshot", "delete", "backup").want(t, ExitError, "nothing was deleted")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	var out, errOut bytes.Buffer
	cio := &IO{
		Stdin: snapshotInterruptInput{cancel: cancel, release: release}, Stdout: &out, Stderr: &errOut,
		Getenv: func(k string) string { return h.env[k] }, StdinIsTerminal: func() bool { return true },
		HTTPClient: h.httpClient(),
	}
	code := Main(ctx, []string{"snapshot", "delete", "backup"}, cio)
	if code != ExitInterrupt || !strings.Contains(errOut.String(), "interrupted") {
		t.Fatalf("interrupted delete = %d, stderr %q", code, errOut.String())
	}
	for _, req := range h.fb.Requests() {
		if req.Method == http.MethodDelete {
			t.Fatalf("unconfirmed delete sent %s", req.Path)
		}
	}
	h.stdin = "backup\r\n"
	h.run("snapshot", "rm", snap.ID).want(t, ExitOK, "Deleted snapshot backup.")
	h.run("snapshot", "show", snap.ID).want(t, ExitError, "there is no snapshot")
}

type snapshotInterruptInput struct {
	cancel  context.CancelFunc
	release <-chan struct{}
}

func (r snapshotInterruptInput) Read([]byte) (int, error) {
	r.cancel()
	<-r.release
	return 0, io.EOF
}

func TestSnapshotCreateWireVisibility(t *testing.T) {
	for _, tc := range []struct {
		visibility string
		flags      []string
		pause      bool
	}{
		{visibility: "private"},
		{visibility: "organization", flags: []string{"--share", "--pause"}, pause: true},
	} {
		t.Run(tc.visibility, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/vms", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"items":[{"id":"vm-id","name":"box"}]}`)
			})
			mux.HandleFunc("POST /v1/vms/vm-id/snapshots", func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read snapshot create body: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var got map[string]any
				want := map[string]any{
					"name": "backup", "description": "before deploy",
					"visibility": tc.visibility, "pause": tc.pause,
				}
				if err := json.Unmarshal(body, &got); err != nil || !maps.Equal(got, want) {
					t.Errorf("snapshot create body = %s, want %v (decode error: %v)", body, want, err)
				}
				fmt.Fprint(w, `{"id":"snap-id","name":"backup","status":"ready"}`)
			})
			server := httptest.NewServer(mux)
			defer server.Close()

			var stdout, stderr bytes.Buffer
			vars := map[string]string{"USERPROFILE": t.TempDir(), "BRUNY_URL": server.URL, "BRUNY_API_KEY": testKey}
			cio := &IO{
				Stdout: &stdout, Stderr: &stderr,
				Getenv: func(k string) string { return vars[k] }, HTTPClient: server.Client(),
			}
			args := append([]string{"snapshot", "create", "box", "--name", "backup", "--description", "before deploy"}, tc.flags...)
			code := Main(context.Background(), args, cio)
			result{code, stdout.String(), stderr.String()}.want(t, ExitOK, "Snapshot backup is ready.")
		})
	}
}

func TestSnapshotCreateWaitsWithoutOperation(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	var reads atomic.Int32
	var missingStatus atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vms", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"items":[{"id":"vm-id","name":"box","status":"running","desired_state":"running"}]}`)
	})
	mux.HandleFunc("POST /v1/vms/vm-id/snapshots", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"snap-id","name":"backup","status":"creating"}`)
	})
	mux.HandleFunc("GET /v1/snapshots/snap-id", func(w http.ResponseWriter, r *http.Request) {
		if missingStatus.Load() {
			fmt.Fprint(w, `{"id":"snap-id","name":"backup"}`)
			return
		}
		if reads.Add(1) == 1 {
			fmt.Fprint(w, `{"id":"snap-id","name":"backup","status":"creating"}`)
			return
		}
		fmt.Fprint(w, `{"id":"snap-id","name":"backup","status":"ready","instant":true}`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	h.env["BRUNY_URL"] = server.URL
	snap := snapshotJSON(t, h.run("snapshot", "create", "box", "--no-wait", "--json"))
	if snap.Status != "creating" || reads.Load() != 0 {
		t.Fatalf("no-wait returned status %q after %d reads", snap.Status, reads.Load())
	}
	snap = snapshotJSON(t, h.run("snapshot", "create", "box", "--json"))
	if snap.Status != "ready" || !snap.Instant || reads.Load() != 2 {
		t.Fatalf("wait returned %+v after %d reads", snap, reads.Load())
	}
	missingStatus.Store(true)
	r := h.run("snapshot", "create", "box", "--json")
	r.want(t, ExitError, "unexpected status")
	if r.stdout != "" {
		t.Fatalf("wait printed a snapshot with no status: %s", r.stdout)
	}
}

func snapshotJSON(t *testing.T, r result) api.Snapshot {
	t.Helper()
	r.want(t, ExitOK)
	var snap api.Snapshot
	if err := json.Unmarshal([]byte(r.stdout), &snap); err != nil || snap.ID == "" {
		t.Fatalf("snapshot JSON = %q, err %v", r.stdout, err)
	}
	return snap
}
