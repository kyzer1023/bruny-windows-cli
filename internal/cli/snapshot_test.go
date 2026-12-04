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
	"slices"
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
	h.run("snapshot", "share", "before release", "--yes").want(t, ExitOK, "is shared")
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

func TestSnapshotListMachineFilter(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	vmID := h.fb.AddVM("box", "default-4g")
	otherID := h.fb.AddVM("other", "default-4g")
	mine := snapshotJSON(t, h.run("snapshot", "create", "box", "--name", "my backup", "--json"))
	h.run("snapshot", "create", "other", "--name", "other backup").want(t, ExitOK)
	orgID := h.fb.AddOrgSnapshot("team backup", vmID)
	h.fb.AddOrgSnapshot("other team backup", otherID)

	for _, tc := range []struct {
		scope string
		args  []string
		ids   []string
	}{
		{"mine", []string{"--machine", "box"}, []string{mine.ID}},
		{"organization", []string{"--machine", vmID, "--org"}, []string{orgID}},
		{"all", []string{"--all", "--machine", "box"}, []string{orgID, mine.ID}},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			start := len(h.fb.Requests())
			args := append([]string{"snapshot", "list", "--json"}, tc.args...)
			r := h.run(args...)
			r.want(t, ExitOK)
			var list []api.Snapshot
			if err := json.Unmarshal([]byte(r.stdout), &list); err != nil {
				t.Fatalf("snapshot list JSON = %q, err %v", r.stdout, err)
			}
			var ids []string
			for _, snap := range list {
				ids = append(ids, snap.ID)
			}
			if !slices.Equal(ids, tc.ids) {
				t.Fatalf("snapshot IDs = %v, want %v", ids, tc.ids)
			}
			var queries []string
			for _, req := range h.fb.Requests()[start:] {
				if req.Method == http.MethodGet && req.Path == "/v1/snapshots" {
					queries = append(queries, req.Query)
				}
			}
			want := "limit=200&scope=" + tc.scope + "&vm=" + vmID
			if !slices.Equal(queries, []string{want}) {
				t.Fatalf("snapshot queries = %v, want %q", queries, want)
			}
		})
	}
	start := len(h.fb.Requests())
	h.run("snapshot", "list", "--machine", "missing").want(t, ExitError, "missing")
	for _, req := range h.fb.Requests()[start:] {
		if req.Path == "/v1/snapshots" {
			t.Fatalf("unknown machine sent a snapshot list request: %+v", req)
		}
	}
	h.run("snapshot", "list", "-h").want(t, ExitOK, "--machine MACHINE")
}

func TestSnapshotShareConfirmation(t *testing.T) {
	const warning = "bruny: sharing backup lets everyone in the organization fork it, with everything that was on the machine and in its memory; add --yes to confirm\n"
	const shared = "backup is shared: everyone in the organization can fork it.\n"
	const prompt = "Share the snapshot backup?\nEveryone in the organization will be able to fork it. A fork contains\neverything that was on the machine and in its memory: files, logged-in\nbrowser sessions, SSH keys and tokens.\nShare it? [y/N] "
	for _, tc := range []struct {
		name, input, flag string
		tty               bool
		code              int
		stdout, stderr    string
	}{
		{name: "yes", input: "yes\r\n", tty: true, code: ExitOK, stdout: shared, stderr: prompt},
		{name: "y", input: "y\n", tty: true, code: ExitOK, stdout: shared, stderr: prompt},
		{name: "decline", input: "no\n", tty: true, code: ExitError, stderr: prompt + "bruny: not shared\n"},
		{name: "non-tty", input: "yes\n", code: ExitError, stderr: warning},
		{name: "--yes", flag: "--yes", tty: true, code: ExitOK, stdout: shared},
		{name: "-y", flag: "-y", code: ExitOK, stdout: shared},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.signIn()
			h.fb.AddVM("box", "default-4g")
			snap := snapshotJSON(t, h.run("snapshot", "create", "box", "--name", "backup", "--json"))
			h.tty, h.stdin = tc.tty, tc.input
			args := []string{"snapshot", "share", "backup"}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			got := h.run(args...)
			want := result{code: tc.code, stdout: tc.stdout, stderr: tc.stderr}
			if got != want {
				t.Fatalf("share = %+v, want %+v", got, want)
			}
			var patches []string
			for _, req := range h.fb.Requests() {
				if req.Method == http.MethodPatch {
					patches = append(patches, req.Path+" "+req.Body)
				}
			}
			var wantPatches []string
			if tc.code == ExitOK {
				wantPatches = []string{"/v1/snapshots/" + snap.ID + ` {"visibility":"organization"}`}
			}
			if !slices.Equal(patches, wantPatches) {
				t.Fatalf("PATCH requests = %v, want %v", patches, wantPatches)
			}
		})
	}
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

func TestSnapshotCreateWireBody(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		body map[string]any
	}{
		{name: "defaults", body: map[string]any{}},
		{name: "explicit false", args: []string{"--share=false", "--pause=false"}, body: map[string]any{}},
		{name: "named private", args: []string{"--name", "backup"}, body: map[string]any{"name": "backup"}},
		{
			name: "shared and paused",
			args: []string{"--name", "backup", "--description", "before deploy", "--share", "--pause"},
			body: map[string]any{"name": "backup", "description": "before deploy", "visibility": "organization", "pause": true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.signIn()
			vmID := h.fb.AddVM("box", "default-4g")
			args := append([]string{"snapshot", "create", "box"}, tc.args...)
			h.run(args...).want(t, ExitOK, "is ready.")
			got := lastBody(t, h.fb, http.MethodPost, "/v1/vms/"+vmID+"/snapshots")
			if got == nil || !maps.Equal(got, tc.body) {
				t.Fatalf("snapshot create body = %#v, want %#v", got, tc.body)
			}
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
