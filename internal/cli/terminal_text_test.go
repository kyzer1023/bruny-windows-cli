package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestTerminalText(t *testing.T) {
	const input = "Café\\backup \"v2\"\n\r\t\x00\x1b[2J\x7f\u0085\u009b2J\u2028\u202e\xff"
	const want = `Café\backup "v2"\n\r\t\x00\x1b[2J\x7f\u0085\u009b2J\u2028\u202e\xff`
	if got := terminalText(input); got != want {
		t.Fatalf("terminal text = %q, want %q", got, want)
	}
}

func TestTerminalErrorFormatting(t *testing.T) {
	remote := &api.Error{Message: "regions\n\x1b[2J unavailable"}
	local := errors.New("try again\nsee bruny help")
	err := fmt.Errorf("reading the catalogue: %w", errors.Join(remote, local))
	want := "reading the catalogue: regions\\n\\x1b[2J unavailable\ntry again\nsee bruny help"
	if got := friendly(err); got != want {
		t.Fatalf("formatted error = %q, want %q", got, want)
	}
}

func TestTerminalMetadata(t *testing.T) {
	const machineName = "box\x07\u009b31m"
	const machineDisplay = `box\a\u009b31m`
	const snapshotName = "before\n\x1b[2J\u009b31m"
	const snapshotDisplay = `before\n\x1b[2J\u009b31m`
	const description = "line one\r\nline two\t\x00\u0085\x1b[H"
	const descriptionDisplay = `line one\r\nline two\t\x00\u0085\x1b[H`
	const linkURL = "https://box.example/link\n\x1b[H"
	const linkDisplay = `https://box.example/link\n\x1b[H`

	snapshot := api.Snapshot{
		ID: "snap-backup", Name: snapshotName, Description: description, SourceVMID: "vm-box",
		SourceVMName: machineName, Status: "ready", Visibility: api.SnapshotOrganization,
	}
	link := api.Link{ID: "link-8080", VMID: "vm-box", VMName: machineName, Name: snapshotName, Port: 8080, URL: linkURL}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload any
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms":
			payload = map[string]any{"items": []api.VM{{ID: "vm-box", Name: machineName, Status: "running", DesiredState: "running"}}}
		case "GET /v1/plans":
			payload = []api.Plan{}
		case "GET /v1/snapshots":
			payload = map[string]any{"items": []api.Snapshot{snapshot}}
		case "GET /v1/snapshots/snap-backup":
			payload = snapshot
		case "PATCH /v1/snapshots/snap-backup":
			w.WriteHeader(http.StatusForbidden)
			payload = map[string]api.Error{"error": {Code: "forbidden", Message: description}}
		case "GET /v1/links":
			payload = api.LinkList{Items: []api.Link{link}}
		case "POST /v1/vms/vm-box/restore":
			checkRestoreRequest(t, r, snapshot.ID, true)
			w.WriteHeader(http.StatusAccepted)
			payload = api.RestoreResult{Operation: &api.Operation{ID: "restore-op", Status: "queued"}}
		case "GET /v1/operations/restore-op":
			payload = api.Operation{ID: "restore-op", Status: "succeeded"}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)

	vars := map[string]string{"BRUNY_CONFIG": filepath.Join(t.TempDir(), "config.json"), "BRUNY_URL": server.URL, "BRUNY_API_KEY": testKey}
	run := func(tty bool, args ...string) result {
		var stdout, stderr bytes.Buffer
		code := Main(t.Context(), args, &IO{
			Stdin: strings.NewReader(machineName + "\r\n"), Stdout: &stdout, Stderr: &stderr,
			StdinIsTerminal: func() bool { return tty }, StderrIsTerminal: func() bool { return tty },
			Getenv: func(k string) string { return vars[k] }, HTTPClient: server.Client(),
			Waiter: &api.Waiter{Wait: 1, MinInterval: time.Millisecond, Timeout: 5 * time.Second},
		})
		return result{code, stdout.String(), stderr.String()}
	}

	t.Run("snapshot list and show", func(t *testing.T) {
		listed := run(false, "snapshot", "list", "--org")
		listed.want(t, ExitOK, snapshotDisplay, machineDisplay)
		if strings.Count(listed.stdout, "\n") != 2 || strings.ContainsAny(listed.stdout, "\r\t\x00\x07\x1b\u0085\u009b") {
			t.Fatalf("snapshot list broke table layout: %q", listed.stdout)
		}
		shown := run(false, "snapshot", "show", snapshot.ID)
		shown.want(t, ExitOK)
		want := "Name: " + snapshotDisplay + "\nID: snap-backup\nMachine: " + machineDisplay +
			"\nStatus: ready\nStart: boots\nVisibility: organization\nDescription: " + descriptionDisplay + "\n"
		if shown.stdout != want {
			t.Fatalf("snapshot details = %q, want %q", shown.stdout, want)
		}
		rawList := run(false, "snapshot", "list", "--org", "--json")
		rawList.want(t, ExitOK)
		var snapshots []api.Snapshot
		if err := json.Unmarshal([]byte(rawList.stdout), &snapshots); err != nil || len(snapshots) != 1 || snapshots[0] != snapshot {
			t.Fatalf("snapshot list JSON = %q (decode error: %v)", rawList.stdout, err)
		}
		rawShow := snapshotJSON(t, run(false, "snapshot", "show", snapshot.ID, "--json"))
		if rawShow != snapshot {
			t.Fatalf("snapshot JSON changed metadata: %+v", rawShow)
		}
	})

	t.Run("restore confirmation and progress", func(t *testing.T) {
		res := run(true, "restore", "vm-box", snapshot.ID)
		res.want(t, ExitOK)
		label := "Restoring " + machineDisplay + " to the snapshot " + snapshotDisplay
		prompt := label + " discards changes made since that snapshot.\n" +
			"An undo snapshot of the running machine is kept for 7 days.\nType its name to confirm: "
		if !strings.HasPrefix(res.stderr, prompt) || !strings.Contains(res.stderr[len(prompt):], "\r| "+label+"…") {
			t.Fatalf("restore prompt or spinner text incorrect: %q", res.stderr)
		}
		if res.stdout != "Restored "+machineDisplay+" to the snapshot "+snapshotDisplay+".\n" ||
			strings.Count(res.stderr, "\n") != 2 || strings.ContainsAny(res.stderr, "\x00\x07\x1b\u0085\u009b") {
			t.Fatalf("restore output contained unescaped metadata: stdout %q, stderr %q", res.stdout, res.stderr)
		}
	})

	t.Run("link and machine text", func(t *testing.T) {
		machines := run(false, "list")
		machines.want(t, ExitOK, machineDisplay)
		links := run(false, "host", "list")
		links.want(t, ExitOK, machineDisplay, linkDisplay)
		if strings.Count(links.stdout, "\n") != 2 || strings.ContainsAny(links.stdout+machines.stdout, "\x07\x1b\u009b") {
			t.Fatalf("machine or link output contained unescaped metadata: %q, %q", machines.stdout, links.stdout)
		}
		address := run(false, "host", "vm-box", "8080")
		address.want(t, ExitOK)
		if address.stdout != linkDisplay+"\n" {
			t.Fatalf("link address = %q", address.stdout)
		}
		raw := run(false, "host", "list", "--json")
		raw.want(t, ExitOK)
		var listed []api.Link
		if err := json.Unmarshal([]byte(raw.stdout), &listed); err != nil || len(listed) != 1 || listed[0] != link {
			t.Fatalf("link JSON = %q (decode error: %v)", raw.stdout, err)
		}
	})

	t.Run("API error", func(t *testing.T) {
		res := run(false, "snapshot", "share", snapshot.ID)
		res.want(t, ExitError)
		if res.stderr != "bruny: "+descriptionDisplay+"\n" {
			t.Fatalf("API diagnostic = %q", res.stderr)
		}
	})
}
