package fakebruny

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type httpResult struct {
	status  int
	headers http.Header
	body    []byte
}

func phase6Server(t *testing.T) *Server {
	t.Helper()
	s := NewHTTP("test-key")
	t.Cleanup(s.Close)
	s.WaitUnit = time.Second
	return s
}

func phase6Request(t *testing.T, s *Server, method, path, body string, key ...string) httpResult {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.URL+"/v1"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-key")
	if len(key) > 0 {
		req.Header.Set("Idempotency-Key", key[0])
	}
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return httpResult{status: res.StatusCode, headers: res.Header, body: data}
}

func phase6JSON[T any](t *testing.T, res httpResult, status int) T {
	t.Helper()
	var out T
	if res.status != status {
		t.Fatalf("status = %d, want %d, body %s", res.status, status, res.body)
	}
	if err := json.Unmarshal(res.body, &out); err != nil {
		t.Fatalf("invalid response JSON %q: %v", res.body, err)
	}
	return out
}

func phase6Error(t *testing.T, res httpResult, status int, code string) {
	t.Helper()
	out := phase6JSON[struct {
		Error struct{ Code string }
	}](t, res, status)
	if out.Error.Code != code {
		t.Fatalf("error code = %q, want %q", out.Error.Code, code)
	}
}

func phase6Wait(t *testing.T, s *Server, id, status string) {
	t.Helper()
	out := phase6JSON[op](t, phase6Request(t, s, "GET", "/operations/"+id+"?wait=30", ""), 200)
	if out.Status != status {
		t.Fatalf("operation %s = %s, want %s", id, out.Status, status)
	}
}

func TestMachineActionsRejectUnsupportedValues(t *testing.T) {
	s := phase6Server(t)
	id := s.AddVM("source", "default-4g")
	path := "/vms/" + id + "/actions"
	for _, action := range []string{"pause", "resume"} {
		res := phase6Request(t, s, http.MethodPost, path, fmt.Sprintf(`{"action":%q}`, action))
		phase6Error(t, res, http.StatusBadRequest, "invalid_action")
	}
	if vm := s.VM(id); vm["status"] != "running" || vm["desired_state"] != "running" {
		t.Fatalf("unsupported actions changed the machine: %v", vm)
	}
}

func TestMachineActionsAcceptReboot(t *testing.T) {
	s := phase6Server(t)
	id := s.AddVM("source", "default-4g")
	path := "/vms/" + id + "/actions"
	res := phase6Request(t, s, http.MethodPost, path, `{"action":"reboot"}`)
	job := phase6JSON[struct{ Operation op }](t, res, http.StatusAccepted)
	if job.Operation.Kind != "reboot" || job.Operation.ID == "" {
		t.Fatalf("expected a reboot operation, got %+v", job.Operation)
	}
	phase6Wait(t, s, job.Operation.ID, "succeeded")
}

func TestLinkLimitsAndAtomicPatch(t *testing.T) {
	s := phase6Server(t)
	s.MaxPage = 1
	vmPath := "/vms/" + s.AddVM("source", "default-4g")
	otherPath := "/vms/" + s.AddVM("other", "default-4g")
	phase6Error(t, phase6Request(t, s, "POST", vmPath+"/links", `{"port":65536}`), 400, "invalid_port")
	first := phase6JSON[linkView](t, phase6Request(t, s, "POST", vmPath+"/links", `{"port":8000}`), 201)
	other := phase6JSON[linkView](t, phase6Request(t, s, "POST", otherPath+"/links", `{"port":8000}`), 201)
	for port := 8001; port < 8010; port++ {
		phase6JSON[linkView](t, phase6Request(t, s, "POST", vmPath+"/links", fmt.Sprintf(`{"port":%d}`, port)), 201)
	}
	phase6Error(t, phase6Request(t, s, "POST", vmPath+"/links", `{"port":8010}`), 409, "link_limit")
	repeat := phase6JSON[linkView](t, phase6Request(t, s, "POST", vmPath+"/links", `{"port":8000}`), 200)
	if repeat.ID != first.ID {
		t.Fatalf("repeated port got a different link: %s, want %s", repeat.ID, first.ID)
	}
	path := "/links/" + first.ID
	phase6Error(t, phase6Request(t, s, "PATCH", path, `{"name":"-bad","public":true}`), 400, "invalid_name")
	phase6Error(t, phase6Request(t, s, "PATCH", path, fmt.Sprintf(`{"name":%q,"public":true}`, other.Name)), 409, "name_taken")
	repeat = phase6JSON[linkView](t, phase6Request(t, s, "POST", vmPath+"/links", `{"port":8000}`), 200)
	if repeat.Public || repeat.URL != first.URL {
		t.Fatalf("rejected patch changed the link: %+v", repeat)
	}
	list := phase6JSON[struct {
		Items  []linkView
		Cursor string `json:"next_cursor"`
	}](t, phase6Request(t, s, "GET", "/links?vm="+other.VMID, ""), 200)
	if len(list.Items) != 1 || list.Items[0].ID != other.ID || list.Cursor != "" {
		t.Fatalf("filter should apply before pagination: %+v", list)
	}
}

type snapshotJob struct {
	Snapshot  snapshot
	Operation op
}

func TestSnapshotScopesAndPatch(t *testing.T) {
	s := phase6Server(t)
	s.MaxPage = 1
	source := s.AddVM("source", "medium-8g")
	org := s.AddOrgSnapshot("same name", source)
	job := phase6JSON[snapshotJob](t, phase6Request(t, s, "POST", "/vms/"+source+"/snapshots",
		`{"name":"same name","description":"saved state","pause":true}`), 201)
	if job.Snapshot.Status != "creating" || job.Snapshot.SourceVMID != source || job.Snapshot.Visibility != "private" {
		t.Fatalf("initial snapshot: %+v", job.Snapshot)
	}
	phase6Wait(t, s, job.Operation.ID, "succeeded")
	if status := s.VM(source)["status"]; status != "running" {
		t.Fatalf("snapshot left VM %s", status)
	}
	path := "/snapshots/" + job.Snapshot.ID
	phase6Error(t, phase6Request(t, s, "PATCH", path, `{"name":"changed","visibility":"public"}`), 400, "invalid_visibility")
	ready := phase6JSON[snapshot](t, phase6Request(t, s, "GET", path, ""), 200)
	if ready.Name != "same name" || ready.Status != "ready" || !ready.Instant || ready.ReadyAt == nil || ready.StateBytes == 0 {
		t.Fatalf("snapshot after its operation and a rejected patch: %+v", ready)
	}
	shared := phase6JSON[snapshot](t, phase6Request(t, s, "PATCH", path, `{"visibility":"organization"}`), 200)
	if shared.Visibility != "organization" {
		t.Fatalf("share failed: %+v", shared)
	}
	type page struct {
		Items  []snapshot
		Cursor string `json:"next_cursor"`
	}
	for _, tc := range []struct{ scope, id, cursor string }{
		{"mine", job.Snapshot.ID, ""}, {"organization", org, ""}, {"all", job.Snapshot.ID, "cur_1"},
	} {
		listed := phase6JSON[page](t, phase6Request(t, s, "GET", "/snapshots?scope="+tc.scope+"&vm="+source, ""), 200)
		if len(listed.Items) != 1 || listed.Items[0].ID != tc.id || listed.Cursor != tc.cursor {
			t.Fatalf("%s scope: %+v", tc.scope, listed)
		}
	}
	phase6Error(t, phase6Request(t, s, "GET", "/snapshots?scope=org", ""), 400, "invalid_scope")
	next := phase6JSON[page](t, phase6Request(t, s, "GET", "/snapshots?scope=all&cursor=cur_1", ""), 200)
	if len(next.Items) != 1 || next.Items[0].ID != org || next.Cursor != "" {
		t.Fatalf("second page: %+v", next)
	}
	phase6Error(t, phase6Request(t, s, "DELETE", "/snapshots/"+org, ""), 403, "forbidden")
	if got := phase6Request(t, s, "DELETE", path, ""); got.status != 204 {
		t.Fatalf("delete status %d: %s", got.status, got.body)
	}
	phase6Error(t, phase6Request(t, s, "GET", path, ""), 404, "not_found")
}

func TestSnapshotFeatureGate(t *testing.T) {
	s := phase6Server(t)
	s.SnapshotsOff = true
	vmPath := "/vms/" + s.AddVM("source", "default-4g")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/snapshots"}, {"GET", "/snapshots/id"}, {"PATCH", "/snapshots/id"}, {"DELETE", "/snapshots/id"},
		{"POST", vmPath + "/snapshots"}, {"POST", vmPath + "/fork"}, {"POST", "/snapshots/id/fork"}, {"POST", vmPath + "/restore"},
	} {
		phase6Error(t, phase6Request(t, s, tc.method, tc.path, `{}`), 403, "snapshots_off")
	}
	phase6Error(t, phase6Request(t, s, "POST", vmPath+"/snapshot", `{}`), 404, "not_found")
}

func TestForkSnapshotIdempotencyAndCapacity(t *testing.T) {
	s := phase6Server(t)
	s.ForkCapacity = 2
	source := s.AddVM("source", "medium-8g")
	snap := s.AddOrgSnapshot("template", source)
	path := "/snapshots/" + snap + "/fork"
	phase6Error(t, phase6Request(t, s, "POST", path, `{"count":11}`), 400, "invalid_count")
	phase6Error(t, phase6Request(t, s, "POST", path, `{"name":"-bad"}`), 400, "invalid_name")
	phase6Error(t, phase6Request(t, s, "POST", path, `{"agent_logins":"true"}`), 400, "invalid_request")
	body := `{"agent_logins":true,"count":3,"name":"clone"}`
	first := phase6Request(t, s, "POST", path, body, "fork-key")
	result := phase6JSON[struct {
		Asked int
		Items []struct {
			VM        vm
			Operation op
		}
	}](t, first, 201)
	if result.Asked != 3 || len(result.Items) != 2 {
		t.Fatalf("expected two of three forks: %s", first.body)
	}
	for i, item := range result.Items {
		if item.VM.Name != fmt.Sprintf("clone-%d", i+1) || item.VM.Plan != "medium-8g" || item.VM.ParentSnapshotID != snap {
			t.Fatalf("fork %d: %+v", i+1, item.VM)
		}
		phase6Wait(t, s, item.Operation.ID, "succeeded")
		if status := s.VM(item.VM.ID)["status"]; status != "running" {
			t.Fatalf("fork %d: status %v", i+1, status)
		}
	}
	replay := phase6Request(t, s, "POST", path, body, "fork-key")
	if replay.status != first.status || !bytes.Equal(first.body, replay.body) || replay.headers.Get("Idempotent-Replayed") != "true" || s.VMCount() != 3 {
		t.Fatalf("fork replay changed state or response: %s", replay.body)
	}
	phase6Error(t, phase6Request(t, s, "POST", path, `{"count":1}`, "fork-key"), 422, "idempotency_key_reused")
	phase6Error(t, phase6Request(t, s, "POST", "/vms/"+source+"/fork", body, "fork-key"), 422, "idempotency_key_reused")
}

func TestRestoreUndoAndFailure(t *testing.T) {
	s := phase6Server(t)
	s.FailNextOp = "fixture restore failure"
	source := s.AddVM("source", "default-4g")
	snap := s.AddOrgSnapshot("template", source)
	path := "/vms/" + source + "/restore"
	type restoreResult struct {
		Operation op
		Undo      *snapshot `json:"undo_snapshot"`
	}
	withUndo := phase6JSON[restoreResult](t, phase6Request(t, s, "POST", path, fmt.Sprintf(`{"snapshot_id":%q,"undo":true}`, snap)), 202)
	if undo := withUndo.Undo; undo == nil || undo.SourceVMID != source || undo.Kind != "auto" || undo.Status != "ready" || undo.ExpiresAt == nil || undo.ExpiresAt.Sub(undo.CreatedAt) != 7*24*time.Hour {
		t.Fatalf("restore undo snapshot: %+v", undo)
	}
	phase6Wait(t, s, withUndo.Operation.ID, "failed")
	if v := s.VM(source); v["status"] != "running" || v["parent_snapshot_id"] != nil {
		t.Fatalf("failed restore changed machine: %v", v)
	}
	noUndo := phase6JSON[restoreResult](t, phase6Request(t, s, "POST", path, fmt.Sprintf(`{"snapshot_id":%q,"undo":false}`, snap)), 202)
	if noUndo.Undo != nil {
		t.Fatalf("restore returned an undo snapshot: %+v", noUndo.Undo)
	}
	phase6Wait(t, s, noUndo.Operation.ID, "succeeded")
	if v := s.VM(source); v["status"] != "running" || v["parent_snapshot_id"] != snap {
		t.Fatalf("restore did not record the selected snapshot: %v", v)
	}
}
