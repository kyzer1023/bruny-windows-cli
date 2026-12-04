package fakebruny

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	fakeUserID    = "bbbbbbbb-0000-4000-8000-000000000002"
	fakeUserEmail = "jane@example.com"
)

type machineTemplate struct {
	Plan   string `json:"plan"`
	Region string `json:"region"`
	Image  string `json:"image"`
}

func (v *vm) template() machineTemplate {
	return machineTemplate{Plan: v.Plan, Region: v.Region, Image: v.Image}
}

type snapshot struct {
	machineTemplate
	ID               string     `json:"id"`
	AccountID        string     `json:"account_id"`
	SourceVMID       string     `json:"source_vm_id"`
	SourceVMName     string     `json:"source_vm_name"`
	ParentSnapshotID string     `json:"parent_snapshot_id,omitempty"`
	CreatedBy        string     `json:"created_by"`
	CreatedByEmail   string     `json:"created_by_email"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	Visibility       string     `json:"visibility"`
	Kind             string     `json:"kind"`
	Status           string     `json:"status"`
	Instant          bool       `json:"instant"`
	DiskBytes        int64      `json:"disk_bytes"`
	StateBytes       int64      `json:"state_bytes"`
	PauseMS          int        `json:"pause_ms"`
	CreatedAt        time.Time  `json:"created_at"`
	ReadyAt          *time.Time `json:"ready_at"`
	ExpiresAt        *time.Time `json:"expires_at"`
	Error            string     `json:"error,omitempty"`
}

func (s *Server) withSnapshots(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.SnapshotsOff {
			writeErr(w, 403, "snapshots_off", "Snapshots are not available for this account.")
			return
		}
		h(w, r)
	}
}

func (s *Server) newSnapshot(v *vm, name, description, visibility, kind string) *snapshot {
	snap := &snapshot{
		machineTemplate: v.template(), ID: s.nextID(), AccountID: accountID,
		SourceVMID: v.ID, SourceVMName: v.Name, ParentSnapshotID: v.ParentSnapshotID,
		CreatedBy: fakeUserID, CreatedByEmail: fakeUserEmail, Name: name, Description: description,
		Visibility: visibility, Kind: kind, Status: "creating", CreatedAt: time.Now().UTC(),
	}
	s.snapshots[snap.ID] = snap
	s.snapshotOrder = append(s.snapshotOrder, snap.ID)
	return snap
}

func (snap *snapshot) finish(instant bool) {
	now := time.Now().UTC()
	snap.Status, snap.ReadyAt, snap.Instant = "ready", &now, instant
	snap.DiskBytes = 64 << 20
	if instant {
		snap.StateBytes = 16 << 20
	}
}

func (snap *snapshot) owned() bool { return snap.CreatedBy == fakeUserID }

func (snap *snapshot) expired(now time.Time) bool {
	return snap.ExpiresAt != nil && !now.Before(*snap.ExpiresAt)
}

// AddOrgSnapshot seeds a ready snapshot shared by another organization member.
// The given source machine ID must exist.
func (s *Server) AddOrgSnapshot(name, vmID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.vms[vmID]
	if v == nil {
		return ""
	}
	snap := s.newSnapshot(v, name, "", "organization", "manual")
	snap.CreatedBy = "bbbbbbbb-0000-4000-8000-000000000003"
	snap.CreatedByEmail = "alex@example.com"
	snap.finish(false)
	return snap.ID
}

func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	if scope == "" {
		scope = "mine"
	}
	switch scope {
	case "mine", "org", "organization", "all":
	default:
		writeErr(w, 400, "invalid_scope", "Choose a snapshot scope of mine, org or all.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vmID := q.Get("vm")
	now := time.Now()
	items := []*snapshot{}
	for i := len(s.snapshotOrder) - 1; i >= 0; i-- {
		snap := s.snapshots[s.snapshotOrder[i]]
		if snap == nil || snap.expired(now) || (vmID != "" && snap.SourceVMID != vmID) {
			continue
		}
		shared := snap.Visibility == "organization"
		switch scope {
		case "mine":
			if !snap.owned() {
				continue
			}
		case "org", "organization":
			if snap.owned() || !shared {
				continue
			}
		case "all":
			if !snap.owned() && !shared && q.Get("everything") != "true" {
				continue
			}
		}
		items = append(items, snap)
	}
	start, end, next, ok := s.page(w, r, len(items))
	if ok {
		writeJSON(w, 200, map[string]any{"items": items[start:end], "next_cursor": next})
	}
}

func (s *Server) availableSnapshot(w http.ResponseWriter, id string) *snapshot {
	snap := s.snapshots[id]
	if snap == nil || snap.expired(time.Now()) || (!snap.owned() && snap.Visibility != "organization") {
		writeErr(w, 404, "not_found", "Snapshot not found.")
		return nil
	}
	return snap
}

func (s *Server) readySnapshot(w http.ResponseWriter, id string) *snapshot {
	snap := s.availableSnapshot(w, id)
	if snap != nil && snap.Status != "ready" {
		writeErr(w, 409, "snapshot_not_ready", "That snapshot is not ready.")
		return nil
	}
	return snap
}

func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap := s.availableSnapshot(w, r.PathValue("id")); snap != nil {
		writeJSON(w, 200, snap)
	}
}

type snapshotFields struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Visibility  *string `json:"visibility"`
}

func (f snapshotFields) apply(w http.ResponseWriter, snap *snapshot) bool {
	if f.Name != nil {
		name := strings.TrimSpace(*f.Name)
		if name == "" || utf8.RuneCountInString(name) > 80 {
			writeErr(w, 400, "invalid_name", "A snapshot name must be 1 to 80 characters.")
			return false
		}
		snap.Name = name
	}
	if f.Description != nil {
		if utf8.RuneCountInString(*f.Description) > 500 {
			writeErr(w, 400, "invalid_description", "A snapshot description can be at most 500 characters.")
			return false
		}
		snap.Description = *f.Description
	}
	if f.Visibility != nil {
		switch *f.Visibility {
		case "private", "organization":
			snap.Visibility = *f.Visibility
		default:
			writeErr(w, 400, "invalid_visibility", "Snapshot visibility must be private or organization.")
			return false
		}
	}
	return true
}

func (s *Server) createSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		snapshotFields
		Pause bool `json:"pause"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	fields := snapshot{Visibility: "private"}
	if !req.snapshotFields.apply(w, &fields) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.vms[r.PathValue("id")]
	if v == nil {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	if v.Status != "running" || v.DesiredState != "running" {
		writeErr(w, 409, "not_running", "Only a running machine can be snapshotted. Resume it first.")
		return
	}
	if fields.Name == "" {
		fields.Name = v.Name + " snapshot"
	}
	snap := s.newSnapshot(v, fields.Name, fields.Description, fields.Visibility, "manual")
	if req.Pause {
		v.Status = "stopped"
		snap.PauseMS = int(s.OpDuration.Milliseconds())
	}
	resume := func() {
		if req.Pause && v.Status == "stopped" && v.DesiredState == "running" {
			v.Status = "running"
		}
	}
	o := s.newOp("snapshot", func() {
		snap.finish(true)
		resume()
	})
	o.onFailure = func(message string) {
		snap.Status, snap.Error = "failed", message
		resume()
	}
	writeJSON(w, 201, map[string]any{"snapshot": snap, "operation": o.view()})
}

func (s *Server) patchSnapshot(w http.ResponseWriter, r *http.Request) {
	var req snapshotFields
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.availableSnapshot(w, r.PathValue("id"))
	if snap == nil {
		return
	}
	if !snap.owned() {
		writeErr(w, 403, "forbidden", "Only the snapshot's owner can change it.")
		return
	}
	updated := *snap
	if req.apply(w, &updated) {
		*snap = updated
		writeJSON(w, 200, snap)
	}
}

func (s *Server) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.availableSnapshot(w, r.PathValue("id"))
	if snap == nil {
		return
	}
	if !snap.owned() {
		writeErr(w, 403, "forbidden", "Only the snapshot's owner can delete it.")
		return
	}
	delete(s.snapshots, snap.ID)
	w.WriteHeader(204)
}
