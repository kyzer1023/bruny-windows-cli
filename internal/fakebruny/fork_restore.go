package fakebruny

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

var machineName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type forkItem struct {
	VM        *vm            `json:"vm"`
	Operation map[string]any `json:"operation"`
}

func (s *Server) fork(fromSnapshot bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		key, sum, replayed := s.replay(w, r, body)
		if replayed {
			return
		}
		req := struct {
			AgentLogins *bool  `json:"agent_logins"`
			Count       int    `json:"count"`
			Name        string `json:"name"`
		}{Count: 1}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
			return
		}
		if req.Count < 1 || req.Count > 10 {
			writeErr(w, 400, "invalid_count", "Choose a fork count from 1 to 10.")
			return
		}
		if req.Name != "" && !machineName.MatchString(req.Name) {
			writeErr(w, 400, "invalid_name", "Machine names must be 1 to 63 characters and use lowercase letters, digits or internal hyphens.")
			return
		}
		var source machineTemplate
		var parentSnapshotID string
		id := r.PathValue("id")
		if fromSnapshot {
			snap := s.readySnapshot(w, id)
			if snap == nil {
				return
			}
			source, parentSnapshotID = snap.machineTemplate, snap.ID
		} else {
			v := s.vms[id]
			if v == nil {
				writeErr(w, 404, "not_found", "Not found.")
				return
			}
			if v.Status != v.DesiredState || (v.Status != "running" && v.Status != "stopped") {
				writeErr(w, 409, "machine_busy", "Wait until the machine finishes its current operation.")
				return
			}
			source, parentSnapshotID = v.template(), v.ParentSnapshotID
		}
		if s.Trial {
			for _, p := range Plans {
				if p["id"] == source.Plan && p["trial"] != true {
					writeTrialType(w, p)
					return
				}
			}
		}
		names, ok := s.forkNames(w, req.Name, req.Count)
		if !ok {
			return
		}
		if s.ForkCapacity > 0 {
			names = names[:min(s.ForkCapacity, len(names))]
		}
		items := make([]forkItem, 0, len(names))
		for _, name := range names {
			v := s.newVM(name, source.Plan, source.Region, source.Image, "default")
			v.ParentSnapshotID = parentSnapshotID
			o := s.newOp("fork", func() { v.Status = "running" })
			o.onFailure = func(string) { v.Status = "error" }
			items = append(items, forkItem{VM: v, Operation: o.view()})
		}
		s.writeIdempotent(w, key, sum, 201, map[string]any{"items": items, "asked": req.Count})
	}
}

func (s *Server) forkNames(w http.ResponseWriter, base string, count int) ([]string, bool) {
	taken := make(map[string]bool, len(s.vms)+count)
	for _, v := range s.vms {
		taken[v.Name] = true
	}
	names := make([]string, 0, count)
	seq := s.seq
	for i := 1; i <= count; i++ {
		name := base
		if base == "" {
			for {
				seq++
				name = fmt.Sprintf("calm-otter-%d", seq)
				if !taken[name] {
					break
				}
			}
		} else if count > 1 {
			name += "-" + strconv.Itoa(i)
		}
		if len(name) > 63 {
			writeErr(w, 400, "invalid_name", "A forked machine name, including its number, must be at most 63 characters.")
			return nil, false
		}
		if taken[name] {
			writeErr(w, 409, "name_taken", "You already have a machine called "+name+".")
			return nil, false
		}
		taken[name] = true
		names = append(names, name)
	}
	return names, true
}

func (s *Server) restoreVM(w http.ResponseWriter, r *http.Request) {
	req := struct {
		SnapshotID string `json:"snapshot_id"`
		Undo       bool   `json:"undo"`
	}{Undo: true}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	if req.SnapshotID == "" {
		writeErr(w, 400, "snapshot_required", "Choose a snapshot to restore.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.vms[r.PathValue("id")]
	if v == nil {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	snap := s.readySnapshot(w, req.SnapshotID)
	if snap == nil {
		return
	}
	if v.Status != v.DesiredState || (v.Status != "running" && v.Status != "stopped") {
		writeErr(w, 409, "machine_busy", "Wait until the machine finishes its current operation.")
		return
	}
	var undo *snapshot
	if req.Undo && v.Status == "running" {
		undo = s.newSnapshot(v, "Before restoring "+v.Name, "", "private", "auto")
		expiresAt := undo.CreatedAt.Add(7 * 24 * time.Hour)
		undo.ExpiresAt = &expiresAt
		undo.finish(true)
	}
	previousStatus := v.Status
	v.Status = "restoring"
	finish := func() {
		if v.Status == "restoring" {
			v.Status = previousStatus
		}
	}
	o := s.newOp("restore", func() {
		v.ParentSnapshotID = snap.ID
		v.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		finish()
	})
	o.onFailure = func(string) { finish() }
	writeJSON(w, 202, map[string]any{"vm": v, "operation": o.view(), "undo_snapshot": undo})
}
