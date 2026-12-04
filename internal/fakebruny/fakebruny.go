// Package fakebruny is an in-process TLS fake of the Bruny REST and
// WebSocket APIs for tests (PLAN §3.1, tier T2). It follows the shapes
// observed live on 2026-12-04 (SPEC §2.4) and can script edge cases:
// injected 409/503 errors with Retry-After, long-polled operations
// (?wait=), Idempotency-Key replay, pagination, trial-plan limits, locked
// machines, and on the WebSockets pings, chunked output, close codes
// 4000–4004, exec without {"exit"}, X-Bruny-Command-Accepted, and
// not_running/auto_wake_off for the wake flow.
package fakebruny

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Request is one logged request.
type Request struct {
	Method         string
	Path           string
	Query          string
	Authorized     bool
	IdempotencyKey string
	UserAgent      string
	Body           string
}

// Fault is an injected failure: the next Count requests matching Method
// and Path (exact path, or prefix when it ends in "*") get Status and an
// error envelope.
type Fault struct {
	Method     string
	Path       string
	Status     int
	Code       string
	Message    string
	RetryAfter string
	Count      int
}

// Server is the fake. Exported fields may be changed before requests are
// made; use the methods for anything after that.
type Server struct {
	*httptest.Server

	// Keys are the accepted API keys.
	Keys map[string]bool
	// Trial makes the account a Trial account (plans with trial=false are
	// refused with 402 trial_type).
	Trial bool
	// SnapshotsOff disables snapshot, fork and restore routes for the account.
	SnapshotsOff bool
	// ForkCapacity caps the machines a fork request can provision. Zero means
	// every requested machine can be provisioned.
	ForkCapacity int
	// HostLinkBaseURL serves hosted links locally in process-based tests.
	// The default produces the normal https://NAME.bruny.link addresses.
	HostLinkBaseURL string
	// OpDuration is how long an operation takes from creation to success.
	OpDuration time.Duration
	// WaitUnit is the length of one "second" in ?wait=N (tests shrink it).
	WaitUnit time.Duration
	// MaxPage caps ?limit= so tests can force pagination.
	MaxPage int
	// FailNextOp makes the next operation fail with this message.
	FailNextOp string
	// WS scripts the WebSocket endpoints (see ws.go).
	WS WSConfig

	mu            sync.Mutex
	seq           int
	vms           map[string]*vm
	order         []string // creation order, oldest first
	ops           map[string]*op
	idem          map[string]idemEntry
	faults        []*Fault
	log           []Request
	settings      settings
	codes         int
	links         map[string]*hostLink
	snapshots     map[string]*snapshot
	snapshotOrder []string // creation order, oldest first

	sessions    []*WSSession
	wsChanged   chan struct{}
	attachStart map[string]time.Time
	scrollback  map[string][]byte
	sshd        *SSHD
}

type vm struct {
	ID               string  `json:"id"`
	AccountID        string  `json:"account_id"`
	Name             string  `json:"name"`
	Region           string  `json:"region"`
	Plan             string  `json:"plan"`
	Image            string  `json:"image"`
	DesiredState     string  `json:"desired_state"`
	Status           string  `json:"status"`
	CreatedAt        string  `json:"created_at"`
	UpdatedAt        string  `json:"updated_at"`
	DeletedAt        *string `json:"deleted_at"`
	Starter          string  `json:"starter"`
	StarterStatus    *string `json:"starter_status"`
	Locked           bool    `json:"locked"`
	Headless         bool    `json:"headless"`
	IdlePauseMinutes *int    `json:"idle_pause_minutes"`
	AutoWake         *bool   `json:"auto_wake"`
	EffIdle          int     `json:"effective_idle_pause_minutes"`
	EffAutoWake      bool    `json:"effective_auto_wake"`
	PausedReason     *string `json:"paused_reason"`
	ParentSnapshotID string  `json:"parent_snapshot_id,omitempty"`
}

type op struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Status    string  `json:"status"`
	Error     *string `json:"error"`
	onFailure func(string)
	done      chan struct{}
}

type idemEntry struct {
	hash   [32]byte
	status int
	body   []byte
}

type settings struct {
	AutoWake         bool  `json:"auto_wake"`
	IdlePauseMinutes int   `json:"idle_pause_minutes"`
	Enabled          bool  `json:"enabled"`
	CanEdit          bool  `json:"can_edit"`
	IdleChoices      []int `json:"idle_choices"`
}

const accountID = "aaaaaaaa-0000-4000-8000-000000000001"

// Plans is the catalogue as observed on 2026-12-04 (subset).
var Plans = []map[string]any{
	{"id": "tiny-headless", "name": "Tiny", "vcpus": 1, "memory_mb": 1024, "disk_gb": 20, "price_cents_hour": nil, "available": false, "headless": true, "trial": true},
	{"id": "tiny-2g", "name": "Tiny", "vcpus": 1, "memory_mb": 2048, "disk_gb": 20, "price_cents_hour": nil, "available": true, "headless": true, "trial": false},
	{"id": "default-4g", "name": "Small", "vcpus": 2, "memory_mb": 4096, "disk_gb": 40, "price_cents_hour": nil, "available": true, "headless": false, "trial": true},
	{"id": "default", "name": "Default", "vcpus": nil, "memory_mb": 6144, "disk_gb": 60, "price_cents_hour": nil, "available": false, "headless": false, "trial": true},
	{"id": "medium-8g", "name": "Medium", "vcpus": 4, "memory_mb": 8192, "disk_gb": 60, "price_cents_hour": nil, "available": true, "headless": false, "trial": true},
	{"id": "large-16", "name": "Large", "vcpus": 8, "memory_mb": 16384, "disk_gb": 60, "price_cents_hour": nil, "available": true, "headless": false, "trial": true},
}

// New starts a TLS fake that accepts the given API keys.
func New(keys ...string) *Server {
	s := newServer(keys)
	s.Server = httptest.NewTLSServer(s.routes())
	return s
}

// NewHTTP starts a plain-http fake on loopback, for a separate process
// (the ConPTY harness) that cannot trust the test TLS certificate. The CLI
// allows API keys over http only to loopback addresses.
func NewHTTP(keys ...string) *Server {
	s := newServer(keys)
	s.Server = httptest.NewServer(s.routes())
	return s
}

func newServer(keys []string) *Server {
	s := &Server{
		Keys:        map[string]bool{},
		OpDuration:  30 * time.Millisecond,
		WaitUnit:    10 * time.Millisecond,
		MaxPage:     200,
		vms:         map[string]*vm{},
		ops:         map[string]*op{},
		idem:        map[string]idemEntry{},
		links:       map[string]*hostLink{},
		snapshots:   map[string]*snapshot{},
		settings:    settings{AutoWake: true, IdlePauseMinutes: 30, Enabled: true, CanEdit: true, IdleChoices: []int{0, 10, 20, 30, 40, 50, 60}},
		WS:          WSConfig{AcceptHeaderCommand: true},
		wsChanged:   make(chan struct{}),
		attachStart: map[string]time.Time{},
		scrollback:  map[string][]byte{},
	}
	for _, k := range keys {
		s.Keys[k] = true
	}
	return s
}

// Inject adds a fault.
func (s *Server) Inject(f Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Count == 0 {
		f.Count = 1
	}
	s.faults = append(s.faults, &f)
}

// Requests returns the request log.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.log...)
}

// AddVM seeds a running machine and returns its id.
func (s *Server) AddVM(name, plan string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.newVM(name, plan, "kul1", "debian-13-desktop", "default")
	v.Status, v.DesiredState = "running", "running"
	return v.ID
}

// AddVMWithID seeds a running machine with a chosen id (for prefix tests).
func (s *Server) AddVMWithID(id, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.newVM(name, "default-4g", "kul1", "debian-13-desktop", "default")
	delete(s.vms, v.ID)
	s.order = s.order[:len(s.order)-1]
	v.ID = id
	v.Status, v.DesiredState = "running", "running"
	s.vms[id] = v
	s.order = append(s.order, id)
}

// VM returns a copy of a machine's JSON object, or nil.
func (s *Server) VM(id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.vms[id]
	if !ok {
		return nil
	}
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// VMCount returns how many machines exist (not deleted).
func (s *Server) VMCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.vms)
}

func (s *Server) nextID() string {
	s.seq++
	return fmt.Sprintf("%08x-%04x-4%03x-8000-%012x", 0x7f000000+s.seq, s.seq, s.seq, s.seq)
}

func (s *Server) newVM(name, plan, region, image, starter string) *vm {
	now := time.Now().UTC().Add(time.Duration(len(s.order)) * time.Second).Format(time.RFC3339Nano)
	v := &vm{ID: s.nextID(), AccountID: accountID, Name: name, Region: region, Plan: plan, Image: image,
		DesiredState: "running", Status: "creating", CreatedAt: now, UpdatedAt: now, Starter: starter,
		EffIdle: s.settings.IdlePauseMinutes, EffAutoWake: s.settings.AutoWake}
	for _, p := range Plans {
		if p["id"] == plan {
			v.Headless, _ = p["headless"].(bool)
		}
	}
	s.vms[v.ID] = v
	s.order = append(s.order, v.ID)
	return v
}

func (s *Server) newOp(kind string, apply func()) *op {
	o := &op{ID: s.nextID(), Kind: kind, Status: "queued", done: make(chan struct{})}
	failMsg := s.FailNextOp
	s.FailNextOp = ""
	s.ops[o.ID] = o
	time.AfterFunc(s.OpDuration, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if failMsg != "" {
			o.Status, o.Error = "failed", &failMsg
			if o.onFailure != nil {
				o.onFailure(failMsg)
			}
		} else {
			o.Status = "succeeded"
			if apply != nil {
				apply()
			}
		}
		close(o.done)
	})
	return o
}

// opView reports a pending op as "running" once it has been looked at.
func (o *op) view() map[string]any {
	st := o.Status
	if st == "queued" {
		st = "running"
	}
	return map[string]any{"id": o.ID, "kind": o.Kind, "status": st, "error": o.Error}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	pub := func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, h) }
	auth := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !s.authorized(r) {
				writeErr(w, 401, "unauthenticated", "Sign in to continue.")
				return
			}
			h(w, r)
		})
	}
	pub("GET /v1/regions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []map[string]any{
			{"id": "kul1", "name": "Kuala Lumpur 1", "available": true},
			{"id": "sgp1", "name": "Singapore 1", "available": false}}})
	})
	pub("GET /v1/plans", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"items": Plans}) })
	pub("GET /v1/images", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []map[string]any{{"id": "debian-13-desktop", "name": "Debian 13 desktop (XFCE)"}}})
	})
	pub("POST /v1/device/codes", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.codes++
		c := fmt.Sprintf("%06d", 482910+s.codes)
		s.mu.Unlock()
		writeJSON(w, 201, map[string]any{"code": c, "expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)})
	})
	auth("GET /v1/me", func(w http.ResponseWriter, r *http.Request) {
		acct := map[string]any{"id": accountID, "name": "Jane's account", "kind": "personal", "status": "active", "waiting": false}
		writeJSON(w, 200, map[string]any{
			"account":  acct,
			"accounts": []any{map[string]any{"id": accountID, "name": "Jane's account", "kind": "personal", "role": "owner"}},
			"user":     map[string]any{"id": fakeUserID, "account_id": accountID, "email": fakeUserEmail, "role": "owner"},
		})
	})
	auth("GET /v1/vms", s.listVMs)
	auth("POST /v1/vms", s.createVM)
	auth("GET /v1/vms/{id}", s.withVM(func(w http.ResponseWriter, r *http.Request, v *vm) {
		// Encode under the lock: operation timers mutate machines.
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, v)
	}))
	auth("PATCH /v1/vms/{id}", s.withVM(s.patchVM))
	auth("DELETE /v1/vms/{id}", s.withVM(s.deleteVM))
	auth("POST /v1/vms/{id}/actions", s.withVM(s.action))
	auth("POST /v1/vms/{id}/wake", s.withVM(s.wake))
	auth("GET /v1/links", s.listLinks)
	auth("POST /v1/vms/{id}/links", s.createLink)
	auth("PATCH /v1/links/{id}", s.patchLink)
	auth("DELETE /v1/links/{id}", s.deleteLink)
	auth("GET /v1/snapshots", s.withSnapshots(s.listSnapshots))
	auth("POST /v1/vms/{id}/snapshots", s.withSnapshots(s.createSnapshot))
	auth("GET /v1/snapshots/{id}", s.withSnapshots(s.getSnapshot))
	auth("PATCH /v1/snapshots/{id}", s.withSnapshots(s.patchSnapshot))
	auth("DELETE /v1/snapshots/{id}", s.withSnapshots(s.deleteSnapshot))
	auth("POST /v1/vms/{id}/fork", s.withSnapshots(s.fork(false)))
	auth("POST /v1/snapshots/{id}/fork", s.withSnapshots(s.fork(true)))
	auth("POST /v1/vms/{id}/restore", s.withSnapshots(s.restoreVM))
	auth("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, s.settings)
	})
	auth("GET /v1/operations/{id}", s.getOp)
	for _, kind := range []string{"exec", "shell", "attach", "tcp"} {
		mux.HandleFunc("GET /v1/vms/{id}/"+kind, s.wsHandler(kind))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "not_found", "No such endpoint.")
	})
	return s.middleware(mux)
}

func (s *Server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	k, ok := strings.CutPrefix(h, "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	return ok && s.Keys[k]
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.mu.Lock()
		s.log = append(s.log, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
			Authorized: r.Header.Get("Authorization") != "", IdempotencyKey: r.Header.Get("Idempotency-Key"),
			UserAgent: r.Header.Get("User-Agent"), Body: string(body)})
		var hit *Fault
		for _, f := range s.faults {
			if f.Count <= 0 || (f.Method != "" && f.Method != r.Method) {
				continue
			}
			if p, ok := strings.CutSuffix(f.Path, "*"); ok && strings.HasPrefix(r.URL.Path, p) || f.Path == r.URL.Path {
				f.Count--
				hit = f
				break
			}
		}
		s.mu.Unlock()
		if hit != nil {
			if hit.RetryAfter != "" {
				w.Header().Set("Retry-After", hit.RetryAfter)
			}
			if hit.Code == "" {
				w.WriteHeader(hit.Status)
				return
			}
			writeErr(w, hit.Status, hit.Code, hit.Message)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) listVMs(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Newest first.
	items := []*vm{}
	for i := len(s.order) - 1; i >= 0; i-- {
		if v := s.vms[s.order[i]]; v != nil {
			items = append(items, v)
		}
	}
	start, end, next, ok := s.page(w, r, len(items))
	if ok {
		writeJSON(w, 200, map[string]any{"items": items[start:end], "next_cursor": next})
	}
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, total int) (start, end int, next *string, ok bool) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	maxPage := max(s.MaxPage, 1)
	if limit <= 0 || limit > maxPage {
		limit = maxPage
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		offset, prefixed := strings.CutPrefix(c, "cur_")
		n, err := strconv.Atoi(offset)
		if err != nil || !prefixed || n < 0 {
			writeErr(w, 400, "invalid_cursor", "That cursor is not valid.")
			return 0, 0, nil, false
		}
		start = min(n, total)
	}
	end = start + min(limit, total-start)
	if end < total {
		next = new("cur_" + strconv.Itoa(end))
	}
	return start, end, next, true
}

func (s *Server) createVM(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	key, sum, replayed := s.replay(w, r, body)
	if replayed {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Region      string `json:"region"`
		Plan        string `json:"plan"`
		Image       string `json:"image"`
		Starter     string `json:"starter"`
		AgentLogins *bool  `json:"agent_logins"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	var plan map[string]any
	for _, p := range Plans {
		if p["id"] == req.Plan {
			plan = p
		}
	}
	switch {
	case plan == nil || plan["available"] != true:
		writeErr(w, 400, "invalid_plan", "Choose an available machine type.")
		return
	case s.Trial && plan["trial"] != true:
		writeTrialType(w, plan)
		return
	case req.Region != "kul1":
		writeErr(w, 400, "invalid_region", "Choose an available region.")
		return
	case req.Image != "debian-13-desktop":
		writeErr(w, 400, "invalid_image", "Choose an image.")
		return
	}
	name := req.Name
	if name == "" {
		name = fmt.Sprintf("calm-otter-%d", s.seq+1)
	}
	for _, v := range s.vms {
		if v.Name == name {
			writeErr(w, 409, "name_taken", "You already have a machine called "+name+".")
			return
		}
	}
	starter := req.Starter
	if starter == "" {
		starter = "default"
	}
	v := s.newVM(name, req.Plan, req.Region, req.Image, starter)
	o := s.newOp("create", func() { v.Status = "running" })
	resp := map[string]any{"vm": v, "operation": o.view()}
	s.writeIdempotent(w, key, sum, 201, resp)
}

func writeTrialType(w http.ResponseWriter, plan map[string]any) {
	writeErr(w, 402, "trial_type", "The "+plan["name"].(string)+" type is not part of the Trial plan. Choose another type, or upgrade to the Work plan under Billing.")
}

// replay and writeIdempotent run under s.mu, so concurrent requests with the
// same key cannot both start an operation.
func (s *Server) replay(w http.ResponseWriter, r *http.Request, body []byte) (string, [32]byte, bool) {
	key := r.Header.Get("Idempotency-Key")
	sum := sha256.Sum256(append([]byte(r.URL.Path+"\x00"), body...))
	if key == "" {
		return key, sum, false
	}
	e, ok := s.idem[key]
	if !ok {
		return key, sum, false
	}
	if e.hash != sum {
		writeErr(w, 422, "idempotency_key_reused", "That Idempotency-Key was used with a different request.")
		return key, sum, true
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Idempotent-Replayed", "true")
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
	return key, sum, true
}

func (s *Server) writeIdempotent(w http.ResponseWriter, key string, sum [32]byte, status int, resp any) {
	b, _ := json.Marshal(resp)
	if key != "" {
		s.idem[key] = idemEntry{hash: sum, status: status, body: b}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) withVM(h func(http.ResponseWriter, *http.Request, *vm)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		v, ok := s.vms[r.PathValue("id")]
		s.mu.Unlock()
		if !ok {
			writeErr(w, 404, "not_found", "Not found.")
			return
		}
		h(w, r, v)
	}
}

func (s *Server) patchVM(w http.ResponseWriter, r *http.Request, v *vm) {
	var m map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if raw, ok := m["idle_pause_minutes"]; ok {
		if string(raw) == "null" {
			v.IdlePauseMinutes = nil
		} else {
			var n int
			if json.Unmarshal(raw, &n) != nil || !(n == 0 || (n >= 10 && n <= 60 && n%10 == 0)) {
				writeErr(w, 400, "invalid_idle", "Auto-pause is 0 (never) or 10 to 60 minutes in steps of 10.")
				return
			}
			v.IdlePauseMinutes = &n
		}
	}
	if raw, ok := m["auto_wake"]; ok {
		if string(raw) == "null" {
			v.AutoWake = nil
		} else {
			var b bool
			if json.Unmarshal(raw, &b) != nil {
				writeErr(w, 400, "invalid_auto_wake", "auto_wake is true, false or null.")
				return
			}
			v.AutoWake = &b
		}
	}
	if raw, ok := m["locked"]; ok {
		_ = json.Unmarshal(raw, &v.Locked)
	}
	if raw, ok := m["name"]; ok {
		_ = json.Unmarshal(raw, &v.Name)
	}
	v.EffIdle = s.settings.IdlePauseMinutes
	if v.IdlePauseMinutes != nil {
		v.EffIdle = *v.IdlePauseMinutes
	}
	v.EffAutoWake = s.settings.AutoWake
	if v.AutoWake != nil {
		v.EffAutoWake = *v.AutoWake
	}
	writeJSON(w, 200, v)
}

func (s *Server) deleteVM(w http.ResponseWriter, r *http.Request, v *vm) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Locked {
		writeErr(w, 409, "machine_locked", v.Name+" is locked. Unlock it before deleting it.")
		return
	}
	v.DesiredState = "deleted"
	o := s.newOp("delete", func() {
		delete(s.vms, v.ID)
		for id, link := range s.links {
			if link.VMID == v.ID {
				delete(s.links, id)
			}
		}
	})
	writeJSON(w, 202, map[string]any{"vm": v, "operation": o.view()})
}

func (s *Server) action(w http.ResponseWriter, r *http.Request, v *vm) {
	var body struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.mu.Lock()
	defer s.mu.Unlock()
	var o *op
	switch body.Action {
	case "pause":
		if v.DesiredState == "stopped" && v.Status == "stopped" {
			writeJSON(w, 200, map[string]any{"vm": v, "operation": nil})
			return
		}
		v.DesiredState = "stopped"
		o = s.newOp("pause", func() { v.Status = "stopped"; reason := "user"; v.PausedReason = &reason })
	case "resume":
		if v.DesiredState == "running" && v.Status == "running" {
			writeJSON(w, 200, map[string]any{"vm": v, "operation": nil})
			return
		}
		v.DesiredState = "running"
		o = s.newOp("resume", func() { v.Status = "running"; v.PausedReason = nil })
	case "reboot":
		o = s.newOp("reboot", nil)
	default:
		writeErr(w, 400, "invalid_action", "The action is pause, resume or reboot.")
		return
	}
	writeJSON(w, 202, map[string]any{"vm": v, "operation": o.view()})
}

func (s *Server) wake(w http.ResponseWriter, r *http.Request, v *vm) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Status == "running" {
		writeJSON(w, 200, map[string]any{"vm": v, "operation": nil})
		return
	}
	if !v.EffAutoWake {
		writeErr(w, 409, "auto_wake_off", "Auto-wake is off for "+v.Name+".")
		return
	}
	v.DesiredState = "running"
	o := s.newOp("resume", func() { v.Status = "running"; v.PausedReason = nil })
	writeJSON(w, 202, map[string]any{"vm": v, "operation": o.view()})
}

func (s *Server) getOp(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	o, ok := s.ops[r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	if ws := r.URL.Query().Get("wait"); ws != "" {
		n, err := strconv.Atoi(ws)
		if err != nil || n < 0 || n > 30 {
			writeErr(w, 400, "invalid_wait", "wait is 0 to 30 seconds.")
			return
		}
		select {
		case <-o.done:
		case <-time.After(time.Duration(n) * s.WaitUnit):
		case <-r.Context().Done():
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, 200, o.view())
}

// SortedPaths returns the distinct request paths, for debugging tests.
func (s *Server) SortedPaths() []string {
	seen := map[string]bool{}
	for _, r := range s.Requests() {
		seen[r.Method+" "+r.Path] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
