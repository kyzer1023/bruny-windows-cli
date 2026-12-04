package fakebruny

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"time"
)

const (
	linkDomain = "bruny.link"
	linksPerVM = 10
)

var linkName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

type hostLink struct {
	ID          string     `json:"id"`
	VMID        string     `json:"vm_id"`
	Port        int        `json:"port"`
	Name        string     `json:"name"`
	Public      bool       `json:"public"`
	Visits      int        `json:"visits"`
	LastVisitAt *time.Time `json:"last_visit_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

type linkView struct {
	hostLink
	URL        string `json:"url"`
	Visibility string `json:"visibility"`
	VMName     string `json:"vm_name"`
	VMStatus   string `json:"vm_status"`
}

func (s *Server) linkView(l *hostLink, v *vm) linkView {
	url := "https://" + l.Name + "." + linkDomain
	if s.HostLinkBaseURL != "" {
		url = s.HostLinkBaseURL + "/" + l.Name
	}
	view := linkView{
		hostLink: *l, URL: url,
		Visibility: "public", VMName: v.Name, VMStatus: v.Status,
	}
	if !l.Public {
		view.Visibility = "protected"
		view.URL += "?_token=" + l.ID
	}
	return view
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vmID := r.URL.Query().Get("vm")
	items := []linkView{}
	for _, l := range s.links {
		if vmID == "" || vmID == l.VMID {
			items = append(items, s.linkView(l, s.vms[l.VMID]))
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID > items[j].ID })
	start, end, next, ok := s.page(w, r, len(items))
	if ok {
		writeJSON(w, 200, map[string]any{
			"items": items[start:end], "domain": linkDomain, "can_rename": !s.Trial,
			"max_per_machine": linksPerVM, "next_cursor": next,
		})
	}
}

func (s *Server) createLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port int `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeErr(w, 400, "invalid_port", "Choose a port from 1 to 65535.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.vms[r.PathValue("id")]
	if v == nil {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	count := 0
	for _, l := range s.links {
		if l.VMID != v.ID {
			continue
		}
		if l.Port == req.Port {
			writeJSON(w, 200, s.linkView(l, v))
			return
		}
		count++
	}
	if count >= linksPerVM {
		writeErr(w, 409, "link_limit", "A machine can have at most 10 links.")
		return
	}
	id := s.nextID()
	name := "calm-otter-" + id[:8]
	for s.linkNameTaken(name, "") {
		id = s.nextID()
		name = "calm-otter-" + id[:8]
	}
	l := &hostLink{ID: id, VMID: v.ID, Port: req.Port, Name: name, CreatedAt: time.Now().UTC()}
	s.links[l.ID] = l
	writeJSON(w, 201, s.linkView(l, v))
}

func (s *Server) patchLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   *string `json:"name"`
		Public *bool   `json:"public"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid_request", "The request body is not valid JSON.")
		return
	}
	if req.Name == nil && req.Public == nil {
		writeErr(w, 400, "invalid_request", "Specify a name or visibility.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.links[r.PathValue("id")]
	if l == nil {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	if req.Name != nil {
		switch {
		case !linkName.MatchString(*req.Name):
			writeErr(w, 400, "invalid_name", "Link names must be 3 to 40 characters and use lowercase letters, digits or internal hyphens.")
			return
		case s.Trial:
			writeErr(w, 402, "link_rename_off", "Renaming links requires a paid plan.")
			return
		case s.linkNameTaken(*req.Name, l.ID):
			writeErr(w, 409, "name_taken", "That link name is already in use.")
			return
		}
		l.Name = *req.Name
	}
	if req.Public != nil {
		l.Public = *req.Public
	}
	writeJSON(w, 200, s.linkView(l, s.vms[l.VMID]))
}

func (s *Server) linkNameTaken(name, exceptID string) bool {
	for _, l := range s.links {
		if l.ID != exceptID && l.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) deleteLink(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("id")
	if s.links[id] == nil {
		writeErr(w, 404, "not_found", "Not found.")
		return
	}
	delete(s.links, id)
	w.WriteHeader(204)
}
