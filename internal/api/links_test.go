package api_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

const linksTestKey = "abx_links_test_key"

func TestListLinksPages(t *testing.T) {
	const vmID = "machine + id"
	const cursor = "next + / & ="
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/links" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer "+linksTestKey || r.URL.Query().Get("vm") != vmID {
			t.Errorf("request did not authenticate or filter by machine: %s", r.URL)
		}
		switch r.URL.Query().Get("cursor") {
		case "":
			fmt.Fprintf(w, `{"items":[{"id":"one","vm_id":%q,"vm_name":"box","vm_status":"running","port":80,"name":"one","url":"https://one.bruny.link?_token=abc","public":false,"visits":12,"last_visit_at":"2026-12-04T02:00:00Z","created_at":"2026-12-04T01:00:00Z"}],"next_cursor":%q,"domain":"bruny.link","can_rename":true,"max_per_machine":10}`, vmID, cursor)
		case cursor:
			fmt.Fprintf(w, `{"items":[{"id":"two","vm_id":%q,"port":81,"url":"https://two.bruny.link","visibility":"public","last_visit_at":null}],"next_cursor":null}`, vmID)
		default:
			t.Errorf("unexpected cursor in %s", r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(s.Close)
	list, err := api.New(s.URL, linksTestKey, "test").ListLinks(t.Context(), vmID)
	if err != nil {
		t.Fatal(err)
	}
	if list.Domain != "bruny.link" || !list.CanRename || list.MaxPerMachine != 10 || len(list.Items) != 2 {
		t.Fatalf("list = %+v", list)
	}
	first, second := list.Items[0], list.Items[1]
	if first.ID != "one" || first.Port != 80 || first.VMName != "box" || first.VMStatus != "running" || first.IsPublic() || first.Visits != 12 || first.LastVisitAt == nil || first.LastVisitAt.Hour() != 2 || first.CreatedAt == nil || first.CreatedAt.Hour() != 1 {
		t.Fatalf("first link = %+v", first)
	}
	if second.ID != "two" || !second.IsPublic() || second.LastVisitAt != nil {
		t.Fatalf("second link = %+v", second)
	}
}

func TestListLinksPaginationFailure(t *testing.T) {
	for _, tc := range []struct {
		name, message string
		handler       http.HandlerFunc
	}{
		{"repeated cursor", "repeated a page", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"items":[{"id":"partial"}],"next_cursor":"repeated"}`)
		}},
		{"page cap", "did not end after 100 pages", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"items":[{"id":"partial"}],"next_cursor":%q}`, r.URL.Query().Get("cursor")+"a")
		}},
		{"error on second page", "Links are unavailable.", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("cursor") == "" {
				fmt.Fprint(w, `{"items":[{"id":"partial"}],"next_cursor":"second"}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":{"code":"links_off","message":"Links are unavailable."}}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(tc.handler)
			t.Cleanup(s.Close)
			links, err := api.New(s.URL, linksTestKey, "test").ListLinks(t.Context(), "")
			if err == nil || !strings.Contains(err.Error(), tc.message) || links != nil {
				t.Fatalf("ListLinks = %+v, %v, want no partial results and %q", links, err, tc.message)
			}
		})
	}
}

func TestLinkMutationRequests(t *testing.T) {
	for _, tc := range []struct {
		method, path, body, response string
		status                       int
		wantCode                     string
		call                         func(*testing.T, *api.Client) (*api.Link, error)
	}{
		{http.MethodPost, "/v1/vms/vm%2Fid/links", `{"port":65535}`, `{"id":"link/id","url":"https://test.bruny.link?_token=secret","port":65535,"public":false}`, http.StatusCreated, "",
			func(t *testing.T, c *api.Client) (*api.Link, error) { return c.CreateLink(t.Context(), "vm/id", 65535) }},
		{http.MethodPatch, "/v1/links/link%2Fid", `{"public":true}`, `{"id":"link/id","public":true}`, http.StatusOK, "",
			func(t *testing.T, c *api.Client) (*api.Link, error) {
				return c.PatchLink(t.Context(), "link/id", api.PatchLinkRequest{Public: new(true)})
			}},
		{http.MethodPatch, "/v1/links/link%2Fid", `{"public":false}`, `{"link":{"id":"link/id","public":false}}`, http.StatusOK, "",
			func(t *testing.T, c *api.Client) (*api.Link, error) {
				return c.PatchLink(t.Context(), "link/id", api.PatchLinkRequest{Public: new(false)})
			}},
		{http.MethodPatch, "/v1/links/link%2Fid", `{"name":"new-name"}`, `{"error":{"code":"rename_unavailable","message":"Upgrade to rename links."}}`, http.StatusForbidden, "rename_unavailable",
			func(t *testing.T, c *api.Client) (*api.Link, error) {
				return c.PatchLink(t.Context(), "link/id", api.PatchLinkRequest{Name: "new-name"})
			}},
		{http.MethodDelete, "/v1/links/link%2Fid", "", "", http.StatusNoContent, "",
			func(t *testing.T, c *api.Client) (*api.Link, error) { return nil, c.DeleteLink(t.Context(), "link/id") }},
	} {
		t.Run(tc.method+" "+tc.body, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.body || r.Method != tc.method || r.URL.EscapedPath() != tc.path {
					t.Errorf("request = %s %s %q (%v), want %s %s %q", r.Method, r.URL, body, err, tc.method, tc.path, tc.body)
				}
				w.WriteHeader(tc.status)
				if tc.response != "" {
					fmt.Fprint(w, tc.response)
				}
			}))
			t.Cleanup(s.Close)
			link, err := tc.call(t, api.New(s.URL, linksTestKey, "test"))
			if tc.wantCode != "" {
				if !api.IsCode(err, tc.wantCode) || link != nil {
					t.Fatalf("mutation = %+v, %v, want %s", link, err, tc.wantCode)
				}
				return
			}
			if err != nil || (tc.method != http.MethodDelete && (link == nil || link.ID != "link/id")) {
				t.Fatalf("mutation = %+v, %v", link, err)
			}
		})
	}
}
