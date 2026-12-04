package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

func hostJSON[T any](t *testing.T, r result) T {
	t.Helper()
	r.want(t, ExitOK)
	var v T
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil || r.stderr != "" {
		t.Fatalf("wanted clean JSON, got stdout %q and stderr %q (%v)", r.stdout, r.stderr, err)
	}
	return v
}

func TestHostLifecycle(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	vmID := h.fb.AddVM("box", "default-4g")
	path := "/v1/vms/" + vmID + "/links"
	link := hostJSON[api.Link](t, h.run("host", "--json", "box", "65535"))
	if link.ID == "" || link.VMID != vmID || link.Port != 65535 || link.IsPublic() || !strings.Contains(link.URL, "?_token=") {
		t.Fatalf("created link = %+v", link)
	}
	if body := lastBody(t, h.fb, http.MethodPost, path); body["port"] != float64(65535) || len(body) != 1 {
		t.Fatalf("create body = %v", body)
	}

	r := h.run("host", vmID, "65535")
	r.want(t, ExitOK, link.URL)
	if r.stdout != link.URL+"\n" || r.stderr != "" {
		t.Fatalf("existing link output = %+v", r)
	}
	var creates int
	for _, req := range h.fb.Requests() {
		if req.Method == http.MethodPost && req.Path == path {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("create requests = %d, want 1", creates)
	}

	mutationPath := "/v1/links/" + link.ID
	r = h.run("host", "public", "box", "65535")
	r.want(t, ExitOK, strings.SplitN(link.URL, "?", 2)[0])
	if strings.Contains(r.stdout, "_token=") {
		t.Fatalf("public link still contains a token: %q", r.stdout)
	}
	if body := lastBody(t, h.fb, http.MethodPatch, mutationPath); body["public"] != true || len(body) != 1 {
		t.Fatalf("public body = %v", body)
	}
	public := hostJSON[[]api.Link](t, h.run("host", "list", "--json"))
	if len(public) != 1 || !public[0].IsPublic() {
		t.Fatalf("public list = %+v", public)
	}

	h.run("host", "protect", "box", "65535").want(t, ExitOK, "?_token=")
	if body := lastBody(t, h.fb, http.MethodPatch, mutationPath); body["public"] != false || len(body) != 1 {
		t.Fatalf("protect body = %v", body)
	}
	publicLink := hostJSON[api.Link](t, h.run("host", "public", "box", "65535", "--json"))
	if publicLink.ID != link.ID || publicLink.VMID != vmID || publicLink.Port != 65535 ||
		!publicLink.IsPublic() || publicLink.URL != strings.SplitN(link.URL, "?", 2)[0] {
		t.Fatalf("host public --json = %+v", publicLink)
	}
	protectedLink := hostJSON[api.Link](t, h.run("host", "protect", "--json", "box", "65535"))
	if protectedLink.ID != link.ID || protectedLink.VMID != vmID || protectedLink.Port != 65535 ||
		protectedLink.IsPublic() || !strings.Contains(protectedLink.URL, "?_token=") {
		t.Fatalf("host protect --json = %+v", protectedLink)
	}
	newName := "a" + strings.Repeat("-", 38) + "9"
	renamed := hostJSON[api.Link](t, h.run("host", "rename", "box", "65535", "--json", newName))
	if renamed.ID != link.ID || renamed.Name != newName || renamed.IsPublic() || !strings.Contains(renamed.URL, "://"+newName+".") || !strings.Contains(renamed.URL, "?_token=") {
		t.Fatalf("renamed link = %+v", renamed)
	}
	if body := lastBody(t, h.fb, http.MethodPatch, mutationPath); body["name"] != newName || len(body) != 1 {
		t.Fatalf("rename body = %v", body)
	}

	h.run("host", "rm", "box", "65535").want(t, ExitOK, "Removed the link for port 65535 on box")
	h.run("host", "list").want(t, ExitOK, "No links yet")
	if r := h.run("host", "list", "--json"); r.stdout != "[]\n" {
		t.Fatalf("empty list output = %+v", r)
	}
	recreated := hostJSON[api.Link](t, h.run("host", "box", "65535", "--json"))
	if recreated.ID == link.ID || recreated.URL == renamed.URL {
		t.Fatalf("recreated link reused address or ID: %+v", recreated)
	}
}

func TestHostMachineNamedAfterSubcommand(t *testing.T) {
	h := newHarness(t)
	h.run("host", "--help").want(t, ExitOK, "bruny host -- MACHINE PORT")
	h.signIn()
	for _, name := range []string{"list", "public", "rm"} {
		id := h.fb.AddVM(name, "default-4g")
		link := hostJSON[api.Link](t, h.run("host", "--json", "--", name, "8080"))
		if link.VMID != id || link.Port != 8080 {
			t.Fatalf("host -- %s 8080 returned link %+v", name, link)
		}
	}
}

func TestHostListPaginationAndMachineFilter(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.MaxPage = 1
	const webID = "11111111-1111-4111-8111-111111111111"
	h.fb.AddVMWithID(webID, "web")
	h.fb.AddVM("list", "default-4g")
	h.run("host", "web", "1").want(t, ExitOK)
	h.run("host", "web", "8080").want(t, ExitOK)
	h.run("host", "--", "list", "8080").want(t, ExitOK)
	h.run("host", "public", "web", "8080").want(t, ExitOK)

	list := hostJSON[[]api.Link](t, h.run("host", "ls", "--json"))
	if len(list) != 3 {
		t.Fatalf("unfiltered list = %+v", list)
	}
	before := len(h.fb.Requests())
	list = hostJSON[[]api.Link](t, h.run("host", "list", "--json", "1111"))
	if len(list) != 2 || list[0].VMID != webID || list[1].VMID != webID {
		t.Fatalf("filtered list = %+v", list)
	}
	var filteredCursor bool
	for _, req := range h.fb.Requests()[before:] {
		q, err := url.ParseQuery(req.Query)
		if err != nil {
			t.Fatal(err)
		}
		if req.Path == "/v1/links" && q.Get("vm") == webID && q.Get("cursor") != "" {
			filteredCursor = true
		}
	}
	if !filteredCursor {
		t.Fatal("no second request for the filtered link list")
	}
	r := h.run("host", "list", "web")
	r.want(t, ExitOK, "MACHINE", "PORT", "VISIBILITY", "VISITS", "URL", "web", "8080", "public", "protected")
	if strings.Contains(r.stdout, "\x1b[") || strings.Contains(r.stdout, "list  ") || !strings.Contains(r.stdout, "protected   0") {
		t.Fatalf("unexpected list output: %q", r.stdout)
	}
}

func TestHostArgumentValidationAndHelp(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "needs a machine and port"},
		{[]string{"box", "0"}, "1-65535"},
		{[]string{"box", "65536"}, "1-65535"},
		{[]string{"box", "abc"}, "1-65535"},
		{[]string{"--", "box", "-1"}, "1-65535"},
		{[]string{"box", "80", "extra"}, "needs a machine and port"},
		{[]string{"list", "a", "b"}, "at most one machine"},
		{[]string{"public", "box"}, "needs a machine and port"},
		{[]string{"rm", "box", "80", "--json"}, "unknown option"},
		{[]string{"rm", "box"}, "needs a machine and port"},
		{[]string{"rename", "box", "80"}, "new link name"},
		{[]string{"rename", "box", "80", "ab"}, "3 to 40"},
		{[]string{"rename", "box", "80", strings.Repeat("a", 41)}, "3 to 40"},
		{[]string{"rename", "box", "80", "Abc"}, "lowercase"},
		{[]string{"rename", "box", "80", "a_c"}, "lowercase"},
		{[]string{"rename", "box", "80", "-abc"}, "unknown option"},
		{[]string{"rename", "box", "80", "abc-"}, "start and end"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			h.run(append([]string{"host"}, tc.args...)...).want(t, ExitUsage, tc.want, "usage: bruny host")
		})
	}
	h.run("help", "host").want(t, ExitOK, hostListUsage, hostPublicUsage, hostProtectUsage, hostRenameUsage, hostRemoveUsage, "alias: ls")
	h.run("host", "--help").want(t, ExitOK, "host MACHINE PORT", "--json")
	h.run("host", "list", "-h").want(t, ExitOK, hostListUsage, "Also: host ls", "--json")
	h.run("host", "ls", "--help").want(t, ExitOK, hostListUsage)
	h.run("host", "public", "--help").want(t, ExitOK, hostPublicUsage)
	h.run("host", "protect", "--help").want(t, ExitOK, hostProtectUsage)
	h.run("host", "rename", "box", "--help").want(t, ExitOK, hostRenameUsage, "--json")
	h.run("host", "rm", "--help").want(t, ExitOK, hostRemoveUsage)
	if sent := h.sent(); len(sent) != 0 {
		t.Fatalf("argument validation and help sent requests: %v", sent)
	}
}

func TestHostErrors(t *testing.T) {
	h := newHarness(t)
	h.run("host", "list").want(t, ExitError, "not signed in")
	h.signIn()
	h.fb.Trial = true
	vmID := h.fb.AddVM("box", "default-4g")
	h.fb.AddVMWithID("abcdef00-0000-4000-8000-000000000001", "first")
	h.fb.AddVMWithID("abcdef00-0000-4000-8000-000000000002", "second")
	h.run("host", "list", "abcdef").want(t, ExitError, "matches more than one machine")
	h.run("host", "public", "unknown", "80").want(t, ExitError, "no machine called")
	h.run("host", "rm", "box", "80").want(t, ExitError, "no link for port 80")
	link := hostJSON[api.Link](t, h.run("host", "box", "80", "--json"))
	h.run("host", "rename", "box", "80", "new-name", "--json").want(t, ExitError, "requires a paid plan")
	h.fb.Inject(fakebruny.Fault{Method: http.MethodPatch, Path: "/v1/links/" + link.ID, Status: http.StatusConflict, Code: "link_gone", Message: "The link changed."})
	h.run("host", "protect", "box", "80").want(t, ExitError, "The link changed.")
	for port := 81; port < 90; port++ {
		h.run("host", "box", strconv.Itoa(port)).want(t, ExitOK)
	}
	h.run("host", "box", "90", "--json").want(t, ExitError, "at most 10 links")
	h.fb.Inject(fakebruny.Fault{Method: http.MethodDelete, Path: "/v1/links/" + link.ID, Status: http.StatusMethodNotAllowed})
	h.run("host", "rm", "box", "80").want(t, ExitError, "405 Method Not Allowed")
	h.fb.Inject(fakebruny.Fault{Method: http.MethodGet, Path: "/v1/links", Status: http.StatusUnauthorized, Code: "unauthenticated"})
	r := h.run("host", "list", "--json")
	r.want(t, ExitError, "your API key was not accepted")
	if r.stdout != "" {
		t.Fatalf("failed JSON list wrote to stdout: %q", r.stdout)
	}
	if got := h.fb.VM(vmID)["status"]; got != "running" {
		t.Fatalf("VM status after hosting requests = %v", got)
	}
}

func TestHostReadsCurrentLinkAfterConflictOrEmptyPatch(t *testing.T) {
	const linkURL = "https://box.bruny.link"
	var exists, public bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms":
			fmt.Fprint(w, `{"items":[{"id":"vm-id","name":"box"}]}`)
		case "GET /v1/links":
			if r.URL.Query().Get("vm") != "vm-id" {
				t.Errorf("links request lacked vm filter: %s", r.URL)
			}
			if !exists {
				fmt.Fprint(w, `{"items":[]}`)
				return
			}
			address := linkURL
			if !public {
				address += "?_token=secret"
			}
			fmt.Fprintf(w, `{"items":[{"id":"link-id","vm_id":"vm-id","port":80,"url":%q,"public":%t}]}`, address, public)
		case "POST /v1/vms/vm-id/links":
			exists = true
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"error":{"code":"port_exists","message":"A link for this port already exists."}}`)
		case "PATCH /v1/links/link-id":
			public = true
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	values := map[string]string{"BRUNY_URL": s.URL, "BRUNY_API_KEY": testKey, "USERPROFILE": t.TempDir()}
	values["HOME"] = values["USERPROFILE"]
	for _, tc := range []struct {
		args []string
		url  string
	}{
		{[]string{"host", "box", "80"}, linkURL + "?_token=secret"},
		{[]string{"host", "public", "box", "80"}, linkURL},
	} {
		var stdout, stderr bytes.Buffer
		io := &IO{Stdout: &stdout, Stderr: &stderr, Getenv: func(k string) string { return values[k] }}
		if code := Main(t.Context(), tc.args, io); code != ExitOK || stdout.String() != tc.url+"\n" || stderr.Len() != 0 {
			t.Fatalf("%v = %d, stdout %q, stderr %q", tc.args, code, &stdout, &stderr)
		}
	}
}
