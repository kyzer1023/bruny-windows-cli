package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/config"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

const testKey = "abx_cli_test"

// testProxy is the bruny path written into ProxyCommand by tests.
const testProxy = "C:/Program Files/bruny/bruny.exe"

type harness struct {
	t         *testing.T
	fb        *fakebruny.Server
	home      string
	env       map[string]string
	stdin     string
	tty       bool
	stderrTTY bool
	secrets   []string
	opened    []string
	term      Terminal
	// ctx, when set, is the context commands run with (for interrupts).
	ctx context.Context

	mu       sync.Mutex
	outbound []string // every request the CLI sent, to any host
}

// recorder logs each outbound request before passing it on.
type recorder struct {
	h    *harness
	next http.RoundTripper
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.h.mu.Lock()
	r.h.outbound = append(r.h.outbound, req.Method+" "+req.URL.String())
	r.h.mu.Unlock()
	return r.next.RoundTrip(req)
}

func (h *harness) sent() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.outbound...)
}

type result struct {
	code           int
	stdout, stderr string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fb := fakebruny.New(testKey)
	t.Cleanup(fb.Close)
	home := t.TempDir()
	return &harness{t: t, fb: fb, home: home, env: map[string]string{
		"USERPROFILE": home, "HOME": home, "BRUNY_URL": fb.URL,
	}}
}

// signIn saves the test key as "bruny login" would.
func (h *harness) signIn() {
	h.t.Helper()
	p := filepath.Join(h.home, ".bruny", "config.json")
	if err := config.Save(p, &config.Config{APIKey: testKey}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) run(args ...string) result {
	h.t.Helper()
	var out, errb bytes.Buffer
	io := &IO{
		Stdin:            strings.NewReader(h.stdin),
		Stdout:           &out,
		Stderr:           &errb,
		Getenv:           func(k string) string { return h.env[k] },
		StdinIsTerminal:  func() bool { return h.tty },
		StdoutIsTerminal: func() bool { return false },
		StderrIsTerminal: func() bool { return h.stderrTTY },
		ReadSecret: func(ctx context.Context, prompt string) (string, error) {
			errb.WriteString(prompt)
			if len(h.secrets) == 0 {
				return "", os.ErrClosed
			}
			s := h.secrets[0]
			h.secrets = h.secrets[1:]
			return s, nil
		},
		OpenBrowser: func(u string) error { h.opened = append(h.opened, u); return nil },
		HTTPClient:  h.httpClient(),
		OpenTerminal: func(string) (Terminal, error) {
			if h.term == nil {
				return nil, os.ErrNotExist
			}
			return h.term, nil
		},
		Waiter:    &api.Waiter{Wait: 1, MinInterval: time.Millisecond, Timeout: 5 * time.Second},
		ProxyPath: func() (string, error) { return testProxy, nil },
	}
	ctx := h.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	code := Main(ctx, args, io)
	return result{code, out.String(), errb.String()}
}

func (h *harness) httpClient() *http.Client {
	hc := *h.fb.Client()
	hc.Transport = &recorder{h: h, next: hc.Transport}
	return &hc
}

func (r result) want(t *testing.T, code int, stdoutHas ...string) {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", r.code, code, r.stdout, r.stderr)
	}
	for _, s := range stdoutHas {
		if !strings.Contains(r.stdout+r.stderr, s) {
			t.Fatalf("output lacks %q\nstdout: %s\nstderr: %s", s, r.stdout, r.stderr)
		}
	}
}

func lastBody(t *testing.T, fb *fakebruny.Server, method, path string) map[string]any {
	t.Helper()
	reqs := fb.Requests()
	for i := len(reqs) - 1; i >= 0; i-- {
		if reqs[i].Method == method && reqs[i].Path == path {
			var m map[string]any
			if err := json.Unmarshal([]byte(reqs[i].Body), &m); err != nil {
				t.Fatalf("body of %s %s: %v", method, path, err)
			}
			return m
		}
	}
	t.Fatalf("no %s %s request", method, path)
	return nil
}

func TestUsageAndExitCodes(t *testing.T) {
	h := newHarness(t)
	if r := h.run(); r.code != ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, "Usage: bruny <command>") {
		t.Fatalf("no-argument usage = %+v", r)
	}
	for _, arg := range []string{"help", "-h", "--help"} {
		if r := h.run(arg); r.code != ExitOK || r.stderr != "" || !strings.Contains(r.stdout, "Usage: bruny <command>") {
			t.Fatalf("%s output = %+v", arg, r)
		}
	}
	h.run("help", "create").want(t, 0, "--size")
	h.run("help", "host", "rm").want(t, 0, "usage: bruny host rm MACHINE PORT")
	h.run("help", "snapshots", "create").want(t, 0, "usage: bruny snapshot create MACHINE", "--pause")
	h.run("list", "-h").want(t, 0, "usage: bruny list")
	h.run("frobnicate").want(t, 2, "unknown command")
	h.run("help", "update").want(t, 0, "update [--check] [--force]")
	h.run("update", "extra").want(t, 2, "update takes no positional arguments")
	h.run("list", "--bogus").want(t, 2, "unknown option -bogus")
	h.run("version").want(t, 0, Version)
	h.run("--version").want(t, 0, Version)
}

func TestNotSignedIn(t *testing.T) {
	h := newHarness(t)
	h.run("list").want(t, 1, "not signed in")
}

func TestLoginWithAPIKeyFlagSavesPrivateConfig(t *testing.T) {
	h := newHarness(t)
	h.run("login", "--api-key", testKey).want(t, 0, "Welcome to Bruny! You are signed in as jane@example.com (Personal).")
	p := filepath.Join(h.home, ".bruny", "config.json")
	c, err := config.Load(p)
	if err != nil || c.APIKey != testKey || c.Account != "Personal" {
		t.Fatalf("config = %+v, %v", c, err)
	}
	if c.URL != h.fb.URL {
		t.Fatalf("url not saved: %q", c.URL)
	}
	if runtime.GOOS == "windows" {
		sec, err := winsec.Inspect(p)
		if err != nil {
			t.Fatal(err)
		}
		if !sec.Protected || len(sec.ACEs) != 3 {
			t.Fatalf("config.json DACL = %+v", sec)
		}
	}
	if r := h.run("whoami"); r.code != ExitOK || r.stderr != "" || r.stdout != "jane@example.com (Personal) on "+h.fb.URL+"\n" {
		t.Fatalf("whoami output = %+v", r)
	}
	h.run("logout").want(t, 0, "Signed out", "/api-keys")
	c, _ = config.Load(p)
	if c.APIKey != "" {
		t.Fatal("logout kept the key")
	}
	h.run("logout").want(t, 0, "not signed in")
}

func TestLoginRejectsBadKeyAndBadURL(t *testing.T) {
	h := newHarness(t)
	h.run("login", "--api-key", "abx_nope").want(t, 1, "not accepted")
	if _, err := os.Stat(filepath.Join(h.home, ".bruny", "config.json")); err == nil {
		t.Fatal("a rejected key was saved")
	}
	h.run("login", "--url", "http://evil.example", "--api-key", testKey).want(t, 2, "https://")
}

func TestLoginFromStdin(t *testing.T) {
	h := newHarness(t)
	h.stdin = testKey + "\r\n"
	h.run("login").want(t, 0, "Welcome to Bruny!")
	h.stdin = ""
	h.run("login").want(t, 1, "had no API key")
}

func TestLoginDeviceFlow(t *testing.T) {
	h := newHarness(t)
	h.tty = true
	h.secrets = []string{"482911", testKey}
	r := h.run("login")
	r.want(t, 0, "Your sign-in code: 482911", "That is the sign-in code", "Welcome to Bruny!")
	if len(h.opened) != 1 || h.opened[0] != h.fb.URL+"/device/auth" {
		t.Fatalf("browser opened %v", h.opened)
	}
	if strings.Contains(r.stdout+r.stderr, testKey) {
		t.Fatal("the API key was echoed")
	}
	h.opened = nil
	h.secrets = []string{testKey}
	h.run("login", "--no-browser").want(t, 0, "Open this link in a browser: "+h.fb.URL+"/device/auth")
	if len(h.opened) != 0 {
		t.Fatal("--no-browser opened the browser")
	}
}

func TestEnvKeyWins(t *testing.T) {
	h := newHarness(t)
	h.env["BRUNY_API_KEY"] = testKey
	h.run("whoami", "--json").want(t, 0, `"email": "jane@example.com"`)
}

func TestListCreateLifecycle(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.run("list").want(t, 0, "No machines yet")
	h.run("list", "--json").want(t, 0, "[]")

	r := h.run("create", "box", "--no-agent-logins")
	r.want(t, 0, "box is running.")
	body := lastBody(t, h.fb, "POST", "/v1/vms")
	if body["plan"] != "default-4g" || body["region"] != "kul1" || body["image"] != "debian-13-desktop" || body["agent_logins"] != false || body["name"] != "box" {
		t.Fatalf("create body = %v", body)
	}
	if _, has := body["starter"]; has {
		t.Fatalf("default starter was sent: %v", body)
	}
	var key string
	for _, rq := range h.fb.Requests() {
		if rq.Method == "POST" && rq.Path == "/v1/vms" {
			key = rq.IdempotencyKey
		}
	}
	if len(key) != 36 {
		t.Fatalf("Idempotency-Key = %q", key)
	}

	h.run("create", "--size", "large", "--starter", "typescript", "big", "--json").want(t, 0, `"plan": "large-16"`, `"status": "running"`)
	if b := lastBody(t, h.fb, "POST", "/v1/vms"); b["starter"] != "typescript" || b["agent_logins"] != true {
		t.Fatalf("body = %v", b)
	}

	r = h.run("list")
	r.want(t, 0, "NAME", "STATUS", "SIZE", "big", "Large", "box", "Small", "running", "kul1")
	if strings.Index(r.stdout, "big") > strings.Index(r.stdout, "box ") {
		t.Fatalf("not newest first:\n%s", r.stdout)
	}

	h.run("pause", "box").want(t, 0, "box is paused.")
	h.run("stop", "box").want(t, 0, "box is already paused.")
	h.run("list").want(t, 0, "paused")
	h.run("resume", "box", "--no-wait").want(t, 0, "Resuming box.")
	h.run("start", "box").want(t, 0, "box is", "running.")
	var actions []string
	for _, req := range h.fb.Requests() {
		if req.Method == http.MethodPost && strings.HasSuffix(req.Path, "/actions") {
			actions = append(actions, req.Body)
		}
	}
	wantActions := []string{`{"action":"stop"}`, `{"action":"stop"}`, `{"action":"start"}`, `{"action":"start"}`}
	if !slices.Equal(actions, wantActions) {
		t.Fatalf("lifecycle action bodies = %v, want %v", actions, wantActions)
	}

	h.run("delete", "box").want(t, 1, "add --yes")
	h.tty = true
	h.stdin = "nope\n"
	h.run("rm", "box").want(t, 1, "did not match")
	h.stdin = "box\r\n"
	h.run("rm", "box").want(t, 0, "Deleted box.")
	h.tty = false
	h.run("delete", "box", "-y").want(t, 1, `no machine called "box"`)
	h.run("delete", "-y", "big").want(t, 0, "Deleted big.")
	if h.fb.VMCount() != 0 {
		t.Fatalf("%d machines left", h.fb.VMCount())
	}
}

func TestCreateValidationAndServerErrors(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.run("create", "Bad_Name").want(t, 2, "not a valid name")
	h.run("create", "a", "b").want(t, 2, "at most one NAME")
	h.run("create", "--size", "huge").want(t, 1, `no "huge" size`)
	h.run("create", "--region", "sgp1").want(t, 1, "not available")
	h.run("create", "--starter", "cobol").want(t, 2, "no starter package")
	h.run("create", "--from", "missing").want(t, 1, "missing")
	h.fb.Trial = true
	h.run("create", "--size", "tiny").want(t, 1, "not part of the Trial plan")
	h.fb.Trial = false
	h.fb.FailNextOp = "No room on the host."
	h.run("create", "x1").want(t, 1, "No room on the host.")
}

func TestCreateFromSnapshot(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.run("create", "source", "--size", "large").want(t, 0)
	saved := snapshotJSON(t, h.run("snapshot", "create", "source", "--name", "saved", "--json"))
	path := "/v1/snapshots/" + saved.ID + "/fork"
	h.run("create", "copy", "--from", "saved", "--json").want(t, 0,
		`"name": "copy"`, `"plan": "large-16"`, `"status": "running"`)
	want := map[string]any{"agent_logins": true, "count": float64(1), "name": "copy"}
	if got := lastBody(t, h.fb, http.MethodPost, path); !maps.Equal(got, want) {
		t.Fatalf("create --from body = %v, want %v", got, want)
	}
	h.run("create", "--no-wait", "--from", "saved", "--no-agent-logins", "--json").want(t, 0, `"plan": "large-16"`)
	want = map[string]any{"agent_logins": false, "count": float64(1)}
	if got := lastBody(t, h.fb, http.MethodPost, path); !maps.Equal(got, want) {
		t.Fatalf("unnamed create --from body = %v, want %v", got, want)
	}

	start := len(h.fb.Requests())
	for _, option := range []string{"--size", "--region", "--image", "--starter"} {
		h.run("create", option+"=", "--from", "saved").want(t, 2, "--from", option)
	}
	h.run("create", "--from=").want(t, 2, "--from")
	if len(h.fb.Requests()) != start {
		t.Fatal("invalid create flags made an API request")
	}
}

func TestRefsAndAmbiguity(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVMWithID("7f2d4a00-0000-4000-8000-00000000000a", "alpha")
	h.fb.AddVMWithID("7f2d9999-0000-4000-8000-000000000000", "beta")
	h.run("pause", "7f2d4").want(t, 0, "alpha is paused.")
	h.run("pause", "7f2d").want(t, 1, "more than one machine")
	h.run("pause").want(t, 2, "name the machine")
}

func TestLockedDelete(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("keep", "default-4g")
	c := api.New(h.fb.URL, testKey, "t")
	c.HTTP = h.fb.Client()
	if _, err := c.PatchVM(context.Background(), id, map[string]any{"locked": true}); err != nil {
		t.Fatal(err)
	}
	h.run("delete", "keep", "--yes").want(t, 1, "keep is locked")
}

func TestSet(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.run("set", "box").want(t, 0, "auto-pause  after 30 idle minutes (account default)", "auto-wake   on (account default)")
	h.run("set", "box", "--idle", "10", "--auto-wake", "off").want(t, 0, "Updated box.", "after 10 idle minutes (set on this machine)", "off (set on this machine)")
	if b := lastBody(t, h.fb, "PATCH", h.patchPath()); b["idle_pause_minutes"] != float64(10) || b["auto_wake"] != false {
		t.Fatalf("patch body = %v", b)
	}
	h.run("set", "box", "--idle", "never").want(t, 0, "never (set on this machine)")
	h.run("set", "box", "--idle", "default", "--auto-wake", "default").want(t, 0, "(account default)")
	b := lastBody(t, h.fb, "PATCH", h.patchPath())
	if v, ok := b["idle_pause_minutes"]; !ok || v != nil {
		t.Fatalf("default did not send null: %v", b)
	}
	if v, ok := b["auto_wake"]; !ok || v != nil {
		t.Fatalf("default did not send null: %v", b)
	}
	h.run("set", "box", "--idle", "15").want(t, 2, "--idle is 10, 20")
	h.run("set", "box", "--auto-wake", "maybe").want(t, 2, "on, off or default")
}

func (h *harness) patchPath() string {
	for _, r := range h.fb.Requests() {
		if r.Method == "PATCH" {
			return r.Path
		}
	}
	return ""
}

func TestTransientErrorIsRetried(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.fb.Inject(fakebruny.Fault{Method: "GET", Path: "/v1/vms", Status: 503, Code: "host_unreachable", Message: "busy", RetryAfter: "0"})
	h.run("list").want(t, 0, "box")
	h.fb.Inject(fakebruny.Fault{Method: "POST", Path: "/v1/vms/*", Status: 409, Code: "host_updating", Message: "The host is updating; try again in a minute."})
	h.run("pause", "box").want(t, 1, "The host is updating")
}

func TestUnauthenticatedSavedKey(t *testing.T) {
	h := newHarness(t)
	p := filepath.Join(h.home, ".bruny", "config.json")
	if err := config.Save(p, &config.Config{APIKey: "abx_revoked"}); err != nil {
		t.Fatal(err)
	}
	h.run("list").want(t, 1, `Run "bruny login" to sign in again`)
}

func TestParseInterspersed(t *testing.T) {
	h := newHarness(t)
	e := &env{io: &IO{Stdout: &bytes.Buffer{}}}
	_ = h
	fs := newFlags("create")
	size := fs.String("size", "", "")
	pos, err := parse(e, "create", fs, []string{"box", "--size", "large", "--", "--not-a-flag"})
	if err != nil {
		t.Fatal(err)
	}
	if *size != "large" || len(pos) != 2 || pos[0] != "box" || pos[1] != "--not-a-flag" {
		t.Fatalf("pos=%v size=%q", pos, *size)
	}
}

// Regression (review): Ctrl+C must end login even when the piped stdin
// never reaches EOF, and the device prompt must give up too.
func TestInterruptDuringBlockedReads(t *testing.T) {
	h := newHarness(t)
	pr, pw := io.Pipe()
	defer pw.Close()
	// signal.NotifyContext cancels (context.Canceled) on Ctrl+C.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	var out, errb bytes.Buffer
	cio := &IO{
		Stdin: pr, Stdout: &out, Stderr: &errb,
		Getenv:           func(k string) string { return h.env[k] },
		StdinIsTerminal:  func() bool { return false },
		StdoutIsTerminal: func() bool { return false },
		StderrIsTerminal: func() bool { return false },
		HTTPClient:       h.fb.Client(),
	}
	if code := Main(ctx, []string{"login"}, cio); code != ExitInterrupt {
		t.Fatalf("login with an open pipe: exit %d, stderr %s", code, errb.String())
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel2)
	cio.StdinIsTerminal = func() bool { return true }
	cio.ReadSecret = func(ctx context.Context, _ string) (string, error) { <-ctx.Done(); return "", ctx.Err() }
	if code := Main(ctx2, []string{"login", "--no-browser"}, cio); code != ExitInterrupt {
		t.Fatalf("device login: exit %d", code)
	}
}

// Regression (review): the key must never be sent over plain http, from
// any source, and an empty /me must not validate a key.
func TestPlainHTTPURLRefused(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.env["BRUNY_URL"] = "http://bruny.example"
	h.run("list").want(t, 1, "https://")
	h.env["BRUNY_URL"] = h.fb.URL
	h.fb.Inject(fakebruny.Fault{Method: "GET", Path: "/v1/me", Status: 204})
	h.run("login", "--api-key", testKey).want(t, 1, "did not identify an account")
}

// Regression (re-review #3): a config holding only a case-variant key
// ("API_KEY") must be scrubbed by logout, checked on disk.
func TestLogoutScrubsCaseVariantKey(t *testing.T) {
	h := newHarness(t)
	p := filepath.Join(h.home, ".bruny", "config.json")
	if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	if err := winsec.WriteFileAtomic(p, []byte(`{"API_KEY":"abx_upper","Api_Key":"abx_mixed","future":1}`), true); err != nil {
		t.Fatal(err)
	}
	h.run("logout").want(t, 0, "Signed out")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "api_key") || strings.Contains(string(b), "abx_") || !strings.Contains(string(b), `"future"`) {
		t.Fatalf("config after logout:\n%s", b)
	}
	h.run("logout").want(t, 0, "not signed in")
}

// Regression (re-review #5): an obsolete http address in the config must
// not block logout, and login --url https://… must replace it.
func TestHTTPConfigURLDoesNotBlockLogoutOrLogin(t *testing.T) {
	h := newHarness(t)
	delete(h.env, "BRUNY_URL")
	p := filepath.Join(h.home, ".bruny", "config.json")
	if err := config.Save(p, &config.Config{APIKey: testKey, URL: "http://old.example"}); err != nil {
		t.Fatal(err)
	}
	h.run("list").want(t, 1, "https://")
	h.run("logout").want(t, 0, "Signed out")
	if c, _ := config.Load(p); c.APIKey != "" {
		t.Fatal("logout kept the key")
	}
	if err := config.Save(p, &config.Config{APIKey: "abx_old", URL: "http://old.example"}); err != nil {
		t.Fatal(err)
	}
	h.run("login", "--url", h.fb.URL, "--api-key", testKey).want(t, 0, "Welcome to Bruny!")
	c, _ := config.Load(p)
	if c.URL != h.fb.URL || c.APIKey != testKey {
		t.Fatalf("config after login --url: %+v", c)
	}
	h.run("whoami").want(t, 0, "jane@example.com")
}

// Regression (re-review #2): logout scrubs a credential stored as
// "apiKey" (camelCase), alone or next to "api_key", end to end through
// Main, and keeps unrelated unknown fields.
func TestLogoutScrubsCamelCaseAPIKey(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"apiKey only", `{"apiKey":"abx_camel","future":1}`},
		{"api_key and apiKey", `{"api_key":"` + testKey + `","apiKey":"abx_camel","future":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			p := filepath.Join(h.home, ".bruny", "config.json")
			if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
				t.Fatal(err)
			}
			if err := winsec.WriteFileAtomic(p, []byte(tc.body), true); err != nil {
				t.Fatal(err)
			}
			h.run("logout").want(t, 0, "Signed out")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			low := strings.ToLower(string(b))
			if strings.Contains(low, "apikey") || strings.Contains(low, "api_key") || strings.Contains(string(b), "abx_") || !strings.Contains(string(b), `"future"`) {
				t.Fatalf("config after logout:\n%s", b)
			}
			h.run("logout").want(t, 0, "not signed in")
		})
	}
}

// Regression (re-review #4): an interactive login against a plain-http
// address fails before any request (no device code is fetched) and
// before a sign-in link is opened or printed. login --url https://...
// still recovers.
func TestInteractiveLoginRefusesHTTPBeforeNetwork(t *testing.T) {
	for _, src := range []string{"env", "config"} {
		t.Run(src, func(t *testing.T) {
			h := newHarness(t)
			h.tty = true
			h.secrets = []string{testKey}
			if src == "env" {
				h.env["BRUNY_URL"] = "http://bruny.example"
			} else {
				delete(h.env, "BRUNY_URL")
				p := filepath.Join(h.home, ".bruny", "config.json")
				if err := config.Save(p, &config.Config{URL: "http://bruny.example"}); err != nil {
					t.Fatal(err)
				}
			}
			before := len(h.fb.Requests())
			r := h.run("login")
			if out := h.sent(); len(out) != 0 {
				t.Fatalf("requests were sent: %v", out)
			}
			r.want(t, 1, "https://")
			if strings.Contains(r.stderr, "/device/auth") || strings.Contains(r.stderr, "sign-in code") || strings.Contains(r.stderr, "API key: ") {
				t.Fatalf("sign-in started:\n%s", r.stderr)
			}
			if len(h.opened) != 0 {
				t.Fatalf("browser opened %v", h.opened)
			}
			if n := len(h.fb.Requests()) - before; n != 0 {
				t.Fatalf("%d requests were sent", n)
			}
			if src == "config" {
				h.run("login", "--url", h.fb.URL).want(t, 0, "Welcome to Bruny!")
			}
		})
	}
}
