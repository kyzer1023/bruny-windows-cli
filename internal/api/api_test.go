package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

const key = "abx_test_key"

func newClient(t *testing.T, fb *fakebruny.Server, k string) *api.Client {
	t.Helper()
	c := api.New(fb.URL, k, "bruny-cli/test")
	c.HTTP = fb.Client()
	c.RetryBase = time.Millisecond
	return c
}

func fast() api.Waiter {
	return api.Waiter{Wait: 1, MinInterval: time.Millisecond, Timeout: 5 * time.Second}
}

func TestErrorEnvelopeAndAuth(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	ctx := context.Background()

	_, err := newClient(t, fb, "abx_wrong").Me(ctx)
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != 401 || ae.Code != "unauthenticated" || ae.Message != "Sign in to continue." {
		t.Fatalf("Me with a bad key: %#v", err)
	}
	me, err := newClient(t, fb, key).Me(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if me.Account.DisplayName() != "Personal" || me.User.Email != "jane@example.com" {
		t.Fatalf("me = %+v", me)
	}
	r := fb.Requests()[len(fb.Requests())-1]
	if !r.Authorized || r.UserAgent != "bruny-cli/test" {
		t.Fatalf("request headers: %+v", r)
	}
}

func TestNonJSONErrorBody(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	// The real API answers 405 with an empty body (SPEC §2.4).
	fb.Inject(fakebruny.Fault{Method: "GET", Path: "/v1/me", Status: 405})
	_, err := newClient(t, fb, key).Me(context.Background())
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != 405 || ae.Code != "http_405" || !strings.Contains(ae.Error(), "405") {
		t.Fatalf("got %#v", err)
	}
}

func TestRetryOn503WithRetryAfterForGET(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.Inject(fakebruny.Fault{Method: "GET", Path: "/v1/me", Status: 503, Code: "host_unreachable", Message: "try again", RetryAfter: "0", Count: 2})
	if _, err := newClient(t, fb, key).Me(context.Background()); err != nil {
		t.Fatalf("Me after two 503s: %v", err)
	}
	n := 0
	for _, r := range fb.Requests() {
		if r.Path == "/v1/me" {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("attempts = %d, want 3", n)
	}
}

func TestNoRetryForNonIdempotentPOST(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	id := fb.AddVM("box", "default-4g")
	fb.Inject(fakebruny.Fault{Method: "POST", Path: "/v1/vms/*", Status: 503, Code: "host_unreachable", Message: "down"})
	_, err := newClient(t, fb, key).Action(context.Background(), id, api.ActionStop)
	if !api.IsCode(err, "host_unreachable") {
		t.Fatalf("got %v", err)
	}
	n := 0
	for _, r := range fb.Requests() {
		if r.Method == "POST" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("POST attempts = %d, want 1", n)
	}
}

func TestCreateRetryIsIdempotent(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	c := newClient(t, fb, key)
	ctx := context.Background()
	req := api.CreateVMRequest{Name: "box", Region: "kul1", Plan: "default-4g", Image: "debian-13-desktop", AgentLogins: true}
	k := api.NewIdempotencyKey()
	r1, err := c.CreateVM(ctx, req, k)
	if err != nil {
		t.Fatal(err)
	}
	// Same key again (as a retry after a lost response would do): same
	// machine, no second one.
	r2, err := c.CreateVM(ctx, req, k)
	if err != nil {
		t.Fatal(err)
	}
	if r1.VM.ID != r2.VM.ID || fb.VMCount() != 1 {
		t.Fatalf("replay created a second machine: %s vs %s (count %d)", r1.VM.ID, r2.VM.ID, fb.VMCount())
	}
	// The client retries a 503 on create because it carries the key.
	fb.Inject(fakebruny.Fault{Method: "POST", Path: "/v1/vms", Status: 503, Code: "busy", Message: "busy"})
	req.Name = "box2"
	if _, err := c.CreateVM(ctx, req, api.NewIdempotencyKey()); err != nil {
		t.Fatalf("create after a 503: %v", err)
	}
	if fb.VMCount() != 2 {
		t.Fatalf("count = %d", fb.VMCount())
	}
	// A reused key with a different body is refused.
	req.Name = "box3"
	if _, err := c.CreateVM(ctx, req, k); !api.IsCode(err, "idempotency_key_reused") {
		t.Fatalf("got %v", err)
	}
}

func TestIdempotencyKeyFormat(t *testing.T) {
	k := api.NewIdempotencyKey()
	if len(k) != 36 || k[14] != '4' || strings.Count(k, "-") != 4 {
		t.Fatalf("key %q is not a v4 UUID", k)
	}
	if k == api.NewIdempotencyKey() {
		t.Fatal("keys repeat")
	}
}

func TestPagination(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.MaxPage = 2
	for i := 0; i < 5; i++ {
		fb.AddVM(fmt.Sprintf("m%d", i), "default-4g")
	}
	vms, err := newClient(t, fb, key).ListVMs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vms) != 5 || vms[0].Name != "m4" || vms[4].Name != "m0" {
		names := []string{}
		for _, v := range vms {
			names = append(names, v.Name)
		}
		t.Fatalf("got %v", names)
	}
	var cursors []string
	for _, r := range fb.Requests() {
		if r.Path == "/v1/vms" {
			cursors = append(cursors, r.Query)
		}
	}
	if len(cursors) != 3 || !strings.Contains(cursors[1], "cursor=cur_2") {
		t.Fatalf("queries = %v", cursors)
	}
}

func TestWaitOperationLongPolls(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.OpDuration = 80 * time.Millisecond
	fb.WaitUnit = 20 * time.Millisecond
	c := newClient(t, fb, key)
	ctx := context.Background()
	id := fb.AddVM("box", "default-4g")
	res, err := c.Action(ctx, id, api.ActionStop)
	if err != nil {
		t.Fatal(err)
	}
	ticks := 0
	w := fast()
	w.Tick = func(time.Duration) { ticks++ }
	op, err := c.WaitOperation(ctx, res.Operation, w)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != "succeeded" || ticks == 0 {
		t.Fatalf("op = %+v ticks=%d", op, ticks)
	}
	for _, r := range fb.Requests() {
		if strings.HasPrefix(r.Path, "/v1/operations/") && r.Query != "wait=1" {
			t.Fatalf("operation polled without ?wait: %q", r.Query)
		}
	}
	v, _ := c.GetVM(ctx, id)
	if v.Status != "stopped" || v.DisplayStatus() != "paused" {
		t.Fatalf("vm = %s / %s", v.Status, v.DisplayStatus())
	}
}

func TestWaitOperationFailure(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.FailNextOp = "The host ran out of room."
	c := newClient(t, fb, key)
	id := fb.AddVM("box", "default-4g")
	res, _ := c.Action(context.Background(), id, api.ActionStop)
	_, err := c.WaitOperation(context.Background(), res.Operation, fast())
	if err == nil || err.Error() != "The host ran out of room." {
		t.Fatalf("got %v", err)
	}
}

func TestWaitOperationTimeout(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.OpDuration = time.Hour
	c := newClient(t, fb, key)
	id := fb.AddVM("box", "default-4g")
	res, _ := c.Action(context.Background(), id, api.ActionStop)
	w := fast()
	w.Timeout = 50 * time.Millisecond
	if _, err := c.WaitOperation(context.Background(), res.Operation, w); !errors.Is(err, api.ErrWaitTimeout) {
		t.Fatalf("got %v", err)
	}
}

func TestTrialPlanAndLockedErrors(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.Trial = true
	c := newClient(t, fb, key)
	ctx := context.Background()
	_, err := c.CreateVM(ctx, api.CreateVMRequest{Region: "kul1", Plan: "tiny-2g", Image: "debian-13-desktop"}, api.NewIdempotencyKey())
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != 402 || ae.Code != "trial_type" {
		t.Fatalf("got %#v", err)
	}
	id := fb.AddVM("box", "default-4g")
	if _, err := c.PatchVM(ctx, id, map[string]any{"locked": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteVM(ctx, id); !api.IsCode(err, "machine_locked") {
		t.Fatalf("got %v", err)
	}
}

func TestUnknownEndpoint404(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	_, err := newClient(t, fb, key).GetOperation(context.Background(), "nope", 0)
	if !api.IsCode(err, "not_found") {
		t.Fatalf("got %v", err)
	}
}

// Regression (review): a repeated cursor must fail, not return a partial
// list that ref resolution would trust.
func TestRepeatedCursorIsAnError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := r.URL.Query().Get("cursor")
		next := map[string]string{"": "a", "a": "b", "b": "a"}[cur]
		fmt.Fprintf(w, `{"items":[{"id":"%s-id","name":"m-%s"}],"next_cursor":%q}`, cur, cur, next)
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "t")
	c.HTTP = srv.Client()
	if _, err := c.ListVMs(context.Background()); err == nil || !strings.Contains(err.Error(), "repeated") {
		t.Fatalf("got %v", err)
	}
}

// Regression (review): never follow a redirect to another origin or to
// http with the bearer key.
func TestRedirectDowngradeRefused(t *testing.T) {
	var leaked bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = true
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "t")
	c.HTTP = srv.Client()
	_, err := c.Me(context.Background())
	if !errors.Is(err, api.ErrUnsafeRedirect) || leaked {
		t.Fatalf("err=%v leaked=%v", err, leaked)
	}
}

// Regression (re-review #3): replacing Client.HTTP with a plain
// http.Client (Go's default redirect policy) must not let the key follow
// an https->http same-host redirect or a cross-origin one. A caller's own
// CheckRedirect still runs for redirects the guard allows.
func TestReplacedHTTPClientStillRefusesUnsafeRedirects(t *testing.T) {
	var leaked int
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked++
		}
		w.Write([]byte(`{}`))
	}))
	defer plain.Close()
	var target string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me":
			http.Redirect(w, r, target, http.StatusFound)
		case "/v1/same":
			fmt.Fprint(w, `{"account":{"id":"a"},"user":{"email":"e@x"}}`)
		}
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	plainURL, _ := url.Parse(plain.URL)
	// Same host and port as the TLS server, but plain http.
	downgrade := "http://" + srvURL.Host + "/v1/me"
	for _, tc := range []struct{ name, to string }{
		{"cross origin", plain.URL + "/v1/me"},
		{"https to http, same host", downgrade},
		{"same host, other port", "https://" + srvURL.Hostname() + ":" + plainURL.Port() + "/v1/me"},
	} {
		target = tc.to
		c := api.New(srv.URL, key, "t")
		c.Retries = 0
		c.HTTP = &http.Client{Transport: srv.Client().Transport} // default CheckRedirect
		_, err := c.Me(context.Background())
		if !errors.Is(err, api.ErrUnsafeRedirect) {
			t.Errorf("%s: err=%v", tc.name, err)
		}
	}
	if leaked != 0 {
		t.Fatalf("the API key reached the plain-http server %d times", leaked)
	}

	// A same-origin redirect is followed, and the caller's CheckRedirect
	// is consulted for it.
	target = srv.URL + "/v1/same"
	var consulted bool
	c := api.New(srv.URL, key, "t")
	c.HTTP = &http.Client{Transport: srv.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		consulted = true
		return nil
	}}
	if _, err := c.Me(context.Background()); err != nil || !consulted {
		t.Fatalf("same-origin redirect: err=%v consulted=%v", err, consulted)
	}
}

// Regression (final review #1): a caller CheckRedirect that rewrites
// req.URL after the guard approved it (to another origin, or to plain
// http on the same host) and returns nil is still refused, and the key
// never reaches the rewritten destination.
func TestCallerCheckRedirectCannotRewriteDestination(t *testing.T) {
	var leaked int
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked++
		}
		fmt.Fprint(w, `{"account":{"id":"a"},"user":{"email":"e@x"}}`)
	}))
	defer plain.Close()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked++
		}
		fmt.Fprint(w, `{"account":{"id":"a"},"user":{"email":"e@x"}}`)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/me" {
			http.Redirect(w, r, "/v1/me2", http.StatusFound) // same origin: allowed
			return
		}
		fmt.Fprint(w, `{"account":{"id":"a"},"user":{"email":"e@x"}}`)
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	for _, to := range []string{
		plain.URL + "/v1/me",               // http, other origin (loopback)
		"http://" + srvURL.Host + "/v1/me", // http, same host and port
		other.URL + "/v1/me",               // https, other port
		"http://bruny.invalid/v1/me",       // http, non-loopback
	} {
		dest, _ := url.Parse(to)
		c := api.New(srv.URL, key, "t")
		c.Retries = 0
		c.HTTP = &http.Client{Transport: srv.Client().Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.URL = dest
			req.Host = dest.Host
			return nil
		}}
		if _, err := c.Me(context.Background()); !errors.Is(err, api.ErrUnsafeRedirect) {
			t.Errorf("rewrite to %s: err=%v", to, err)
		}
	}

	// (a) The callback also rewrites the original request's URL in place
	// (via[0].URL), so a guard that re-read via[0] would see a match.
	otherURL, _ := url.Parse(other.URL)
	c := api.New(srv.URL, key, "t")
	c.Retries = 0
	c.HTTP = &http.Client{Transport: srv.Client().Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		via[0].URL.Host = otherURL.Host
		req.URL.Host = otherURL.Host
		req.Host = otherURL.Host
		return nil
	}}
	if _, err := c.Me(context.Background()); !errors.Is(err, api.ErrUnsafeRedirect) {
		t.Errorf("via[0] and req rewritten: err=%v", err)
	}

	// (b) The callback clears req.URL: refused, no panic.
	c = api.New(srv.URL, key, "t")
	c.Retries = 0
	c.HTTP = &http.Client{Transport: srv.Client().Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		req.URL = nil
		return nil
	}}
	if _, err := c.Me(context.Background()); !errors.Is(err, api.ErrUnsafeRedirect) {
		t.Errorf("req.URL cleared: err=%v", err)
	}

	if leaked != 0 {
		t.Fatalf("the API key reached a rewritten destination %d times", leaked)
	}
}

// Regression (review): the wait cap bounds an in-flight long poll too.
func TestWaitDeadlineBoundsInFlightPoll(t *testing.T) {
	fb := fakebruny.New(key)
	defer fb.Close()
	fb.OpDuration = time.Hour
	fb.WaitUnit = time.Second // a ?wait=20 poll would block 20 s
	c := newClient(t, fb, key)
	id := fb.AddVM("box", "default-4g")
	res, _ := c.Action(context.Background(), id, api.ActionStop)
	start := time.Now()
	_, err := c.WaitOperation(context.Background(), res.Operation, api.Waiter{Wait: 20, Timeout: 300 * time.Millisecond})
	if !errors.Is(err, api.ErrWaitTimeout) || time.Since(start) > 3*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

// Regression (re-review #6): api.New callers cannot send the key over
// plain http to a non-loopback host; loopback http stays usable.
func TestBearerOnlyOverHTTPSOrLoopback(t *testing.T) {
	c := api.New("http://bruny.invalid", key, "t")
	if _, err := c.Me(context.Background()); !api.IsCode(err, "insecure_url") {
		t.Fatalf("plain http: %v", err)
	}
	var auth string
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		fmt.Fprint(w, `{"account":{"id":"a","kind":"personal"},"user":{"email":"e@example.com"}}`)
	}))
	defer local.Close()
	if _, err := api.New(local.URL, key, "t").Me(context.Background()); err != nil || auth != "Bearer "+key {
		t.Fatalf("loopback http: %v auth=%q", err, auth)
	}
	for raw, want := range map[string]bool{
		"https://app.bruny.dev": true, "http://localhost:8080": true, "http://127.0.0.1": true,
		"http://[::1]:9": true, "http://app.bruny.dev": false, "http://10.0.0.1": false, "ftp://x": false,
	} {
		u, _ := url.Parse(raw)
		if api.BearerAllowed(u) != want {
			t.Errorf("BearerAllowed(%s) = %v", raw, !want)
		}
	}
}

// Regression (re-review #7): a final 3xx (here without Location) is an
// error, so delete cannot "succeed" without a 2xx.
func TestFinal3xxIsNotSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	c := api.New(srv.URL, key, "t")
	c.HTTP = srv.Client()
	if _, err := c.DeleteVM(context.Background(), "x"); !api.IsCode(err, "http_302") {
		t.Fatalf("got %v", err)
	}
}
