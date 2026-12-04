package update

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReleaseHTTPSRedirects(t *testing.T) {
	var targetGets atomic.Int32
	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetGets.Add(1)
		fmt.Fprintln(w, "v0.6.3")
	})
	unrelated := httptest.NewTLSServer(targetHandler)
	defer unrelated.Close()
	plainHTTP := httptest.NewServer(targetHandler)
	defer plainHTTP.Close()

	for _, tc := range []struct {
		name      string
		locations []string
		allowed   bool
	}{
		{"same-origin HTTPS", []string{"/stable/VERSION"}, true},
		{"unrelated HTTPS port", []string{unrelated.URL + "/VERSION"}, false},
		{"unrelated HTTPS port after same-origin hop", []string{"/continue", unrelated.URL + "/VERSION"}, false},
		{"HTTPS downgrade to loopback HTTP", []string{plainHTTP.URL + "/VERSION"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var originGets atomic.Int32
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hop := int(originGets.Add(1)) - 1
				if hop < len(tc.locations) {
					http.Redirect(w, r, tc.locations[hop], http.StatusFound)
					return
				}
				fmt.Fprintln(w, "v0.6.3")
			}))
			defer origin.Close()
			source, err := newSource(origin.URL)
			if err != nil {
				t.Fatal(err)
			}
			// Trust the httptest certificates without changing the client's redirect policy.
			source.client.Transport = origin.Client().Transport
			before := targetGets.Load()
			got, err := source.read(t.Context(), "VERSION", 1024)
			wantOriginGets := len(tc.locations)
			if tc.allowed {
				wantOriginGets++
				if err != nil || string(got) != "v0.6.3\n" {
					t.Errorf("read through same-origin HTTPS redirect = %q, %v", got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "configured release origin") {
				t.Errorf("read through blocked redirect = %q, %v", got, err)
			}
			if got := originGets.Load(); int(got) != wantOriginGets {
				t.Errorf("origin requests = %d, want %d", got, wantOriginGets)
			}
			if got := targetGets.Load() - before; got != 0 {
				t.Errorf("blocked destination received %d requests, want zero", got)
			}
		})
	}
}

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestReleaseRedirectOrigins(t *testing.T) {
	const (
		mirror = "https://mirror.example/cli"
		object = "https://objects.githubusercontent.com/VERSION"
		asset  = "https://release-assets.githubusercontent.com:443/VERSION"
	)
	for _, tc := range []struct {
		name      string
		base      string
		locations []string
		allowed   bool
	}{
		{"HTTPS implicit and explicit default ports", mirror, []string{"https://MIRROR.example:443/VERSION"}, true},
		{"HTTP implicit and explicit default ports", "http://localhost:80/cli", []string{"http://LOCALHOST/VERSION"}, true},
		{"different hostname on the same port", mirror, []string{"https://other.example/VERSION"}, false},
		{"different scheme at the same port", "http://localhost:443/cli", []string{"https://localhost/VERSION"}, false},
		{"explicit empty URL credentials", mirror, []string{"https://@mirror.example/VERSION"}, false},
		{"both GitHub asset hosts and back to the original origin", defaultBase, []string{object, asset, defaultBase + "/stable/VERSION"}, true},
		{"explicit GitHub default port with trailing slash", "https://GITHUB.COM:0443/owner/repo/releases/latest/download/", []string{asset}, true},
		{"explicit empty GitHub port", "https://github.com:/owner/repo/releases/latest/download", []string{asset}, false},
		{"tagged GitHub release", "https://github.com/owner/the_repo.dev/releases/download/v1.2.3-rc.1+build", []string{object}, true},
		{"tagged GitHub release with trailing slash", "https://github.com/owner/repo/releases/download/v1/", []string{asset}, true},
		{"GitHub raw path can redirect within its origin", "https://github.com/owner/repo/raw/main", []string{"/owner/repo/raw/stable/VERSION"}, true},
		{"GitHub raw path cannot redirect to CDN", "https://github.com/owner/repo/raw/main", []string{object}, false},
		{"GitHub raw path cannot gain CDN access through an origin hop", "https://github.com/owner/repo/raw/main", []string{defaultBase + "/VERSION", object}, false},
		{"GitHub release path with two trailing slashes", defaultBase + "//", []string{object}, false},
		{"GitHub release path with extra segment", defaultBase + "/extra", []string{object}, false},
		{"GitHub release path with mixed-case route", "https://github.com/owner/repo/Releases/latest/download", []string{object}, false},
		{"GitHub release path with empty repo", "https://github.com/owner//releases/latest/download", []string{object}, false},
		{"GitHub release path with missing tag", "https://github.com/owner/repo/releases/download/", []string{object}, false},
		{"GitHub release path with traversal", "https://github.com/owner/discard/../repo/releases/latest/download", []string{object}, false},
		{"GitHub release path with dot repo", "https://github.com/owner/./releases/latest/download", []string{object}, false},
		{"GitHub release path with dot-dot tag", "https://github.com/owner/repo/releases/download/..", []string{object}, false},
		{"GitHub release path with escaped traversal", "https://github.com/owner/discard/%2e%2E/repo/releases/latest/download", []string{object}, false},
		{"GitHub release path with escaped dot repo", "https://github.com/owner/%2e/releases/latest/download", []string{object}, false},
		{"GitHub release path with escaped route", "https://github.com/owner/repo/%72eleases/latest/download", []string{object}, false},
		{"GitHub release tag with escaped slash", "https://github.com/owner/repo/releases/download/v1%2fbranch", []string{object}, false},
		{"GitHub release tag with escaped backslash", "https://github.com/owner/repo/releases/download/v1%5Cbranch", []string{object}, false},
		{"GitHub release tag with double-escaped slash", "https://github.com/owner/repo/releases/download/v1%252fbranch", []string{object}, false},
		{"GitHub release path with literal backslash", `https://github.com/owner\repo/releases/latest/download`, []string{object}, false},
		{"GitHub asset host cannot act as the originating GitHub release source", object, []string{asset}, false},
		{"mirror cannot redirect to GitHub asset host", mirror, []string{object}, false},
		{"nondefault GitHub source port", "https://github.com:444/owner/repo/releases/latest/download", []string{object}, false},
		{"nondefault GitHub asset port", defaultBase, []string{"https://objects.githubusercontent.com:444/VERSION"}, false},
		{"GitHub asset host suffix", defaultBase, []string{"https://objects.githubusercontent.com.example/VERSION"}, false},
		{"GitHub asset host Unicode lookalike", defaultBase, []string{"https://object\u017f.githubusercontent.com/VERSION"}, false},
		{"unrelated HTTPS after GitHub asset hop", defaultBase, []string{object, "https://other.example/VERSION"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := newSource(tc.base)
			if err != nil {
				t.Fatal(err)
			}
			var requested []string
			source.client.Transport = releaseTransport(func(req *http.Request) (*http.Response, error) {
				if req.Referer() != "" || req.Header.Get("Authorization") != "" || req.Header.Get("Proxy-Authorization") != "" {
					t.Errorf("download sent credentials or a referrer to %s", req.URL.Host)
				}
				hop := len(requested)
				requested = append(requested, req.URL.String())
				res := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("v0.6.3"))}
				if hop < len(tc.locations) {
					res.StatusCode = http.StatusFound
					res.Header.Set("Location", tc.locations[hop])
				}
				return res, nil
			})
			got, err := source.read(t.Context(), "VERSION", 1024)
			wantRequests := len(tc.locations)
			if tc.allowed {
				wantRequests++
				if err != nil || string(got) != "v0.6.3" {
					t.Errorf("read through allowed redirect = %q, %v", got, err)
				}
			} else if err == nil {
				t.Errorf("read through blocked redirect = %q, want an error", got)
			}
			if len(requested) != wantRequests {
				t.Errorf("got %d requests %v, want %d", len(requested), requested, wantRequests)
			}
		})
	}
}
