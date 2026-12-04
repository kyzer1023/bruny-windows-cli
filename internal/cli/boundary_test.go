package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginStopsOnMissingDeviceCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/device/codes" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"expires_at":"2026-12-05T12:00:00Z"}`)
	}))
	defer server.Close()
	configPath := filepath.Join(t.TempDir(), "config.json")
	var stdout, stderr bytes.Buffer
	code := Main(t.Context(), []string{"login"}, &IO{
		Stdout:          &stdout,
		Stderr:          &stderr,
		StdinIsTerminal: func() bool { return true },
		Getenv: func(k string) string {
			return map[string]string{"BRUNY_URL": server.URL, "BRUNY_CONFIG": configPath}[k]
		},
		OpenBrowser: func(string) error {
			t.Error("opened the browser without a device code")
			return nil
		},
		ReadSecret: func(context.Context, string) (string, error) {
			t.Error("prompted for an API key without a device code")
			return "", context.Canceled
		},
	})
	if code != ExitError || !strings.Contains(stderr.String(), "six-digit sign-in code") {
		t.Fatalf("login exit %d, stderr %q", code, stderr.String())
	}
}

func TestVersionRejectsUnexpectedArgument(t *testing.T) {
	h := newHarness(t)
	for _, command := range []string{"version", "--version"} {
		got := h.run(command, "extra")
		got.want(t, ExitUsage, "version takes no arguments")
		if got.stdout != "" {
			t.Errorf("%s stdout = %q", command, got.stdout)
		}
	}
}

func TestLoginRejectsEmptyExplicitOptionsBeforeNetwork(t *testing.T) {
	for _, option := range []string{"--url", "--api-key"} {
		t.Run(option, func(t *testing.T) {
			h := newHarness(t)
			h.tty = true
			h.secrets = []string{testKey}
			h.run("login", option, "").want(t, ExitUsage, option+" requires a value")
			if len(h.sent()) != 0 || len(h.opened) != 0 {
				t.Fatal("login contacted the server or opened the browser")
			}
		})
	}
}

func TestJSONListOnlyRequestsMachines(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.run("list", "--json").want(t, ExitOK, "box")
	if requests := h.fb.SortedPaths(); len(requests) != 1 || requests[0] != "GET /v1/vms" {
		t.Fatalf("list --json reached %v", requests)
	}
}

func TestExecDisplaysCloseReasonOnOneLine(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	got := h.run("exec", "box", "close 4003 Paused by owner.\nTry later.")
	got.want(t, ExitError, `the machine paused: Paused by owner.\nTry later.`)
	if strings.Count(got.stderr, "\n") != 1 {
		t.Errorf("exec stderr contains an extra line: %q", got.stderr)
	}
}
