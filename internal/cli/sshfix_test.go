package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/sshcfg"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// Regression (review #8): "ssh --stdio" interrupted while waking the
// machine exits 255 (OpenSSH's connection-failure status), not 130, with
// one diagnostic on stderr and nothing on stdout.
func TestSSHStdioCancelledDuringWakeExits255(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	id := h.fb.AddVM("box", "default-4g")
	h.fb.SetVMStatus(id, "stopped", true)
	h.fb.OpDuration = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.ctx = ctx
	time.AfterFunc(300*time.Millisecond, cancel)
	r := h.run("ssh", "box", "--stdio")
	if r.code != ExitProxy {
		t.Fatalf("exit %d, want %d\nstderr: %s", r.code, ExitProxy, r.stderr)
	}
	if r.stdout != "" {
		t.Fatalf("stdout %q", r.stdout)
	}
	lines := strings.Split(strings.TrimSpace(r.stderr), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "Stopped waiting") {
		t.Fatalf("want one diagnostic, got %q", r.stderr)
	}
}

// Regression (review #8): interrupted while retrying the tunnel, also 255
// and one "bruny: interrupted" line.
func TestSSHStdioCancelledDuringRetryExits255(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	h.fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": fakebruny.EchoTCP}
	id := h.fb.AddVM("box", "default-4g")
	h.run("ssh-config").want(t, 0)
	h.fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/tcp", Status: 503, Count: 1000})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.ctx = ctx
	time.AfterFunc(700*time.Millisecond, cancel)
	r := h.run("ssh", "box", "--stdio")
	if r.code != ExitProxy || r.stdout != "" || strings.TrimSpace(r.stderr) != "bruny: interrupted" {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// Regression (review #9): a refused upgrade is retried by HTTP status: 503
// with no body at all, and 409 port_closed.
func TestSSHStdioRetriesEmptyBody503(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	h.fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": fakebruny.EchoTCP}
	id := h.fb.AddVM("box", "default-4g")
	h.run("ssh-config").want(t, 0)
	// Empty Code: the fake answers with the bare status and no body.
	h.fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/tcp", Status: 503, Count: 2})
	h.stdin = "x"
	r := h.run("ssh", "box", "--stdio")
	r.want(t, 0)
	if r.stdout != "x" {
		t.Fatalf("stdout %q", r.stdout)
	}
	n := 0
	for _, req := range h.fb.Requests() {
		if strings.HasSuffix(req.Path, "/tcp") {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d tcp upgrade attempts, want 3", n)
	}
	// A 409 with another code is not a wake race: no retry.
	h.fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/tcp", Status: 409, Code: "conflict", Message: "No."})
	h.run("ssh", "box", "--stdio").want(t, 255, "No.")
}

func TestRetryableByStatus(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&api.Error{Status: 503}, true},
		{&api.Error{Status: 503, Code: "maintenance"}, true},
		{&api.Error{Status: 409, Code: "port_closed"}, true},
		{&api.Error{Status: 409, Code: "conflict"}, false},
		{&api.Error{Status: 404, Code: "port_closed"}, false},
		{&api.Error{Status: 502, Code: "host_unreachable"}, false},
		{fmt.Errorf("wrapped: %w", &api.Error{Status: 503}), true},
		{&noRetry{&api.Error{Status: 503}}, false},
		{&wsproto.CloseError{Code: 4001}, true},
		{&wsproto.CloseError{Code: 1011}, false},
		{context.Canceled, false},
	} {
		if got := retryable(c.err); got != c.want {
			t.Errorf("retryable(%#v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// Regression (review #10): a full refresh leaves out machines being
// deleted (still listed, desired state "deleted") and prunes their
// entries, as the resolver does.
func TestSSHConfigSkipsMachinesBeingDeleted(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	sshd := h.enableSSH()
	box := h.fb.AddVM("box", "default-4g")
	h.fb.AddVM("keep", "default-4g")
	h.run("ssh-config").want(t, 0, "(2 machines)")
	fp := h.fingerprint()
	if ok, _ := h.paths().KeyInstalled(box, fp); !ok {
		t.Fatal("box not recorded as set up")
	}

	h.fb.OpDuration = time.Minute
	h.run("delete", "box", "--yes", "--no-wait").want(t, 0)
	if v := h.fb.VM(box); v == nil || v["desired_state"] != "deleted" {
		t.Fatalf("setup: box should still be listed while deleting: %v", v)
	}
	before := len(sshd.AuthorizedKeys(box))
	r := h.run("ssh-config")
	r.want(t, 0, "(1 machine)", "ready: ssh keep")
	if strings.Contains(r.stdout, "box") {
		t.Fatalf("machine being deleted listed:\n%s", r.stdout)
	}
	if got, _ := h.paths().ConfiguredHosts(); strings.Join(got, ",") != "keep" {
		t.Fatalf("hosts %v", got)
	}
	if kh := h.knownHosts(); len(kh["box"]) != 0 || len(kh["keep"]) == 0 {
		t.Fatalf("known_hosts %v", kh)
	}
	if ok, _ := h.paths().KeyInstalled(box, fp); ok {
		t.Fatal("installed-key record for box not pruned")
	}
	if len(sshd.AuthorizedKeys(box)) != before {
		t.Fatal("tried to set up a machine being deleted")
	}
}

func (h *harness) fingerprint() string {
	h.t.Helper()
	k, err := h.paths().EnsureKey()
	if err != nil {
		h.t.Fatal(err)
	}
	return k.Fingerprint()
}

// Regression (review #4): a key regenerated after a machine was set up
// (host keys already known) is installed on the next "ssh --stdio", here
// while the machine is paused and woken by that same connection.
func TestSSHStdioReinstallsRegeneratedKey(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	sshd := h.enableSSH()
	h.fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": fakebruny.EchoTCP}
	id := h.fb.AddVM("box", "default-4g")
	h.run("ssh-config").want(t, 0, "ready: ssh box")
	old := h.publicKey()
	if len(h.knownHosts()["box"]) == 0 {
		t.Fatal("setup: no host keys")
	}

	h.fb.SetVMStatus(id, "stopped", true)
	for _, f := range []string{sshcfg.KeyFile, sshcfg.PubFile} {
		if err := os.Remove(filepath.Join(h.home, ".bruny", f)); err != nil {
			t.Fatal(err)
		}
	}
	h.stdin = "hi"
	r := h.run("ssh", "box", "--stdio")
	r.want(t, 0)
	if r.stdout != "hi" {
		t.Fatalf("stdout %q", r.stdout)
	}
	nk := h.publicKey()
	if hasKey([]ssh.PublicKey{old}, nk) {
		t.Fatal("setup: the key was not regenerated")
	}
	if !hasKey(sshd.AuthorizedKeys(id), nk) {
		t.Fatal("regenerated key not installed")
	}
	if ok, _ := h.paths().KeyInstalled(id, h.fingerprint()); !ok {
		t.Fatal("new key not recorded")
	}
	// Now recorded: the next connection goes straight to the tunnel.
	before := execCount(h.fb)
	h.stdin = "again"
	h.run("ssh", "box", "--stdio").want(t, 0)
	if execCount(h.fb) != before {
		t.Fatal("set up again although the key is recorded")
	}
}

// Regression (review #5): with USERPROFILE not the profile folder (always
// so for a test's temporary home), ssh-config says how to point ssh at
// the config it wrote, and --check warns.
func TestSSHConfigRedirectedHome(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	h.fb.AddVM("box", "default-4g")
	if !h.paths().Redirected() {
		t.Skip("the temporary home is the profile folder")
	}
	want := `ssh -F "` + filepath.Join(h.home, ".ssh", "config") + `" MACHINE`
	r := h.run("ssh-config")
	r.want(t, 0, "Note: USERPROFILE", want)
	r = h.run("ssh-config", "--check")
	r.want(t, 1, "!! home folder", want)
}

// Regression (review #12): --check reports VS Code's remote.SSH.path and
// counts a missing one as a problem.
func TestSSHConfigCheckVSCodePath(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	cfg := t.TempDir()
	h.env["APPDATA"] = cfg
	h.env["XDG_CONFIG_HOME"] = cfg
	files := sshcfg.VSCodeSettingsFiles(func(k string) string { return h.env[k] })
	if len(files) == 0 {
		t.Fatal("no VS Code settings location")
	}
	if err := os.MkdirAll(filepath.Dir(files[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(cfg, "nowhere", "ssh.exe")
	js := fmt.Sprintf("{\n  // Remote-SSH\n  %q: %q,\n}\n", "remote.SSH.path", missing)
	if err := os.WriteFile(files[0], []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("ssh-config", "--check")
	r.want(t, 1, "VS Code remote.SSH.path", missing, "!! not found (set in "+files[0]+")")

	// Regression (review #12 re-review): a file that exists but is not a
	// working OpenSSH client is a problem too; a real client is not.
	setPath := func(p string) result {
		t.Helper()
		js := fmt.Sprintf("{%q: %q}", "remote.SSH.path", p)
		if err := os.WriteFile(files[0], []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.run("ssh-config", "--check")
	}
	dummy := filepath.Join(cfg, "ssh.exe")
	if err := os.WriteFile(dummy, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := setPath(dummy)
	bad.want(t, 1, dummy, "!! ")
	sshExe := sshcfg.InboxSSH(os.Getenv)
	if _, err := os.Stat(sshExe); err != nil {
		p, err := exec.LookPath("ssh")
		if err != nil {
			t.Skip("no OpenSSH client for the usable case")
		}
		sshExe = p
	}
	// The version line under the VS Code entry.
	vsLine := func(out string) string {
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			if strings.Contains(l, sshcfg.VSCodeKind) && i+1 < len(lines) {
				return lines[i+1]
			}
		}
		t.Fatalf("no VS Code entry:\n%s", out)
		return ""
	}
	if l := vsLine(bad.stdout); !strings.Contains(l, "!! ") {
		t.Fatalf("dummy remote.SSH.path not flagged: %q", l)
	}
	good := setPath(sshExe)
	if l := vsLine(good.stdout); strings.Contains(l, "!! ") || !strings.Contains(l, "OpenSSH") {
		t.Fatalf("a working remote.SSH.path flagged: %q", l)
	}
	// Exactly the one problem fewer than with the dummy.
	if problems(t, bad.stderr) != problems(t, good.stderr)+1 {
		t.Fatalf("problem counts: dummy %q, real %q", bad.stderr, good.stderr)
	}
}

// problems reads "bruny: found N problem(s)." (0 when absent).
func problems(t *testing.T, stderr string) int {
	t.Helper()
	var n int
	if i := strings.Index(stderr, "found "); i >= 0 {
		if _, err := fmt.Sscanf(stderr[i:], "found %d", &n); err != nil {
			t.Fatalf("stderr %q: %v", stderr, err)
		}
	}
	return n
}

// Regression (review #2 re-review): "ssh-config NAME" does its remote work
// first and commits ssh_config, known_hosts and the installed-key state
// together; a "--remove NAME" that runs in the middle of that remote work
// is then undone whole by the setup (one clean serialization), never left
// as a removed stanza with stale host keys or state.
func TestSSHConfigSetupAndRemoveSerialize(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	sshd := h.enableSSH()
	id := h.fb.AddVM("alpha", "default-4g")
	h.run("ssh-config", "alpha").want(t, 0, "ready: ssh alpha")
	fp := h.fingerprint()

	consistent := func(when string, want bool) {
		t.Helper()
		hosts, _ := h.paths().ConfiguredHosts()
		inCfg := strings.Join(hosts, ",") == "alpha"
		inKH := len(h.knownHosts()["alpha"]) > 0
		inst, _ := h.paths().KeyInstalled(id, fp)
		if inCfg != want || inKH != want || inst != want {
			t.Fatalf("%s: ssh_config %v, known_hosts %v, installed %v; want all %v", when, inCfg, inKH, inst, want)
		}
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	sshd.SetBeforeExec(func(string, string) {
		once.Do(func() { close(entered); <-release })
	})
	setup := make(chan result, 1)
	go func() { setup <- h.run("ssh-config", "alpha") }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("setup never reached its remote work")
	}
	h.run("ssh-config", "--remove", "alpha").want(t, 0, "Removed alpha")
	consistent("after --remove, setup still working", false)
	close(release)
	r := <-setup
	r.want(t, 0, "ready: ssh alpha")
	consistent("after setup", true)

	// The other order: setup commits, then --remove takes it all away.
	h.run("ssh-config", "--remove", "alpha").want(t, 0)
	consistent("after a second --remove", false)
}
