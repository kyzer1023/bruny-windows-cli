//go:build windows

package testssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/config"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/sshcfg"
	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

const apiKey = "abx_t3b_test"

var (
	buildOnce sync.Once
	buildErr  error
	buildDir  string
	brunyExe  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		_ = os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

func goTool() string {
	if r := os.Getenv("GOROOT"); r != "" {
		if p := filepath.Join(r, "bin", "go.exe"); fileExists(p) {
			return p
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// bruny builds bruny.exe once, into a folder whose name has spaces and
// non-ASCII characters, as a user's profile path might.
func bruny(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		buildDir, buildErr = os.MkdirTemp("", "bruny-t3b-")
		if buildErr != nil {
			return
		}
		brunyExe = filepath.Join(buildDir, "Jane Doe café", "bruny.exe")
		cmd := exec.Command(goTool(), "build", "-o", brunyExe, "github.com/kyzer1023/bruny-windows-cli/cmd/bruny")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return brunyExe
}

// client is one OpenSSH installation under test.
type client struct {
	name, ssh, scp string
	// scpSSH is passed to scp -S ("" lets scp use its own ssh).
	scpSSH string
}

func clients(t *testing.T) []client {
	t.Helper()
	var out []client
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(sys, "OpenSSH")
	if fileExists(filepath.Join(inbox, "ssh.exe")) && fileExists(filepath.Join(inbox, "scp.exe")) {
		out = append(out, client{"Win32-OpenSSH (inbox)", filepath.Join(inbox, "ssh.exe"), filepath.Join(inbox, "scp.exe"), filepath.Join(inbox, "ssh.exe")})
	}
	seen := map[string]bool{}
	for _, p := range sshcfg.GitSSHCandidates(os.Getenv) {
		key := strings.ToLower(p)
		if seen[key] || !fileExists(p) {
			continue
		}
		seen[key] = true
		scp := filepath.Join(filepath.Dir(p), "scp.exe")
		if fileExists(scp) {
			out = append(out, client{"Git for Windows", p, scp, ""})
			break
		}
	}
	if len(out) == 0 {
		t.Fatal("no OpenSSH client found: install the inbox one (" + sshcfg.InstallHint + ") or Git for Windows")
	}
	return out
}

// env is the environment for bruny and the ssh clients: a temporary home
// (USERPROFILE redirected away from the real profile folder), the fake's
// address, and nothing inherited that could point bruny elsewhere. HOME is
// set to the same home when setHome is true and left unset otherwise: with
// -F, both clients expand "~" in Include through $HOME when it is set and
// through the profile folder when not, so bruny's Include must not depend
// on it (review #3).
func env(home, url string, setHome bool) []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "USERPROFILE", "HOME", "BRUNY_URL", "BRUNY_API_KEY", "BRUNY_CONFIG", "ATTABOX_URL", "ATTABOX_API_KEY", "ATTABOX_CONFIG":
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "USERPROFILE="+home, "BRUNY_URL="+url)
	if setHome {
		out = append(out, "HOME="+home)
	}
	return out
}

type run struct {
	code           int
	stdout, stderr string
}

func runCmd(t *testing.T, dir string, envv []string, stdin io.Reader, name string, args ...string) run {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, envv, stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if ctx.Err() != nil {
			t.Fatalf("%s %v timed out\nstdout: %s\nstderr: %s", filepath.Base(name), args, out.String(), errb.String())
		}
	}
	return run{code, out.String(), errb.String()}
}

// noWarnings fails on OpenSSH permission complaints or bruny errors.
func noWarnings(t *testing.T, what string, r run) {
	t.Helper()
	low := strings.ToLower(r.stderr)
	for _, bad := range []string{"unprotected", "bad owner", "bad permissions", "permissions", "warning", "bruny:", "host key verification failed", "permission denied"} {
		if strings.Contains(low, bad) {
			t.Fatalf("%s: stderr mentions %q:\n%s", what, bad, r.stderr)
		}
	}
}

func TestOpenSSHClients(t *testing.T) {
	exe := bruny(t)
	cls := clients(t)
	var ran []string
	for _, c := range cls {
		t.Run(c.name, func(t *testing.T) {
			for _, setHome := range []bool{false, true} {
				name := "HOME unset"
				if setHome {
					name = "HOME=redirected home"
				}
				t.Run(name, func(t *testing.T) { testClient(t, exe, c, setHome) })
			}
		})
		ran = append(ran, c.name+" ("+c.ssh+")")
	}
	t.Logf("OpenSSH clients exercised: %s", strings.Join(ran, "; "))
}

func testClient(t *testing.T, exe string, c client, setHome bool) {
	ver := runCmd(t, "", os.Environ(), nil, c.ssh, "-V")
	t.Logf("%s: %s %s", c.name, c.ssh, strings.TrimSpace(ver.stderr+ver.stdout))

	fb := fakebruny.NewHTTP(apiKey)
	t.Cleanup(fb.Close)
	root := t.TempDir()
	sshd, err := fb.EnableSSH(root)
	if err != nil {
		t.Fatal(err)
	}
	box := fb.AddVM("my-box", "default-4g")
	sleepy := fb.AddVM("sleepy-box", "default-4g")
	fb.SetVMStatus(sleepy, "stopped", true)

	base := t.TempDir()
	home := filepath.Join(base, "home dir café")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(filepath.Join(home, ".bruny", "config.json"), &config.Config{APIKey: apiKey}); err != nil {
		t.Fatal(err)
	}
	envv := env(home, fb.URL, setHome)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}

	// bruny ssh-config: the running machine is set up, the paused one is
	// left for its first ssh.
	r := runCmd(t, work, envv, nil, exe, "ssh-config")
	if r.code != 0 || !strings.Contains(r.stdout, "ready: ssh my-box") || !strings.Contains(r.stdout, "sleepy-box") {
		t.Fatalf("ssh-config: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	t.Logf("bruny ssh-config:\n%s", r.stdout)
	// The temporary home is not the profile folder: ssh-config says to
	// use -F with this ~/.ssh/config, which is exactly what the ssh runs
	// below do, with HOME set or not.
	if adv := `ssh -F "` + filepath.Join(home, ".ssh", "config") + `" MACHINE`; !strings.Contains(r.stdout, adv) {
		t.Fatalf("ssh-config does not advertise %q:\n%s", adv, r.stdout)
	}
	inc, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("~/.ssh/config: %s", strings.TrimSpace(string(inc)))
	gen, err := os.ReadFile(filepath.Join(home, ".bruny", "ssh_config"))
	if err != nil {
		t.Fatal(err)
	}
	resolvedExe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	wantProxy := `ProxyCommand "` + filepath.ToSlash(resolvedExe) + `" ssh --stdio %n`
	if !strings.Contains(string(gen), wantProxy) {
		t.Fatalf("generated config lacks %q:\n%s", wantProxy, gen)
	}
	for _, f := range []string{filepath.Join(home, ".bruny", "id_ed25519"), filepath.Join(home, ".bruny", "ssh_config"), filepath.Join(home, ".bruny", "known_hosts"), filepath.Join(home, ".ssh", "config")} {
		if err := winsec.CheckPrivate(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}

	userCfg := filepath.Join(home, ".ssh", "config")
	opts := []string{"-F", userCfg, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=60"}

	// 1. ssh my-box echo ok
	r = runCmd(t, work, envv, nil, c.ssh, append(opts, "my-box", "echo", "ok")...)
	if r.code != 0 || strings.TrimSpace(r.stdout) != "ok" {
		dbg := runCmd(t, work, envv, nil, c.ssh, append(append([]string{"-vvv"}, opts...), "my-box", "echo", "ok")...)
		t.Logf("ssh -vvv:\n%s", dbg.stderr)
		t.Fatalf("ssh my-box echo ok: exit %d\nstdout: %q\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	noWarnings(t, "ssh echo", r)

	// 2. scp both ways (legacy protocol, -O).
	up := make([]byte, 200<<10)
	_, _ = rand.Read(up)
	if err := os.WriteFile(filepath.Join(work, "upload.bin"), up, 0o600); err != nil {
		t.Fatal(err)
	}
	scpArgs := append([]string{"-O"}, opts...)
	if c.scpSSH != "" {
		scpArgs = append(scpArgs, "-S", c.scpSSH)
	}
	r = runCmd(t, work, envv, nil, c.scp, append(scpArgs, "upload.bin", "my-box:upload.bin")...)
	if r.code != 0 {
		t.Fatalf("scp upload: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	noWarnings(t, "scp upload", r)
	if got, err := os.ReadFile(filepath.Join(root, "upload.bin")); err != nil || !bytes.Equal(got, up) {
		t.Fatalf("upload differs (%d bytes, %v)", len(got), err)
	}
	down := make([]byte, 150<<10)
	_, _ = rand.Read(down)
	if err := os.WriteFile(filepath.Join(root, "download.bin"), down, 0o600); err != nil {
		t.Fatal(err)
	}
	r = runCmd(t, work, envv, nil, c.scp, append(scpArgs, "my-box:download.bin", "got.bin")...)
	if r.code != 0 {
		t.Fatalf("scp download: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	noWarnings(t, "scp download", r)
	if got, err := os.ReadFile(filepath.Join(work, "got.bin")); err != nil || !bytes.Equal(got, down) {
		t.Fatalf("download differs (%d bytes, %v)", len(got), err)
	}

	// 3. ssh -L and a real HTTP request through the forward.
	testForward(t, c, work, envv, opts)

	// 4. A paused machine: the ProxyCommand wakes it and installs the key
	// and host keys before tunnelling, so strict host key checking passes
	// on the very first connection.
	if kh, _ := sshcfg.PathsFor(home).ReadKnownHosts(); len(kh["sleepy-box"]) != 0 {
		t.Fatal("sleepy-box already has host keys")
	}
	r = runCmd(t, work, envv, nil, c.ssh, append(opts, "sleepy-box", "echo", "awake")...)
	if r.code != 0 || strings.TrimSpace(r.stdout) != "awake" {
		t.Fatalf("ssh sleepy-box: exit %d\nstdout: %q\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	noWarnings(t, "ssh paused machine", r)
	woke := false
	for _, q := range fb.Requests() {
		if q.Method == "POST" && q.Path == "/v1/vms/"+sleepy+"/wake" {
			woke = true
		}
	}
	if !woke {
		t.Fatal("the paused machine was not woken")
	}
	if len(sshd.AuthorizedKeys(sleepy)) != 1 || len(sshd.AuthorizedKeys(box)) != 1 {
		t.Fatalf("authorized keys: box %d, sleepy %d", len(sshd.AuthorizedKeys(box)), len(sshd.AuthorizedKeys(sleepy)))
	}
	if kh, _ := sshcfg.PathsFor(home).ReadKnownHosts(); len(kh["sleepy-box"]) == 0 || len(kh["my-box"]) == 0 {
		t.Fatalf("known_hosts after first use: %v", kh)
	}
	t.Logf("%s: echo, scp up/down, -L forward and wake+first-use install passed (%d SSH logins)", c.name, sshd.Logins())
}

func testForward(t *testing.T, c client, work string, envv, opts []string) {
	t.Helper()
	const body = "hello through the tunnel"
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	target := ln.Addr().(*net.TCPAddr).Port

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := free.Addr().(*net.TCPAddr).Port
	free.Close()

	// "cat" holds the session open until its stdin closes, so ssh can be
	// ended cleanly (and its ProxyCommand with it) after the request.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fwd := fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", local, target)
	cmd := exec.CommandContext(ctx, c.ssh, append(opts, "-o", "ExitOnForwardFailure=yes", "-L", fwd, "my-box", "cat")...)
	cmd.Dir, cmd.Env = work, envv
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	url := "http://127.0.0.1:" + strconv.Itoa(local) + "/"
	var got string
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := hc.Get(url)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			got = string(b)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = stdin.Close()
	werr := cmd.Wait()
	if got != body {
		t.Fatalf("GET through ssh -L got %q (ssh: %v)\nstderr: %s", got, werr, errb.String())
	}
	if werr != nil {
		t.Fatalf("ssh -L did not exit cleanly: %v\nstderr: %s", werr, errb.String())
	}
	noWarnings(t, "ssh -L", run{stderr: errb.String()})
}
