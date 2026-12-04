package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/sshcfg"
)

func (h *harness) enableSSH() *fakebruny.SSHD {
	h.t.Helper()
	d, err := h.fb.EnableSSH(h.t.TempDir())
	if err != nil {
		h.t.Fatal(err)
	}
	return d
}

func (h *harness) paths() sshcfg.Paths {
	return sshcfg.PathsForEnv(h.home, func(k string) string { return h.env[k] })
}

func (h *harness) read(parts ...string) string {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{h.home}, parts...)...))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func (h *harness) knownHosts() sshcfg.KnownHosts {
	h.t.Helper()
	kh, err := h.paths().ReadKnownHosts()
	if err != nil {
		h.t.Fatal(err)
	}
	return kh
}

func (h *harness) publicKey() ssh.PublicKey {
	h.t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.read(".bruny", "id_ed25519.pub")))
	if err != nil {
		h.t.Fatal(err)
	}
	return k
}

func hasKey(keys []ssh.PublicKey, k ssh.PublicKey) bool {
	for _, x := range keys {
		if bytes.Equal(x.Marshal(), k.Marshal()) {
			return true
		}
	}
	return false
}

func execCount(fb *fakebruny.Server) int {
	n := 0
	for _, s := range fb.Sessions() {
		if s.Kind == "exec" {
			n++
		}
	}
	return n
}

func TestSSHConfigAllMachines(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	sshd := h.enableSSH()
	box := h.fb.AddVM("box", "default-4g")
	sleepy := h.fb.AddVM("sleepy", "default-4g")
	h.fb.SetVMStatus(sleepy, "stopped", true)

	r := h.run("ssh-config")
	r.want(t, 0, "box", "ready: ssh box", `sleepy  paused; its key is installed on the first "ssh sleepy"`,
		"Wrote ~/.bruny/ssh_config (2 machines).", "Made a new SSH key")
	inc, _ := h.paths().IncludeLine()
	if !strings.Contains(r.stdout, `Added "`+strings.ReplaceAll(inc, `"`, `\"`)+`" to the top of ~/.ssh/config.`) {
		t.Fatalf("no Include message:\n%s", r.stdout)
	}

	cfg := h.read(".bruny", "ssh_config")
	if hosts := sshcfg.ParseConfigHosts([]byte(cfg)); strings.Join(hosts, ",") != "box,sleepy" {
		t.Fatalf("hosts %v\n%s", hosts, cfg)
	}
	if !strings.Contains(cfg, `ProxyCommand "C:/Program Files/bruny/bruny.exe" ssh --stdio %n`) {
		t.Fatalf("ProxyCommand:\n%s", cfg)
	}
	if got := h.read(".ssh", "config"); got != inc+"\n\n" {
		t.Fatalf("~/.ssh/config %q", got)
	}
	kh := h.knownHosts()
	if len(kh["box"]) != 2 || len(kh["sleepy"]) != 0 {
		t.Fatalf("known_hosts %v", kh)
	}
	if !hasKey(sshd.AuthorizedKeys(box), h.publicKey()) || len(sshd.AuthorizedKeys(sleepy)) != 0 {
		t.Fatal("key not installed on the running machine only")
	}

	// Rerun: idempotent, no new key, no new Include.
	r = h.run("ssh-config")
	r.want(t, 0, "ready: ssh box")
	if strings.Contains(r.stdout, "Made a new SSH key") || strings.Contains(r.stdout, "Added") {
		t.Fatalf("second run changed things:\n%s", r.stdout)
	}
	if got := h.read(".ssh", "config"); got != inc+"\n\n" {
		t.Fatalf("~/.ssh/config changed: %q", got)
	}

	// A deleted machine is pruned from both files.
	h.run("delete", "box", "--yes").want(t, 0)
	h.run("ssh-config").want(t, 0, "(1 machine)")
	if hosts := h.paths(); true {
		got, _ := hosts.ConfiguredHosts()
		if strings.Join(got, ",") != "sleepy" {
			t.Fatalf("hosts after delete %v", got)
		}
	}
	if kh := h.knownHosts(); len(kh) != 0 {
		t.Fatalf("known_hosts after delete %v", kh)
	}
}

func TestSSHConfigNamedAndRemove(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	h.fb.AddVM("alpha", "default-4g")
	h.fb.AddVM("beta", "default-4g")

	h.run("ssh-config", "alpha").want(t, 0, "ready: ssh alpha", "(1 machine)")
	h.run("ssh-config", "beta", "beta").want(t, 0, "ready: ssh beta", "(2 machines)")
	got, _ := h.paths().ConfiguredHosts()
	if strings.Join(got, ",") != "alpha,beta" {
		t.Fatalf("hosts %v", got)
	}
	if kh := h.knownHosts(); len(kh["alpha"]) == 0 || len(kh["beta"]) == 0 {
		t.Fatalf("known_hosts %v", kh)
	}

	// --remove needs no API access (the machine may be gone already).
	h.env["BRUNY_URL"] = "https://127.0.0.1:1"
	h.run("ssh-config", "--remove", "alpha").want(t, 0, "Removed alpha from ~/.bruny/ssh_config and ~/.bruny/known_hosts.")
	got, _ = h.paths().ConfiguredHosts()
	if strings.Join(got, ",") != "beta" {
		t.Fatalf("hosts %v", got)
	}
	if kh := h.knownHosts(); len(kh["alpha"]) != 0 || len(kh["beta"]) == 0 {
		t.Fatalf("known_hosts %v", kh)
	}
	h.run("ssh-config", "--remove", "zeta").want(t, 1, "zeta is not in ~/.bruny/ssh_config")
	h.run("ssh-config", "--remove", "Bad Name").want(t, 2, "cannot be used in an SSH config")
}

func TestSSHConfigNoMachinesAndErrors(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.run("ssh-config").want(t, 0, "No machines yet")
	if _, err := os.Stat(filepath.Join(h.home, ".ssh")); !os.IsNotExist(err) {
		t.Fatal("~/.ssh touched with no machines")
	}
	h.fb.AddVM("box", "default-4g")
	h.run("ssh-config", "nope").want(t, 1, "nope")
	if _, err := os.Stat(filepath.Join(h.home, ".bruny", "ssh_config")); !os.IsNotExist(err) {
		t.Fatal("ssh_config written for an unknown machine")
	}
	h.run("ssh-config", "--remove").want(t, 2, "name the machine to remove")
	h.run("ssh-config", "--remove", "--check", "x").want(t, 2, "not both")
	h.run("ssh-config", "--check", "box").want(t, 2, "takes no machine names")
	h.run("ssh-config", "-h").want(t, 0, "usage: bruny ssh-config")
}

func TestSSHConfigCheck(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	r := h.run("ssh-config", "--check")
	// Nothing set up yet: problems are reported and the exit status is 1.
	r.want(t, 1, "OpenSSH clients:", "~/.bruny/id_ed25519", "missing", "ProxyCommand")
	h.enableSSH()
	h.fb.AddVM("box", "default-4g")
	h.run("ssh-config").want(t, 0)
	r = h.run("ssh-config", "--check")
	if strings.Contains(r.stdout, "!! ~/.bruny") || strings.Contains(r.stdout, "!! ~/.ssh") {
		t.Fatalf("files reported unhealthy after setup:\n%s", r.stdout)
	}
}

func TestSSHStdioWakesInstallsAndTunnels(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	sshd := h.enableSSH()
	h.fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": fakebruny.EchoTCP}
	id := h.fb.AddVM("box", "default-4g")
	h.fb.SetVMStatus(id, "stopped", true)

	h.stdin = "SSH-2.0-test\r\n\x00\x01binary"
	r := h.run("ssh", "box", "--stdio")
	r.want(t, 0)
	if r.stdout != h.stdin {
		t.Fatalf("stdout %q (only tunnel bytes may be written)", r.stdout)
	}
	if lastBody(t, h.fb, "POST", "/v1/vms/"+id+"/wake") == nil {
		t.Fatal("no wake")
	}
	if !hasKey(sshd.AuthorizedKeys(id), h.publicKey()) {
		t.Fatal("key not installed on first use")
	}
	if len(h.knownHosts()["box"]) != 2 {
		t.Fatalf("host keys not recorded: %v", h.knownHosts())
	}
	s := lastWS(t, h.fb)
	if s.Kind != "tcp" || s.Query.Get("port") != "22" {
		t.Fatalf("session %s %v", s.Kind, s.Query)
	}
	msgs := s.Messages()
	if last := msgs[len(msgs)-1]; last.Binary || last.Text() != `{"eof":true}` {
		t.Fatalf("no half-close: %+v", msgs)
	}

	// Already set up: straight to the tunnel, no exec.
	before := execCount(h.fb)
	h.stdin = "again"
	r = h.run("ssh", "box", "--stdio", "--port", "22")
	r.want(t, 0)
	if r.stdout != "again" || execCount(h.fb) != before {
		t.Fatalf("stdout %q, exec sessions %d -> %d", r.stdout, before, execCount(h.fb))
	}
}

func TestSSHStdioFailuresExit255(t *testing.T) {
	h := newHarness(t)
	h.run("ssh", "box", "--stdio").want(t, 255, "not signed in")
	h.signIn()
	h.enableSSH()
	id := h.fb.AddVM("box", "default-4g")

	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"ssh", "nope", "--stdio"}, "nope"},
		{[]string{"ssh", "box", "--stdio", "--port", "ssh"}, "not a port number"},
		{[]string{"ssh", "--stdio"}, "name the machine"},
		{[]string{"ssh", "box", "--stdio", "--bogus"}, "unknown option"},
	} {
		r := h.run(c.args...)
		r.want(t, 255, c.msg)
		if r.stdout != "" {
			t.Fatalf("%v wrote to stdout: %q", c.args, r.stdout)
		}
		if !strings.HasPrefix(r.stderr, "bruny: ") {
			t.Fatalf("%v stderr %q", c.args, r.stderr)
		}
	}
	h.fb.SetVMStatus(id, "stopped", true)
	h.run("ssh", "box", "--stdio", "--no-wake").want(t, 255, "--no-wake was given")
	h.fb.SetVMStatus(id, "stopped", false)
	h.run("ssh", "box", "--stdio").want(t, 255, "auto-wake is off")
	// --port without --stdio is a usage error.
	h.run("ssh", "box", "--port", "22").want(t, 2, "--port only applies with --stdio")
}

func TestSSHStdioRejectsUnsupportedPort(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ port, message string }{
		{"2222", "bruny: Only port 22 can be tunnelled.\n"},
		{"0", "bruny: --port \"0\" is not a port number (1-65535)\n"},
		{"65536", "bruny: --port \"65536\" is not a port number (1-65535)\n"},
	} {
		r := h.run("ssh", "box", "--stdio", "--port", c.port)
		r.want(t, 1)
		if r.stdout != "" || r.stderr != c.message {
			t.Fatalf("--port %s: stdout %q, stderr %q", c.port, r.stdout, r.stderr)
		}
	}
	if reqs := h.fb.Requests(); len(reqs) != 0 {
		t.Fatalf("invalid ports sent %d requests", len(reqs))
	}
}

// Right after a wake, sshd may not be listening yet: 409 port_closed is
// retried.
func TestSSHStdioRetriesPortClosed(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.enableSSH()
	h.fb.WS.Handlers = map[string]func(*fakebruny.WSSession){"tcp": fakebruny.EchoTCP}
	id := h.fb.AddVM("box", "default-4g")
	h.run("ssh-config").want(t, 0)
	h.fb.Inject(fakebruny.Fault{Path: "/v1/vms/" + id + "/tcp", Status: 409, Code: "port_closed", Message: "Nothing is listening on port 22 yet."})
	h.stdin = "x"
	r := h.run("ssh", "box", "--stdio")
	r.want(t, 0)
	if r.stdout != "x" {
		t.Fatalf("stdout %q", r.stdout)
	}
}
