package sshcfg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"my-box", "a", "box1", "x-y-z-0"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-box", "My-Box", "a b", "a\tb", "a\nHost evil", "a\rb", "a*", "a?", "!a", "a\"b", "a%n", "a/b", `a\b`, "a.b", "a\x00", "é", "a_b"} {
		if err := ValidName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRenderConfigGolden(t *testing.T) {
	got, err := RenderConfig("C:/Users/Jane Doe/AppData/Local/Programs/bruny/bruny.exe", "~", []string{"web", "my-box", "web"})
	if err != nil {
		t.Fatal(err)
	}
	want := Header + `
Host my-box
  User user
  ProxyCommand "C:/Users/Jane Doe/AppData/Local/Programs/bruny/bruny.exe" ssh --stdio %n
  IdentityFile ~/.bruny/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile ~/.bruny/known_hosts
  ServerAliveInterval 30

Host web
  User user
  ProxyCommand "C:/Users/Jane Doe/AppData/Local/Programs/bruny/bruny.exe" ssh --stdio %n
  IdentityFile ~/.bruny/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile ~/.bruny/known_hosts
  ServerAliveInterval 30
`
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if bytes.Contains(got, []byte("\r")) {
		t.Fatal("CR in generated config")
	}
	if !strings.Contains(Header, `bruny ssh-config --remove MACHINE`) || !strings.Contains(Header, `"bruny ssh-config"`) {
		t.Fatal("header does not explain how to regenerate or remove")
	}
	if hosts := ParseConfigHosts(got); strings.Join(hosts, ",") != "my-box,web" {
		t.Fatalf("hosts %v", hosts)
	}
}

func TestRenderConfigEscaping(t *testing.T) {
	got, err := RenderConfig("C:/Users/Ann/100%/café/bruny.exe", "~/../Jane Doe café", []string{"b"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ProxyCommand "C:/Users/Ann/100%%/café/bruny.exe" ssh --stdio %n`,
		`IdentityFile "~/../Jane Doe café/.bruny/id_ed25519"`,
		`UserKnownHostsFile "~/../Jane Doe café/.bruny/known_hosts"`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{`C:/a"b/bruny.exe`, "C:/a$HOME/bruny.exe", "C:/a`id`/bruny.exe", "C:/a\nHost x/bruny.exe", "C:/a\rb/bruny.exe", "C:/a\x7f/bruny.exe", "C:/a\ufffd/bruny.exe"} {
		if _, err := RenderConfig(bad, "~", []string{"b"}); err == nil {
			t.Errorf("proxy %q accepted", bad)
		}
	}
	if _, err := RenderConfig("C:/b/bruny.exe", "~", []string{"bad name"}); err == nil {
		t.Error("bad machine name accepted")
	}
	// Include has no %-tokens: a % in the home path cannot be written.
	if _, err := (Paths{Ref: "C:/100%"}).IncludeLine(); err == nil {
		t.Error("% accepted in Include")
	}
	if l, err := (Paths{Ref: "~/../Jane Doe"}).IncludeLine(); err != nil || l != `Include "~/../Jane Doe/.bruny/ssh_config"` {
		t.Errorf("IncludeLine = %q, %v", l, err)
	}
	if l, _ := (Paths{Ref: "~"}).IncludeLine(); l != "Include ~/.bruny/ssh_config" {
		t.Errorf("IncludeLine = %q", l)
	}
}

func TestHomeRef(t *testing.T) {
	type tc struct{ home, ssh, tilde, want string }
	var cases []tc
	if runtime.GOOS == "windows" {
		cases = []tc{
			{`C:\Users\jane`, `C:\Users\jane`, `C:\Users\jane`, "~"},
			{`C:\Users\JANE\`, `c:\users\jane`, ``, "~"},
			{`C:\Users\jane`, ``, ``, "~"},
			// Redirected USERPROFILE: absolute, whatever $HOME is (a
			// "~/.."-relative path broke when $HOME pointed elsewhere).
			{`C:\Users\jane\AppData\Local\Temp\x y`, `C:\Users\jane`, `C:\Users\jane`, "C:/Users/jane/AppData/Local/Temp/x y"},
			{`C:\Users\other`, `C:\Users\jane`, `C:\Users\other`, "C:/Users/other"},
			{`D:\home\jane`, `C:\Users\jane`, `C:\Users\jane`, "D:/home/jane"},
			// Profile folder, but $HOME elsewhere: "~" would not be home.
			{`C:\Users\jane`, `C:\Users\jane`, `D:\home`, "C:/Users/jane"},
		}
	} else {
		cases = []tc{
			{"/home/jane", "/home/jane", "/home/jane", "~"},
			{"/home/jane/tmp/h", "/home/jane", "/home/jane", "/home/jane/tmp/h"},
			{"/srv/h", "/home/jane", "/srv/h", "/srv/h"},
			{"/home/jane", "/home/jane", "/srv/h", "/home/jane"},
		}
	}
	for _, c := range cases {
		if got := HomeRef(c.home, c.ssh, c.tilde); got != c.want {
			t.Errorf("HomeRef(%q, %q, %q) = %q, want %q", c.home, c.ssh, c.tilde, got, c.want)
		}
	}
	// $HOME is read as a native path; an MSYS spelling is converted.
	if runtime.GOOS == "windows" {
		env := func(v string) Env { return func(k string) string { return map[string]string{"HOME": v}[k] } }
		for in, want := range map[string]string{`C:\Users\jane`: `C:\Users\jane`, "/c/Users/jane": `C:\Users\jane`, "relative": "", "": ""} {
			if got := homeVar(env(in)); got != want {
				t.Errorf("homeVar(HOME=%q) = %q, want %q", in, got, want)
			}
		}
		l, err := pathsWith(`C:\Users\Jane Doe`, `C:\Users\jane`, "").IncludeLine()
		if want := `Include "C:/Users/Jane Doe/.bruny/ssh_config" "/c/Users/Jane Doe/.bruny/ssh_config"`; err != nil || l != want {
			t.Errorf("IncludeLine = %q, %v; want %q", l, err, want)
		}
	}
}

func TestProxyPathFrom(t *testing.T) {
	if runtime.GOOS != "windows" {
		eval := func(string) (string, error) { return "/opt/bruny/1.2/bruny", nil }
		got, err := proxyPathFrom("/usr/local/bin/bruny", eval)
		if err != nil || got != "/opt/bruny/1.2/bruny" {
			t.Fatalf("%q %v", got, err)
		}
		return
	}
	eval := func(p string) (string, error) { return `C:\Real\Versions\1.2\bruny.exe`, nil }
	cases := []struct{ in, want string }{
		{`C:\Users\Jane Doe\scoop\shims\bruny.exe`, "C:/Users/Jane Doe/scoop/shims/bruny.exe"},
		{`C:\Users\jane\scoop\apps\bruny\current\bruny.exe`, "C:/Users/jane/scoop/apps/bruny/current/bruny.exe"},
		{`C:\Users\jane\AppData\Local\Microsoft\WinGet\Links\bruny.exe`, "C:/Users/jane/AppData/Local/Microsoft/WinGet/Links/bruny.exe"},
		{`C:\Users\jane\AppData\Local\Programs\bruny\bruny.exe`, "C:/Real/Versions/1.2/bruny.exe"},
		{`\\?\C:\Tools\bruny.exe`, "C:/Real/Versions/1.2/bruny.exe"},
	}
	for _, c := range cases {
		got, err := proxyPathFrom(c.in, eval)
		if err != nil || got != c.want {
			t.Errorf("proxyPathFrom(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	failing := func(string) (string, error) { return "", errors.New("no") }
	if got, _ := proxyPathFrom(`C:\Tools\bruny.exe`, failing); got != "C:/Tools/bruny.exe" {
		t.Errorf("fallback = %q", got)
	}
	if _, err := proxyPathFrom(`bruny.exe`, eval); err == nil {
		t.Error("relative path accepted")
	}
	// The real executable resolves and renders.
	p, err := ProxyPath()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p, `\`) {
		t.Fatalf("backslash in %q", p)
	}
}

const line = "Include ~/.bruny/ssh_config"

func TestAddIncludeGolden(t *testing.T) {
	bom := "\xef\xbb\xbf"
	cases := []struct {
		name, in, want string
		changed        bool
	}{
		{"empty", "", line + "\n\n", true},
		{"lf", "Host a\n  User x\n", line + "\n\nHost a\n  User x\n", true},
		{"crlf", "Host a\r\n  User x\r\n", line + "\r\n\r\nHost a\r\n  User x\r\n", true},
		{"mixed uses crlf", "# c\nHost a\r\n", line + "\r\n\r\n# c\nHost a\r\n", true},
		{"bom lf", bom + "Host a\n", bom + line + "\n\nHost a\n", true},
		{"bom crlf", bom + "Host a\r\n", bom + line + "\r\n\r\nHost a\r\n", true},
		{"no final newline", "Host a", line + "\n\nHost a", true},
		{"global options kept", "ServerAliveInterval 30\nHost a\n", line + "\n\nServerAliveInterval 30\nHost a\n", true},
		{"existing", "Include ~/.bruny/ssh_config\nHost a\n", "", false},
		{"existing later at top level", "ServerAliveInterval 30\ninclude ~/.bruny/ssh_config\nHost a\n", "", false},
		{"equals form", "Include=~/.bruny/ssh_config\n", "", false},
		{"one of several", "Include ~/.ssh/work ~/.bruny/ssh_config\n", "", false},
		{"relative", "Include ../.bruny/ssh_config\n", "", false},
		{"indented with tab", "\tInclude ~/.bruny/ssh_config\n", "", false},
		{"bom then existing", bom + "Include ~/.bruny/ssh_config\n", "", false},
		{"trapped in host", "Host a\n  Include ~/.bruny/ssh_config\n", line + "\n\nHost a\n  Include ~/.bruny/ssh_config\n", true},
		{"trapped in match", "Match all\nInclude ~/.bruny/ssh_config\n", line + "\n\nMatch all\nInclude ~/.bruny/ssh_config\n", true},
		{"commented out", "# Include ~/.bruny/ssh_config\n", line + "\n\n# Include ~/.bruny/ssh_config\n", true},
		{"other file", "Include ~/.bruny/ssh_config.old\n", line + "\n\nInclude ~/.bruny/ssh_config.old\n", true},
		{"not bruny", "Include ~/.notbruny/ssh_config\n", line + "\n\nInclude ~/.notbruny/ssh_config\n", true},
	}
	isTarget := includeTestPaths(t).IncludeMatcher()
	for _, c := range cases {
		got, changed := AddInclude([]byte(c.in), line, isTarget)
		if changed != c.changed {
			t.Errorf("%s: changed = %v", c.name, changed)
			continue
		}
		want := c.want
		if !c.changed {
			want = c.in
		}
		if string(got) != want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, want)
		}
		// Idempotent: a second pass changes nothing.
		if again, ch := AddInclude(got, line, isTarget); ch || !bytes.Equal(again, got) {
			t.Errorf("%s: second pass changed the file", c.name)
		}
	}
}

// testHome makes a home folder whose .ssh and .bruny bruny can create.
func testHome(t *testing.T) Paths {
	t.Helper()
	return PathsFor(filepath.Join(t.TempDir(), "home dir café"))
}

func TestEnsureIncludeFiles(t *testing.T) {
	p := testHome(t)
	// Missing ~/.ssh and config: both are created; there is no backup.
	res, err := p.EnsureInclude()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Added || !res.Created || res.Backup != "" {
		t.Fatalf("%+v", res)
	}
	cfg := filepath.Join(p.SSH, UserConfig)
	b, _ := os.ReadFile(cfg)
	if string(b) != res.Line+"\n\n" {
		t.Fatalf("config %q", b)
	}
	if _, err := os.Stat(filepath.Join(p.SSH, BackupFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("backup made for a new file")
	}
	// Idempotent.
	if res, err := p.EnsureInclude(); err != nil || res.Added {
		t.Fatalf("second run: %+v %v", res, err)
	}

	// An existing CRLF file with a BOM: backed up once, edited in place.
	orig := "\xef\xbb\xbfHost a\r\n  User x\r\n"
	if err := os.WriteFile(cfg, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = p.EnsureInclude()
	if err != nil || !res.Added || res.Backup == "" {
		t.Fatalf("%+v %v", res, err)
	}
	b, _ = os.ReadFile(cfg)
	if want := "\xef\xbb\xbf" + res.Line + "\r\n\r\nHost a\r\n  User x\r\n"; string(b) != want {
		t.Fatalf("config %q want %q", b, want)
	}
	bk, _ := os.ReadFile(filepath.Join(p.SSH, BackupFile))
	if string(bk) != orig {
		t.Fatalf("backup %q", bk)
	}
	// The backup is never overwritten by a later run.
	if err := os.WriteFile(cfg, []byte("Host b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := p.EnsureInclude(); err != nil || !res.Added || res.Backup != "" {
		t.Fatalf("%+v %v", res, err)
	}
	bk, _ = os.ReadFile(filepath.Join(p.SSH, BackupFile))
	if string(bk) != orig {
		t.Fatalf("backup replaced: %q", bk)
	}
}

func TestEnsureKey(t *testing.T) {
	p := testHome(t)
	k, err := p.EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	if !k.Created || k.Public.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("%+v", k)
	}
	priv, _ := os.ReadFile(filepath.Join(p.Bruny, KeyFile))
	if !bytes.HasPrefix(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")) || bytes.Contains(priv, []byte("\r")) {
		t.Fatalf("not an OpenSSH private key:\n%s", priv)
	}
	pub, _ := os.ReadFile(filepath.Join(p.Bruny, PubFile))
	if string(pub) != k.AuthorizedLine()+"\n" || !strings.HasSuffix(k.AuthorizedLine(), " bruny") {
		t.Fatalf("pub %q line %q", pub, k.AuthorizedLine())
	}
	k2, err := p.EnsureKey()
	if err != nil || k2.Created || !bytes.Equal(k2.Public.Marshal(), k.Public.Marshal()) {
		t.Fatalf("second call: %+v %v", k2, err)
	}
	// A .pub that does not match the private key is rewritten.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	op, _ := ssh.NewPublicKey(other)
	if err := os.WriteFile(filepath.Join(p.Bruny, PubFile), ssh.MarshalAuthorizedKey(op), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	if pub, _ := os.ReadFile(filepath.Join(p.Bruny, PubFile)); string(pub) != k.AuthorizedLine()+"\n" {
		t.Fatalf("pub not repaired: %q", pub)
	}
}

func TestParseHostKeys(t *testing.T) {
	_, e1, _ := ed25519.GenerateKey(rand.Reader)
	s1, _ := ssh.NewSignerFromKey(e1)
	k1 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s1.PublicKey())))
	out := "\n" + k1 + " root@machine\n" +
		"# comment\n" +
		"garbage line\n" +
		`command="evil" ` + k1 + "\n" +
		k1 + " dup\n" +
		"ssh-ed25519 !!!notbase64\n"
	keys, err := ParseHostKeys([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != k1 {
		t.Fatalf("keys %q", keys)
	}
	if _, err := ParseHostKeys([]byte("nothing here\n")); err == nil {
		t.Fatal("no keys accepted")
	}
	if _, err := ParseHostKeys(bytes.Repeat([]byte("x"), MaxHostKeysOutput+1)); err == nil {
		t.Fatal("oversized output accepted")
	}
}

func TestKnownHostsMerge(t *testing.T) {
	p := testHome(t)
	key := func() string {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(k)
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	a1, a2, b1, c1 := key(), key(), key(), key()
	if err := p.UpdateKnownHosts(KnownHosts{"a": {a1}, "b": {b1}, "c": {c1}}, nil); err != nil {
		t.Fatal(err)
	}
	// Replace a's stale key, keep b, prune c.
	if err := p.UpdateKnownHosts(KnownHosts{"a": {a2}}, func(n string) bool { return n != "c" }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(p.Bruny, KnownHostsFile))
	if want := "a " + a2 + "\nb " + b1 + "\n"; string(b) != want {
		t.Fatalf("known_hosts:\n%s\nwant:\n%s", b, want)
	}
	if ok, _ := p.HasKnownHost("b"); !ok {
		t.Fatal("b missing")
	}
	if ok, _ := p.HasKnownHost("c"); ok {
		t.Fatal("c not pruned")
	}
	if err := p.UpdateKnownHosts(KnownHosts{"bad name": {a1}}, nil); err == nil {
		t.Fatal("bad name accepted")
	}
}

// fakeExec records exec calls.
type fakeExec struct {
	cmds   []string
	stdins []string
	stdout string
	code   int
	err    error
}

func (f *fakeExec) Exec(ctx context.Context, vmID string, o wsproto.ExecOptions) (int, error) {
	f.cmds = append(f.cmds, o.Command)
	in := ""
	if o.Stdin != nil {
		b, _ := io.ReadAll(o.Stdin)
		in = string(b)
	}
	f.stdins = append(f.stdins, in)
	if o.Stdout != nil {
		_, _ = io.WriteString(o.Stdout, f.stdout)
	}
	return f.code, f.err
}

func testKeyLine(t *testing.T) string {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " bruny"
}

func TestInstallKeySendsKeyOnStdin(t *testing.T) {
	kl := testKeyLine(t)
	f := &fakeExec{}
	if err := InstallKey(context.Background(), f, "vm", kl); err != nil {
		t.Fatal(err)
	}
	if f.cmds[0] != InstallKeyScript || f.stdins[0] != kl+"\n" {
		t.Fatalf("cmd %q stdin %q", f.cmds[0], f.stdins[0])
	}
	if strings.Contains(f.cmds[0], strings.Fields(kl)[1]) {
		t.Fatal("the key is in the command")
	}
	for _, bad := range []string{
		"", "not a key", kl + "\n" + kl, `command="x" ` + kl, kl + " extra; rm -rf ~", strings.Replace(kl, " bruny", " $(id)", 1),
	} {
		if err := InstallKey(context.Background(), &fakeExec{}, "vm", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := InstallKey(context.Background(), &fakeExec{code: 65}, "vm", kl); err == nil {
		t.Fatal("non-zero exit accepted")
	}
}

func TestFetchHostKeys(t *testing.T) {
	kl := testKeyLine(t)
	f := &fakeExec{stdout: kl + "\n"}
	keys, err := FetchHostKeys(context.Background(), f, "vm")
	if err != nil || len(keys) != 1 || keys[0]+" bruny" != kl {
		t.Fatalf("%q %v", keys, err)
	}
	if f.cmds[0] != HostKeysCommand {
		t.Fatalf("cmd %q", f.cmds[0])
	}
	if _, err := FetchHostKeys(context.Background(), &fakeExec{stdout: "", code: 1}, "vm"); err == nil {
		t.Fatal("failure accepted")
	}
}

// posixShell finds a POSIX shell to run the install script with: sh on
// Unix, Git for Windows' bash on Windows.
func posixShell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		return "/bin/sh"
	}
	for _, v := range []string{"ProgramFiles", "ProgramW6432"} {
		if base := os.Getenv(v); base != "" {
			p := filepath.Join(base, "Git", "bin", "bash.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	t.Skip("no POSIX shell (Git for Windows) to run the install script")
	return ""
}

// The install script itself, run by a real shell against a temporary HOME.
func TestInstallKeyScriptInShell(t *testing.T) {
	sh := posixShell(t)
	home := t.TempDir()
	run := func(stdin string) (string, error) {
		cmd := exec.Command(sh, "-c", InstallKeyScript)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	ak := filepath.Join(home, ".ssh", "authorized_keys")
	kl := testKeyLine(t)
	other := testKeyLine(t)
	// Existing file without a final newline, holding another key and our
	// key with options under a different comment.
	if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ak, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if out, err := run(kl + "\n"); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, out)
		}
	}
	b, _ := os.ReadFile(ak)
	if want := other + "\n" + kl + "\n"; string(b) != want {
		t.Fatalf("authorized_keys:\n%q\nwant\n%q", b, want)
	}
	// Already present with options: not added again.
	restricted := `from="10.0.0.1" ` + strings.TrimSuffix(other, " bruny") + " laptop"
	if err := os.WriteFile(ak, []byte(restricted+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(other + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != restricted+"\n" {
		t.Fatalf("duplicated: %q", b)
	}
	// Regression (review #11): leading options with quotes and commas, as
	// in restrict,command="...": still found, nothing added.
	optioned := `restrict,command="echo a b",no-pty ` + strings.TrimSuffix(other, " bruny") + " laptop"
	if err := os.WriteFile(ak, []byte(optioned+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(other + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != optioned+"\n" {
		t.Fatalf("duplicated after options: %q", b)
	}
	// Regression (review #11): a commented-out copy does not count; the key
	// is added on an active line.
	for _, commented := range []string{"# " + kl, "#" + kl, "  # " + kl} {
		if err := os.WriteFile(ak, []byte(commented+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := run(kl + "\n"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if b, _ := os.ReadFile(ak); string(b) != commented+"\n"+kl+"\n" {
			t.Fatalf("commented %q: authorized_keys %q", commented, b)
		}
	}
	// Regression (review #11 re-review): another key whose comment holds
	// the exact "type blob" pair does not count; the key is appended.
	inComment := strings.TrimSuffix(other, " bruny") + " was " + strings.TrimSuffix(kl, " bruny")
	if err := os.WriteFile(ak, []byte(inComment+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != inComment+"\n"+kl+"\n" {
		t.Fatalf("pair in a comment: authorized_keys %q", b)
	}
	// The same, after options with a quoted space and an escaped quote.
	opts := `command="echo \"a b\"",no-pty ` + inComment
	if err := os.WriteFile(ak, []byte(opts+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != opts+"\n"+kl+"\n" {
		t.Fatalf("pair in a comment after options: authorized_keys %q", b)
	}
	// Regression (review #4, final): only \" is an escape, as in OpenSSH's
	// sshkey_advance_past_options. In command="foo\\" the second backslash
	// escapes the quote, the quoted string never closes, and the line holds
	// no key (ssh-keygen -l agrees: no key found), so sshd would not accept
	// our key from it and bruny appends it.
	unclosed := `command="foo\\" ` + kl
	if err := os.WriteFile(ak, []byte(unclosed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != unclosed+"\n"+kl+"\n" {
		t.Fatalf(`command="foo\\": authorized_keys %q`, b)
	}
	// A backslash before anything but a quote is literal: the string
	// closes at the next quote and the key after it is found.
	literal := `command="a\\b" ` + kl
	if err := os.WriteFile(ak, []byte(literal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != literal+"\n" {
		t.Fatalf(`command="a\\b": authorized_keys %q`, b)
	}
	// And our key after such options is found.
	ours := `command="echo \"a b\"",no-pty ` + kl
	if err := os.WriteFile(ak, []byte(ours+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); string(b) != ours+"\n" {
		t.Fatalf("escaped-quote options: authorized_keys %q", b)
	}
	// Type and blob must be adjacent fields: a line that merely holds the
	// blob somewhere else does not count.
	blob := strings.Fields(kl)[1]
	if err := os.WriteFile(ak, []byte("ssh-rsa AAAA "+blob+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(kl + "\n"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(ak); !strings.HasSuffix(string(b), "\n"+kl+"\n") {
		t.Fatalf("non-adjacent: authorized_keys %q", b)
	}
	// Not a key: refused, nothing written. No trailing newline: still read.
	if out, err := run("rm -rf /\n"); err == nil {
		t.Fatalf("accepted a non-key\n%s", out)
	}
	if out, err := run(kl); err != nil {
		t.Fatalf("no trailing newline: %v\n%s", err, out)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(ak)
		di, _ := os.Stat(filepath.Dir(ak))
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
		}
	}
}

func TestCheckReportsState(t *testing.T) {
	p := testHome(t)
	findings := p.Check("C:/b/bruny.exe")
	bad := 0
	for _, f := range findings {
		if !f.OK {
			bad++
		}
	}
	if bad == 0 {
		t.Fatalf("empty home reported healthy: %+v", findings)
	}
	if _, err := p.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteConfig("C:/b/bruny.exe", []string{"box"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	for _, f := range p.Check("C:/b/bruny.exe") {
		// A temporary home is never the profile folder (TestRedirectNote).
		if !f.OK && f.What != "home folder" {
			t.Errorf("%s: %s", f.What, f.Detail)
		}
	}
	// bruny moved: the config is out of date.
	stale := false
	for _, f := range p.Check("C:/new/bruny.exe") {
		if f.What == "~/.bruny/ssh_config" && !f.OK && strings.Contains(f.Detail, "out of date") {
			stale = true
		}
	}
	if !stale {
		t.Fatal("moved bruny not reported")
	}
}
