//go:build windows

package sshcfg

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

func icacls(t *testing.T, args ...string) {
	t.Helper()
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if out, err := exec.Command(exe, args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

// Every file bruny writes for OpenSSH is private (owner, SYSTEM and
// Administrators only), as Win32-OpenSSH requires for keys and configs.
func TestFilesArePrivate(t *testing.T) {
	p := testHome(t)
	if _, err := p.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteConfig("C:/b/bruny.exe", []string{"box"}); err != nil {
		t.Fatal(err)
	}
	if err := p.UpdateKnownHosts(KnownHosts{"box": {strings.TrimSuffix(testKeyLine(t), " bruny")}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{
		filepath.Join(p.Bruny, KeyFile), filepath.Join(p.Bruny, PubFile), filepath.Join(p.Bruny, ConfigFile),
		filepath.Join(p.Bruny, KnownHostsFile), filepath.Join(p.SSH, UserConfig),
	} {
		if err := winsec.CheckPrivate(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	for _, d := range []string{p.Bruny, p.SSH} {
		sec, err := winsec.Inspect(d)
		if err != nil || !sec.Protected {
			t.Errorf("%s not protected: %+v %v", d, sec, err)
		}
	}
}

// A private key whose permissions were loosened is made private again.
func TestEnsureKeyRepairsLooseKey(t *testing.T) {
	p := testHome(t)
	if _, err := p.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(p.Bruny, KeyFile)
	icacls(t, key, "/grant", "*S-1-5-32-545:R")
	if winsec.CheckPrivate(key) == nil {
		t.Fatal("grant did not apply")
	}
	if _, err := p.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	if err := winsec.CheckPrivate(key); err != nil {
		t.Fatalf("not repaired: %v", err)
	}
}

// ~/.ssh/config keeps its access list when the Include is added.
func TestEnsureIncludeKeepsDACL(t *testing.T) {
	p := testHome(t)
	if err := winsec.MkdirPrivate(p.SSH); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(p.SSH, UserConfig)
	if err := os.WriteFile(cfg, []byte("Host a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, _ := winsec.CurrentUserSID()
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(cfg, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := winsec.Inspect(cfg)
	res, err := p.EnsureInclude()
	if err != nil || !res.Added {
		t.Fatalf("%+v %v", res, err)
	}
	after, _ := winsec.Inspect(cfg)
	if !after.Protected || len(after.ACEs) != len(before.ACEs) {
		t.Fatalf("DACL changed:\n%+v\n%+v", before, after)
	}
	for i := range before.ACEs {
		if before.ACEs[i] != after.ACEs[i] {
			t.Fatalf("ACE %d changed: %+v -> %+v", i, before.ACEs[i], after.ACEs[i])
		}
	}
}

// An ~/.ssh that is a junction, or that others can change, is refused and
// nothing is written through it.
func TestEnsureIncludeRefusesUnsafeSSHDir(t *testing.T) {
	p := testHome(t)
	if err := os.MkdirAll(p.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(filepath.Dir(p.Home), "elsewhere")
	if err := winsec.MkdirPrivate(target); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", p.SSH, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := p.EnsureInclude(); err == nil || !strings.Contains(err.Error(), "junction") {
		t.Fatalf("junctioned ~/.ssh accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, UserConfig)); !os.IsNotExist(err) {
		t.Fatal("wrote through the junction")
	}
	if err := os.Remove(p.SSH); err != nil {
		t.Fatal(err)
	}

	if err := winsec.MkdirPrivate(p.SSH); err != nil {
		t.Fatal(err)
	}
	icacls(t, p.SSH, "/grant", "*S-1-1-0:(OI)(CI)M")
	if _, err := p.EnsureInclude(); err == nil || !strings.Contains(err.Error(), "not private") {
		t.Fatalf("world-writable ~/.ssh accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(p.SSH, UserConfig)); !os.IsNotExist(err) {
		t.Fatal("wrote into an unsafe ~/.ssh")
	}
}

// The inbox Win32-OpenSSH parses the generated files, including a
// ProxyCommand path with spaces and non-ASCII characters, and accepts
// their permissions (ssh -G checks the Included file).
func TestInboxSSHParsesGeneratedConfig(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	sshExe := filepath.Join(sys, "OpenSSH", "ssh.exe")
	if _, err := os.Stat(sshExe); err != nil {
		t.Skip("inbox OpenSSH client is not installed")
	}
	p := testHome(t)
	proxy := "C:/Users/Jane Doe/café 100%/bruny.exe"
	if err := p.WriteConfig(proxy, []string{"my-box"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureInclude(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sshExe, "-F", filepath.Join(p.SSH, UserConfig), "-G", "my-box").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v\n%s", err, out)
	}
	s := string(out)
	for _, want := range []string{"user user", `proxycommand "C:/Users/Jane Doe/café 100%%/bruny.exe" ssh --stdio %n`, "home dir café/.bruny/id_ed25519", "identitiesonly yes"} {
		if !strings.Contains(s, want) {
			t.Errorf("ssh -G lacks %q:\n%s", want, s)
		}
	}
}

// Regression (reviews #4 and #6): each Windows spelling of the Include
// target counts only for the client that resolves it (verified with
// ssh -G -F on both): Win32-OpenSSH takes C:/..., C:\... and "~\"; Git for
// Windows ssh takes /c/... and reads C:/... as relative, and a backslash
// is a pattern escape to it. Other profiles and drives match neither.
func TestIncludeMatcherWindows(t *testing.T) {
	const both, native, msys, none = NativeSSH | MSYSSSH, NativeSSH, MSYSSSH, Clients(0)
	m := pathsWith(`C:\Users\Jane`, `C:\Users\Jane`, "").IncludeMatcher()
	for _, c := range []struct {
		arg  string
		want Clients
	}{
		{`~/.bruny/ssh_config`, both},
		{`../.bruny/ssh_config`, both},
		{`C:\Users\Jane\.BRUNY\SSH_CONFIG`, native},
		{`c:/users/jane/.bruny/ssh_config`, native},
		{`/c/Users/Jane/.bruny/ssh_config`, msys},
		{`/C/Users/Jane/.bruny/ssh_config`, msys},
		{`~\.bruny\ssh_config`, native},
		{`..\.bruny\ssh_config`, native},
		{`\c\Users\Jane\.bruny\ssh_config`, none},
		{`/Users/Jane/.bruny/ssh_config`, none},
		{`C:\Users\Bob\.bruny\ssh_config`, none},
		{`C:\Users\Jane2\.bruny\ssh_config`, none},
		{`D:\Users\Jane\.bruny\ssh_config`, none},
		{`/d/Users/Jane/.bruny/ssh_config`, none},
		{`C:\Users\*\.bruny\ssh_config`, native},
		{`/c/Users/*/.bruny/ssh_config`, msys},
		{`C:\Users\B*\.bruny\ssh_config`, none},
	} {
		if got := m(c.arg); got != c.want {
			t.Errorf("IncludeMatcher(%q) = %b, want %b", c.arg, got, c.want)
		}
	}
	// A C:/ Include alone is not enough (Git for Windows ssh would miss
	// it), so bruny adds its own line; with the /c/ form too, it is enough.
	jd := pathsWith(`C:\Users\Jane Doe`, `C:\Users\Jane Doe`, "").IncludeMatcher()
	data := []byte("INCLUDE \"C:/Users/Jane Doe/.bruny/ssh_config\"\r\n")
	if HasInclude(data, jd) {
		t.Error("a C:/ Include counted for every client")
	}
	if out, changed := AddInclude(data, "Include ~/.bruny/ssh_config", jd); !changed || !bytes.HasPrefix(out, []byte("Include ~/.bruny/ssh_config\r\n")) {
		t.Errorf("AddInclude kept a C:/-only config: %q", out)
	}
	pair := []byte("Include \"C:/Users/Jane Doe/.bruny/ssh_config\"\nInclude \"/c/Users/Jane Doe/.bruny/ssh_config\"\n")
	if !HasInclude(pair, jd) {
		t.Error("C:/ plus /c/ Includes not counted")
	}
	if HasInclude(pair, pathsWith(`C:\Users\Jane`, `C:\Users\Jane`, "").IncludeMatcher()) {
		t.Error("Jane Doe's Include taken as Jane's")
	}
	// With $HOME elsewhere, "~" in an Include means $HOME to both clients.
	if got := pathsWith(`C:\Users\Jane`, `C:\Users\Jane`, `D:\h`).IncludeMatcher()(`~/.bruny/ssh_config`); got != none {
		t.Errorf("~ with HOME elsewhere = %b", got)
	}
}
