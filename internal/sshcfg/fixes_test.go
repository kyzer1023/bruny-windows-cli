package sshcfg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// includeTestPaths is a home that is the profile folder, with $HOME unset.
func includeTestPaths(t *testing.T) Paths {
	t.Helper()
	home := "/home/Jane Doe"
	if runtime.GOOS == "windows" {
		home = `C:\Users\Jane Doe`
	}
	return pathsWith(home, home, "")
}

// Regression (review #6): an Include counts only when it resolves to this
// home's ~/.bruny/ssh_config for every client, not merely ends like it.
func TestIncludeMatcher(t *testing.T) {
	p := includeTestPaths(t)
	m := p.IncludeMatcher()
	all := func(arg string) bool { return m(arg) == AllClients }
	abs := filepath.ToSlash(filepath.Join(p.Bruny, ConfigFile))
	other := filepath.ToSlash(filepath.Join(filepath.Dir(p.Home), "Bob", ".bruny", ConfigFile))
	cases := []struct {
		arg  string
		want bool
	}{
		{"~/.bruny/ssh_config", true},
		{"~/.bruny/../.bruny/ssh_config", true},
		{"../.bruny/ssh_config", true}, // relative to ~/.ssh
		// C:/... is Win32-OpenSSH only: Git for Windows ssh reads it as a
		// relative path (review #4).
		{abs, runtime.GOOS != "windows"},
		{"~/.bruny/ssh_*", true},
		{"~/.bruny/ssh_conf?g", true},
		{"~/.bruny/[s]sh_config", true},
		{other, false},               // another profile's file
		{".bruny/ssh_config", false}, // ~/.ssh/.bruny/ssh_config
		{"~bob/.bruny/ssh_config", false},
		{"${HOME}/.bruny/ssh_config", false},
		{"~/.bruny/ssh_config.old", false},
		{"~/.bruny/*.old", false},
		{"~/.notbruny/ssh_config", false},
		{"", false},
	}
	for _, c := range cases {
		if got := all(c.arg); got != c.want {
			t.Errorf("IncludeMatcher(%q) = %b, want all clients: %v", c.arg, m(c.arg), c.want)
		}
	}
	if line, _ := p.IncludeLine(); line != "Include ~/.bruny/ssh_config" {
		t.Errorf("IncludeLine = %q", line)
	}

	profile := filepath.Join(filepath.Dir(p.Home), "Profile")
	for _, c := range []struct {
		name    string
		p       Paths
		tildeOK bool // "~/.bruny/ssh_config" reaches Home for every client
	}{
		// Redirected USERPROFILE, $HOME unset: "~" is the profile folder.
		{"redirected", pathsWith(p.Home, profile, ""), false},
		// Redirected, with $HOME set to it: "~" is Home only while HOME is
		// set; "ssh -F" without HOME resolves it to the profile (final
		// review #2), so it does not count.
		{"redirected HOME=home", pathsWith(p.Home, profile, p.Home), false},
		// Not redirected, but $HOME points elsewhere.
		{"HOME elsewhere", pathsWith(p.Home, p.Home, profile), false},
	} {
		rm := c.p.IncludeMatcher()
		if got := rm("~/.bruny/ssh_config") == AllClients; got != c.tildeOK {
			t.Errorf("%s: ~/.bruny/ssh_config matched %v, want %v", c.name, got, c.tildeOK)
		}
		if c.p.Ref != filepath.ToSlash(p.Home) {
			t.Errorf("%s: Ref = %q, want the absolute home", c.name, c.p.Ref)
		}
		line, err := c.p.IncludeLine()
		if err != nil {
			t.Fatal(err)
		}
		if !HasInclude([]byte(line+"\n"), rm) {
			t.Errorf("%s: generated %q does not satisfy its own matcher", c.name, line)
		}
		// The generated line does not depend on $HOME: it still works with
		// $HOME unset and with $HOME set to Home.
		for _, h := range []string{"", p.Home} {
			if !HasInclude([]byte(line+"\n"), pathsWith(p.Home, c.p.SSHHome, h).IncludeMatcher()) {
				t.Errorf("%s: %q fails with HOME=%q", c.name, line, h)
			}
		}
	}
}

// Regression (review #6): glob characters in the home path would turn
// the generated Include into a pattern; they are refused.
func TestIncludeLineRejectsGlob(t *testing.T) {
	for _, ref := range []string{"~/../J*ne", "~/../J?ne", "~/../J[a]ne", "~/../Jane]"} {
		if l, err := (Paths{Ref: ref}).IncludeLine(); err == nil {
			t.Errorf("IncludeLine for %q = %q, want an error", ref, l)
		}
	}
	// The ProxyCommand path may hold them: it is not a pattern.
	if _, err := RenderConfig("C:/tools [x]/bruny.exe", "~", []string{"a"}); err != nil {
		t.Errorf("RenderConfig with brackets in the proxy path: %v", err)
	}
}

// Regression (review #7): an existing but empty ~/.ssh/config is backed
// up too, and an existing backup is never replaced.
func TestEnsureIncludeBacksUpEmptyConfig(t *testing.T) {
	p := testHome(t)
	if _, err := p.EnsureKey(); err != nil { // creates ~/.bruny
		t.Fatal(err)
	}
	cfg := filepath.Join(p.SSH, UserConfig)
	bk := filepath.Join(p.SSH, BackupFile)
	if err := winsec.MkdirPrivate(p.SSH); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.EnsureInclude()
	if err != nil || !res.Added || res.Created || res.Backup != bk {
		t.Fatalf("%+v %v", res, err)
	}
	if b, err := os.ReadFile(bk); err != nil || len(b) != 0 {
		t.Fatalf("backup %q %v", b, err)
	}

	// An older backup survives a later edit.
	if err := os.WriteFile(bk, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("Host b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = p.EnsureInclude()
	if err != nil || !res.Added || res.Backup != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if b, _ := os.ReadFile(bk); string(b) != "first\n" {
		t.Fatalf("backup replaced: %q", b)
	}
}

// Regression (review #5): a USERPROFILE that is not the profile folder is
// explained, with the -F option ssh needs.
func TestRedirectNote(t *testing.T) {
	p := includeTestPaths(t)
	if n := p.RedirectNote(); n != "" {
		t.Fatalf("not redirected, but %q", n)
	}
	r := pathsWith(p.Home, filepath.Join(filepath.Dir(p.Home), "Profile"), "")
	n := r.RedirectNote()
	if want := `ssh -F "` + filepath.Join(p.Home, ".ssh", "config") + `" MACHINE`; !strings.Contains(n, want) {
		t.Fatalf("note %q lacks %q", n, want)
	}
	found := false
	for _, f := range r.Check("C:/b/bruny.exe") {
		if f.What == "home folder" {
			found = !f.OK && strings.Contains(f.Detail, "ssh -F")
		}
	}
	if !found {
		t.Fatal("Check does not warn about the redirected home")
	}
	for _, f := range p.Check("C:/b/bruny.exe") {
		if f.What == "home folder" {
			t.Fatalf("Check warns without a redirect: %+v", f)
		}
	}
}

// Regression (review #4): installed keys are tracked by machine id and
// key fingerprint.
func TestInstalledState(t *testing.T) {
	p := testHome(t)
	none := func(string, string) bool { return false }
	if _, err := p.Apply(Commit{KeepMachine: none, KeepHost: func(string) bool { return false }}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{StateFile, KnownHostsFile, ConfigFile} {
		if _, err := os.Stat(filepath.Join(p.Bruny, f)); !os.IsNotExist(err) {
			t.Fatalf("empty commit created %s: %v", f, err)
		}
	}
	if ok, err := p.KeyInstalled("vm1", "SHA256:a"); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	add := func(m map[string]Installed) {
		t.Helper()
		if _, err := p.Apply(Commit{Installed: m}); err != nil {
			t.Fatal(err)
		}
	}
	add(map[string]Installed{"vm1": {"one", "SHA256:a"}, "vm2": {"two", "SHA256:a"}})
	add(map[string]Installed{"vm1": {"one", "SHA256:b"}})
	for _, c := range []struct {
		vm, fp string
		want   bool
	}{{"vm1", "SHA256:a", true}, {"vm1", "SHA256:b", true}, {"vm2", "SHA256:a", true}, {"vm2", "SHA256:b", false}, {"vm3", "SHA256:a", false}} {
		if ok, err := p.KeyInstalled(c.vm, c.fp); ok != c.want || err != nil {
			t.Errorf("KeyInstalled(%s, %s) = %v %v", c.vm, c.fp, ok, err)
		}
	}
	// Pruning by machine id (a full refresh) and by name (--remove).
	if _, err := p.Apply(Commit{KeepMachine: func(id, _ string) bool { return id != "vm1" }}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.KeyInstalled("vm1", "SHA256:a"); ok {
		t.Fatal("vm1 not pruned")
	}
	if ok, _ := p.KeyInstalled("vm2", "SHA256:a"); !ok {
		t.Fatal("vm2 dropped")
	}
	if _, err := p.Apply(Commit{KeepMachine: func(_, name string) bool { return name != "two" }}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.KeyInstalled("vm2", "SHA256:a"); ok {
		t.Fatal("vm2 not pruned by name")
	}
	if _, err := p.Apply(Commit{Installed: map[string]Installed{"": {"x", "SHA256:a"}}}); err == nil {
		t.Fatal("empty machine id accepted")
	}
	// A damaged file only means keys are installed again.
	add(map[string]Installed{"vm2": {"two", "SHA256:a"}})
	if err := os.WriteFile(filepath.Join(p.Bruny, StateFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.KeyInstalled("vm2", "SHA256:a"); ok || err != nil {
		t.Fatalf("damaged: %v %v", ok, err)
	}
}

// Regression (review #2): Apply commits ssh_config, known_hosts and the
// installed-key state together, and leaves unchanged files alone.
func TestApplyCommitsTogether(t *testing.T) {
	p := testHome(t)
	hk := strings.TrimSuffix(testKeyLine(t), " bruny")
	names, err := p.Apply(Commit{
		Proxy:     "C:/b/bruny.exe",
		Hosts:     func(e []string) []string { return append(e, "box", "pod") },
		HostKeys:  KnownHosts{"box": {hk}},
		Installed: map[string]Installed{"id-box": {"box", "SHA256:a"}},
	})
	if err != nil || strings.Join(names, ",") != "box,pod" {
		t.Fatalf("%v %v", names, err)
	}
	kh, _ := p.ReadKnownHosts()
	ok, _ := p.KeyInstalled("id-box", "SHA256:a")
	if len(kh["box"]) != 1 || !ok {
		t.Fatalf("known_hosts %v, installed %v", kh, ok)
	}
	cfg := filepath.Join(p.Bruny, ConfigFile)
	before, _ := os.Stat(cfg)
	// Dropping a machine that is not there changes nothing on disk.
	if _, err := p.Apply(Commit{Proxy: "C:/b/bruny.exe", Hosts: func(e []string) []string { return e }, KeepHost: func(string) bool { return true }}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(cfg); !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("unchanged ssh_config rewritten")
	}
	// --remove box: all three files at once.
	drop := func(n string) bool { return n != "box" }
	names, err = p.Apply(Commit{
		Proxy: "C:/b/bruny.exe",
		Hosts: func(e []string) []string {
			var k []string
			for _, n := range e {
				if drop(n) {
					k = append(k, n)
				}
			}
			return k
		},
		KeepHost:    drop,
		KeepMachine: func(_, n string) bool { return drop(n) },
	})
	kh, _ = p.ReadKnownHosts()
	ok, _ = p.KeyInstalled("id-box", "SHA256:a")
	if err != nil || strings.Join(names, ",") != "pod" || len(kh) != 0 || ok {
		t.Fatalf("after remove: %v %v %v %v", names, kh, ok, err)
	}
	// A bad name fails before anything is written.
	if _, err := p.Apply(Commit{Proxy: "C:/b/bruny.exe", Hosts: func([]string) []string { return []string{"Bad Name"} }, HostKeys: KnownHosts{"box": {hk}}}); err == nil {
		t.Fatal("bad host accepted")
	}
	if kh, _ := p.ReadKnownHosts(); len(kh) != 0 {
		t.Fatalf("known_hosts written by a failed commit: %v", kh)
	}
}

const helperEnv = "BRUNY_SSHCFG_TEST_HELPER"

// TestHelperProcess is not a test: TestConcurrentProcesses runs the test
// binary as several processes that each set up the same home at once.
func TestHelperProcess(t *testing.T) {
	spec := os.Getenv(helperEnv)
	if spec == "" {
		t.Skip("helper process only")
	}
	home, name, _ := strings.Cut(spec, "|")
	p := PathsFor(home)
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "helper:", err)
		os.Exit(3)
	}
	k, err := p.EnsureKey()
	if err != nil {
		fail(err)
	}
	if _, err := p.UpdateConfig("C:/b/bruny.exe", func(e []string) []string { return append(e, name) }); err != nil {
		fail(err)
	}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hs.PublicKey())))
	if err := p.UpdateKnownHosts(KnownHosts{name: {line}}, nil); err != nil {
		fail(err)
	}
	if _, err := p.Apply(Commit{Installed: map[string]Installed{"id-" + name: {name, k.Fingerprint()}}}); err != nil {
		fail(err)
	}
	fmt.Printf("%s %v\n", k.Fingerprint(), k.Created)
	os.Exit(0)
}

// Regression (reviews #1, #3): processes that set up the same home at the
// same time agree on one key (exactly one creates it, and every .pub
// matches it), and no process loses another's ssh_config, known_hosts or
// installed-key entries.
func TestConcurrentProcesses(t *testing.T) {
	if os.Getenv(helperEnv) != "" {
		t.Skip()
	}
	p := testHome(t)
	const n = 8
	type result struct {
		out string
		err error
	}
	results := make([]result, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1")
			cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s|box-%d", helperEnv, p.Home, i))
			var stderr strings.Builder
			cmd.Stderr = &stderr
			<-start
			out, err := cmd.Output()
			if err != nil {
				err = fmt.Errorf("%v: %s", err, stderr.String())
			}
			results[i] = result{string(out), err}
		}(i)
	}
	close(start)
	wg.Wait()
	fps := map[string]bool{}
	created := 0
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("process %d: %v", i, r.err)
		}
		f := strings.Fields(r.out)
		if len(f) < 2 {
			t.Fatalf("process %d: output %q", i, r.out)
		}
		fps[f[0]] = true
		if f[1] == "true" {
			created++
		}
	}
	if len(fps) != 1 || created != 1 {
		t.Fatalf("fingerprints %v, %d created (want 1 and 1)", fps, created)
	}
	k, err := p.EnsureKey()
	if err != nil || !fps[k.Fingerprint()] {
		t.Fatalf("key on disk %v %v", k.Fingerprint(), err)
	}
	pub, _ := os.ReadFile(filepath.Join(p.Bruny, PubFile))
	if string(pub) != k.AuthorizedLine()+"\n" {
		t.Fatalf(".pub %q does not match the key", pub)
	}
	var want []string
	for i := 0; i < n; i++ {
		want = append(want, fmt.Sprintf("box-%d", i))
	}
	sort.Strings(want)
	hosts, err := p.ConfiguredHosts()
	if err != nil || strings.Join(hosts, ",") != strings.Join(want, ",") {
		t.Fatalf("ssh_config hosts %v %v", hosts, err)
	}
	kh, err := p.ReadKnownHosts()
	if err != nil || len(kh) != n {
		t.Fatalf("known_hosts has %d machines %v", len(kh), err)
	}
	for i := 0; i < n; i++ {
		if ok, err := p.KeyInstalled(fmt.Sprintf("id-box-%d", i), k.Fingerprint()); !ok || err != nil {
			t.Errorf("box-%d not recorded: %v", i, err)
		}
	}
	ents, _ := os.ReadDir(p.Bruny)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("left behind %s", e.Name())
		}
	}
}

// Regression (review #12): VS Code's remote.SSH.path is read from its JSONC
// settings file.
func TestVSCodeSSHPath(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(settings, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("\xef\xbb\xbf{\n" +
		"  // the client\n" +
		"  \"remote.SSH.path\": \"C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\ssh.exe\", /* inline */\n" +
		"  \"x\": \"not // a comment\",\n" +
		"  \"y\": [1, 2,],\n" +
		"}\n")
	got, err := VSCodeSSHPath(settings)
	if err != nil || got != `C:\Program Files\Git\usr\bin\ssh.exe` {
		t.Fatalf("got %q %v", got, err)
	}
	write(`{"editor.tabSize": 2}`)
	if got, err := VSCodeSSHPath(settings); got != "" || err != nil {
		t.Fatalf("unset: %q %v", got, err)
	}
	if got, err := VSCodeSSHPath(filepath.Join(dir, "missing.json")); got != "" || err != nil {
		t.Fatalf("missing: %q %v", got, err)
	}
	write(`{"remote.SSH.path": 3}`)
	if _, err := VSCodeSSHPath(settings); err == nil {
		t.Fatal("non-string accepted")
	}
	if s := string(StripJSONC([]byte(`{"a":"b\"//c",}`))); s != `{"a":"b\"//c"}` {
		t.Fatalf("StripJSONC = %s", s)
	}
}

// Regression (review #12): DiscoverClients lists VS Code's configured
// client from an injected settings location, and flags a missing one.
func TestDiscoverClientsVSCode(t *testing.T) {
	base := t.TempDir()
	env := func(k string) string {
		switch k {
		case "APPDATA", "XDG_CONFIG_HOME":
			return base
		case "HOME":
			if runtime.GOOS == "darwin" {
				return base
			}
			return ""
		}
		return os.Getenv(k)
	}
	files := VSCodeSettingsFiles(env)
	if len(files) == 0 {
		t.Fatal("no settings files")
	}
	if err := os.MkdirAll(filepath.Dir(files[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(base, "no such", "ssh.exe")
	js := fmt.Sprintf("{\n  // comment\n  %q: %q,\n}\n", "remote.SSH.path", missing)
	if err := os.WriteFile(files[0], []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	var vs *Client
	clients := DiscoverClients(context.Background(), env)
	for i := range clients {
		if clients[i].Kind == "VS Code remote.SSH.path" {
			vs = &clients[i]
		}
	}
	if vs == nil || !vs.Missing || vs.Path != missing || !strings.Contains(vs.Version, files[0]) {
		t.Fatalf("VS Code client: %+v", vs)
	}
	find := func(p string) *Client {
		t.Helper()
		js := fmt.Sprintf("{%q: %q}", "remote.SSH.path", p)
		if err := os.WriteFile(files[0], []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, c := range DiscoverClients(context.Background(), env) {
			if c.Kind == VSCodeKind {
				return &c
			}
		}
		t.Fatal("VS Code client not listed")
		return nil
	}
	// Regression (review #12 re-review): a file that exists but is not a
	// working OpenSSH client is unusable, not just "present".
	dummy := filepath.Join(base, "ssh.exe")
	if err := os.WriteFile(dummy, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if vs := find(dummy); vs.Missing || !vs.Unusable || vs.Path != dummy || !strings.Contains(vs.Version, files[0]) {
		t.Fatalf("dummy client: %+v", vs)
	}
	// A real OpenSSH client is usable.
	sshExe, err := exec.LookPath("ssh")
	if runtime.GOOS == "windows" {
		if p := InboxSSH(os.Getenv); fileExists(p) {
			sshExe, err = p, nil
		}
	}
	if err != nil {
		t.Skip("no OpenSSH client to check the usable case")
	}
	if vs := find(sshExe); vs.Missing || vs.Unusable || !strings.Contains(vs.Version, "OpenSSH") {
		t.Fatalf("real client: %+v", vs)
	}
}

func fileExists(p string) bool { fi, err := os.Stat(p); return err == nil && !fi.IsDir() }

// Regression (final review #1): if a write fails partway through Apply,
// the files already written are restored (or removed if Apply created
// them), so the three files never disagree.
func TestApplyRollsBackOnFailure(t *testing.T) {
	p := testHome(t)
	hk := strings.TrimSuffix(testKeyLine(t), " bruny")
	if _, err := p.Apply(Commit{
		Proxy:    "C:/b/bruny.exe",
		Hosts:    func([]string) []string { return []string{"old"} },
		HostKeys: KnownHosts{"old": {hk}},
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := func() map[string]string {
		m := map[string]string{}
		for _, f := range []string{ConfigFile, KnownHostsFile, StateFile} {
			b, err := os.ReadFile(filepath.Join(p.Bruny, f))
			switch {
			case os.IsNotExist(err):
				m[f] = "<missing>"
			case err != nil:
				t.Fatal(err)
			default:
				m[f] = string(b)
			}
		}
		return m
	}
	before := snapshot()
	if before[StateFile] != "<missing>" {
		t.Fatal("setup: state file exists")
	}
	change := Commit{
		Proxy:     "C:/b/bruny.exe",
		Hosts:     func(e []string) []string { return append(e, "new") },
		HostKeys:  KnownHosts{"new": {hk}},
		Installed: map[string]Installed{"id-new": {"new", "SHA256:x"}},
	}
	// Fail each write in turn: the last (ssh_config), then the middle one.
	for _, failOn := range []string{ConfigFile, StateFile} {
		boom := errors.New("disk full")
		testBeforeWrite = func(name string) error {
			if name == failOn {
				return boom
			}
			return nil
		}
		_, err := p.Apply(change)
		testBeforeWrite = func(string) error { return nil }
		if !errors.Is(err, boom) {
			t.Fatalf("fail on %s: err %v", failOn, err)
		}
		if after := snapshot(); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatalf("fail on %s: files changed\nbefore %q\nafter  %q", failOn, before, after)
		}
	}
	// Without the failure, the same commit applies.
	if names, err := p.Apply(change); err != nil || strings.Join(names, ",") != "new,old" {
		t.Fatalf("%v %v", names, err)
	}
}

// Regression (final review #2): with a redirected home, an existing
// "Include ~/.bruny/ssh_config" does not stand in for bruny's line even
// while $HOME points at that home: "ssh -F" without HOME resolves "~" to
// the profile folder.
func TestRedirectedTildeIncludeNotEnough(t *testing.T) {
	home := includeTestPaths(t).Home
	profile := filepath.Join(filepath.Dir(home), "Profile")
	p := pathsWith(home, profile, home)
	line, err := p.IncludeLine()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("Include ~/.bruny/ssh_config\nHost x\n")
	out, changed := AddInclude(data, line, p.IncludeMatcher())
	if !changed || !bytes.HasPrefix(out, []byte(line+"\n")) {
		t.Fatalf("redirected ~ Include kept bruny's line out: %q", out)
	}
	// Not redirected, HOME = profile: "~" is fine.
	q := pathsWith(home, home, home)
	if _, changed := AddInclude(data, "Include ~/.bruny/ssh_config", q.IncludeMatcher()); changed {
		t.Fatal("~ Include not counted for a home that is the profile")
	}
}

// Regression (final review #3): a wildcard never matches the leading "."
// of a path component (OpenSSH's glob; verified for both Windows clients).
func TestIncludeGlobSkipsDotComponents(t *testing.T) {
	m := includeTestPaths(t).IncludeMatcher()
	for _, c := range []struct {
		arg  string
		want bool
	}{
		{"~/*/ssh_config", false},
		{"~/?bruny/ssh_config", false},
		{"~/[.]bruny/ssh_config", false},
		{"~/.b*/ssh_config", true},
		{"~/.bruny/*", true},
		// Final review: a wildcard component before ".." is never
		// collapsed into a match by Clean.
		{"~/[.]bruny/../.bruny/ssh_config", false},
		{"~/*/../.bruny/ssh_config", false},
		{"~/.b*/../.bruny/ssh_config", false},
		{"~/x/../.bruny/ssh_*", true},
		{"~/.bruny/ssh_conf?g", true},
	} {
		if got := m(c.arg) == AllClients; got != c.want {
			t.Errorf("%q matched %v, want %v", c.arg, got, c.want)
		}
	}
}

const fakeSSHEnv = "BRUNY_SSHCFG_FAKE_SSH_BANNER"

func TestMain(m *testing.M) {
	// Run as a fake "ssh -V" that prints a banner and exits 0.
	if banner := os.Getenv(fakeSSHEnv); banner != "" {
		fmt.Fprintln(os.Stderr, banner)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Regression (final review #5): only a real version banner makes a client
// usable; a zero-exit "OpenSSH unavailable" does not.
func TestClientVersionBanner(t *testing.T) {
	for _, c := range []struct {
		banner string
		ok     bool
	}{
		{"OpenSSH unavailable", false},
		{"Error: OpenSSH_9.5 not found", false},
		{"OpenSSH_", false},
		{"OpenSSH_10.3p1, OpenSSL 3.5.6 7 Apr 2026", true},
		{"OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2", true},
	} {
		t.Setenv(fakeSSHEnv, c.banner)
		v, ok := clientVersion(context.Background(), os.Args[0])
		if ok != c.ok || !strings.Contains(v, c.banner) {
			t.Errorf("%q: version %q ok %v, want ok %v", c.banner, v, ok, c.ok)
		}
	}
}

// Final review: ~/[.]bruny/../.bruny/ssh_config reaches no client.
func TestIncludeWildcardBeforeDotDot(t *testing.T) {
	if got := includeTestPaths(t).IncludeMatcher()("~/[.]bruny/../.bruny/ssh_config"); got != 0 {
		t.Fatalf("matched clients %b, want none", got)
	}
}
