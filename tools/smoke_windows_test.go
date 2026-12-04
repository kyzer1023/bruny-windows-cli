package tools_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

var smokeKey = "abx_offline_smoke_" + rand.Text()
var smokeErrorMargin = regexp.MustCompile(`(?m)^[ \t]*\|[ \t]*`)

type smokeScenario string

const (
	smokeOffline       smokeScenario = "Offline"
	smokeExecFailure   smokeScenario = "CleanupOnFailure"
	smokeMalformedList smokeScenario = "MalformedCleanupList"
	smokeLateCreate    smokeScenario = "LateCreateCleanup"
	smokePublicLink    smokeScenario = "AnonymousHostPayload"
)

func TestSmoke(t *testing.T) {
	bruny := filepath.Join(t.TempDir(), "CLI with spaces", "bruny.exe")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	goExe := filepath.Join(os.Getenv("GOROOT"), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		goExe = "go.exe"
	}
	build := exec.CommandContext(ctx, goExe, "build", "-o", bruny, "../cmd/bruny")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bruny: %v\n%s", err, out)
	}

	for _, shell := range []struct{ name, version string }{{"powershell.exe", "5.1"}, {"pwsh.exe", "7"}} {
		t.Run(shell.name, func(t *testing.T) {
			exe, err := exec.LookPath(shell.name)
			if err != nil {
				if shell.version == "5.1" || strings.EqualFold(os.Getenv("CI"), "true") {
					t.Fatalf("PowerShell %s is required: %v", shell.version, err)
				}
				t.Skipf("PowerShell %s is unavailable: %v", shell.version, err)
			}
			t.Run("Parse", func(t *testing.T) { parseSmokeScripts(t, exe, shell.version) })
			for _, scenario := range []smokeScenario{smokeOffline, smokeExecFailure, smokeMalformedList, smokeLateCreate, smokePublicLink} {
				t.Run(string(scenario), func(t *testing.T) { runSmoke(t, exe, bruny, scenario) })
			}
		})
	}
}

func parseSmokeScripts(t *testing.T, shell, version string) {
	t.Helper()
	paths, err := filepath.Glob("smoke*.ps1")
	if err != nil || len(paths) == 0 {
		t.Fatalf("discover smoke scripts: %v (%v)", paths, err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	// Parse without loading cmdlets into a shell with a cold module cache.
	const parse = `
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
if ($PSVersionTable.PSVersion -ge [version]'7.4') { $PSStyle.OutputRendering = 'PlainText' }
$version = $PSVersionTable.PSVersion.ToString()
if ($version -notmatch '^VERSION\.') { throw "Unexpected PowerShell version: $version" }
foreach ($path in [IO.Directory]::EnumerateFiles($PWD.ProviderPath, 'smoke*.ps1')) {
    if ([IO.Path]::GetExtension($path) -ne '.ps1') { continue }
    $file = [IO.Path]::GetFileName($path)
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -ne 0) { throw "${file}: $($errors -join [Environment]::NewLine)" }
    [Console]::WriteLine("$version parsed $file")
}`
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
		strings.Replace(parse, "VERSION", strings.ReplaceAll(version, ".", `\.`), 1))
	cmd.Env = smokeEnv(t.TempDir())
	out, err := cmd.CombinedOutput()
	if ctxErr := ctx.Err(); ctxErr != nil {
		t.Fatalf("parse smoke scripts: %v\n%s", ctxErr, out)
	}
	if err != nil {
		t.Fatalf("parse smoke scripts: %v\n%s", err, out)
	}
	for _, path := range paths {
		if !bytes.Contains(out, []byte("parsed "+path)) {
			t.Fatalf("missing parser result for %s\n%s", path, out)
		}
	}
	t.Logf("%s", out)
}

func runSmoke(t *testing.T, shell, bruny string, scenario smokeScenario) {
	t.Helper()
	server := fakebruny.NewHTTP(smokeKey)
	defer server.Close()
	untouched := server.AddVM("existing-fake-vm", "default-4g")
	var execFailed atomic.Bool
	var host smokeHost
	switch scenario {
	case smokeExecFailure, smokeMalformedList:
		server.WS.Exec = func(string, []byte) fakebruny.ExecResult {
			execFailed.Store(true)
			return fakebruny.ExecResult{Exit: 42, Stderr: []byte("injected smoke failure\n")}
		}
	case smokeOffline, smokePublicLink:
		server.HostLinkBaseURL = host.start(t, scenario == smokePublicLink)
		remote := newSmokeRemote(t, &host.ready)
		server.WS.Exec = remote.run
	}
	apiFault := smokeAPIFault{scenario: scenario, execFailed: &execFailed, existingVM: server.VM(untouched)}
	url := apiFault.start(t, server)

	home := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", "smoke.ps1", "-BrunyExe", bruny, "-BaseUrl", url,
		"-SkipSSH", "-SkipConPTY", "-IncludeSnapshots")
	cmd.Env = append(smokeEnv(home), "BRUNY_API_KEY="+smokeKey)
	if scenario == smokeOffline {
		// The host and sync checks must run the real curl and Git even when
		// another executable of the same name appears later on PATH.
		for _, exe := range []string{"curl.exe", "git.exe"} {
			if err := os.WriteFile(filepath.Join(home, exe), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		cmd.Env = append(cmd.Env, "PATH="+os.Getenv("PATH")+string(os.PathListSeparator)+home)
	}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte(smokeKey)) {
		t.Fatal("smoke script printed the API key")
	}
	// PowerShell 7 can wrap an exception and prefix its continuation lines with a gutter.
	diagnostic := strings.Join(strings.Fields(smokeErrorMargin.ReplaceAllString(string(out), "")), " ")
	wantVMs, wantDeletes := 1, 1
	const cleanupError = "Could not remove or verify "
	var wantFailure string
	switch scenario {
	case smokeOffline:
		wantDeletes = 3
	case smokeExecFailure:
		wantFailure = "exec uname exited 42, expected 0"
	case smokeMalformedList:
		wantFailure = cleanupError + "machine "
		wantVMs, wantDeletes = 2, 0
	case smokeLateCreate:
		wantFailure = "Create machine failed."
	case smokePublicLink:
		wantFailure = "The hosted link returned the smoke fixture without its token."
	}
	if wantFailure != "" {
		if _, exited := err.(*exec.ExitError); !exited || ctx.Err() != nil || !strings.Contains(diagnostic, wantFailure) {
			t.Fatalf("expected smoke to report %q: %v\n%s", wantFailure, err, out)
		}
		if strings.Contains(diagnostic, "Smoke passed. Confirmed ") {
			t.Fatalf("smoke reported successful cleanup after failure\n%s", out)
		}
	} else if err != nil {
		for _, s := range server.Sessions() {
			select {
			case <-s.Done():
				command := s.Command[:min(72, len(s.Command))]
				t.Logf("fake exec %q received %d binary bytes", command, len(smokeStdin(s)))
			default:
				t.Log("an exec session was still open")
			}
		}
		t.Fatalf("offline smoke: %v\n%s", err, out)
	}
	if scenario != smokeMalformedList && strings.Contains(diagnostic, cleanupError) {
		t.Fatalf("smoke could not verify cleanup\n%s", out)
	}
	if scenario == smokeMalformedList && apiFault.listReads.Load() < 1 {
		t.Fatal("cleanup never received the malformed VM list")
	}
	if scenario == smokeLateCreate && apiFault.listReads.Load() < 2 {
		t.Fatalf("cleanup did not retry machine discovery\n%s", out)
	}
	if n := server.VMCount(); n != wantVMs || server.VM(untouched) == nil {
		t.Fatalf("expected %d VMs including the pre-existing VM after cleanup, found %d VMs\n%s", wantVMs, n, out)
	}
	if scenario == smokeOffline || scenario == smokePublicLink {
		host.assertTraffic(t)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "wincli-smoke-") {
			t.Errorf("smoke left a temporary path: %s", entry.Name())
		}
	}
	assertSmokeTraffic(t, server, wantDeletes, scenario == smokeOffline)
}

func smokeEnv(home string) []string {
	var env []string
	for _, key := range []string{"SystemRoot", "SystemDrive", "WINDIR", "OS", "PATH", "COMSPEC", "PATHEXT", "ProgramFiles", "ProgramFiles(x86)"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return append(env,
		"HOME="+home, "USERPROFILE="+home, "TMP="+home, "TEMP="+home,
		"APPDATA="+home, "LOCALAPPDATA="+home,
		"PSModuleAnalysisCachePath="+filepath.Join(home, "ModuleAnalysisCache"),
		"BRUNY_CONFIG="+filepath.Join(home, "config.json"),
		"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1",
		"GIT_CONFIG_NOSYSTEM=1", "NO_COLOR=1")
}

func assertSmokeTraffic(t *testing.T, server *fakebruny.Server, wantDeletes int, offline bool) {
	t.Helper()
	var created, deleted, actions, wakes, links, snapshots, forks, restores int
	for _, r := range server.Requests() {
		switch {
		case r.Method == "POST" && r.Path == "/v1/vms":
			created++
		case r.Method == "DELETE" && strings.HasPrefix(r.Path, "/v1/vms/"):
			deleted++
		case r.Method == "POST" && strings.HasSuffix(r.Path, "/actions"):
			actions++
		case r.Method == "POST" && strings.HasSuffix(r.Path, "/wake"):
			wakes++
		case r.Method == "DELETE" && strings.HasPrefix(r.Path, "/v1/links/"):
			links++
		case r.Method == "DELETE" && strings.HasPrefix(r.Path, "/v1/snapshots/"):
			snapshots++
		case r.Method == "POST" && strings.HasSuffix(r.Path, "/fork"):
			forks++
		case r.Method == "POST" && strings.HasSuffix(r.Path, "/restore"):
			restores++
		}
	}
	if created != 1 || deleted != wantDeletes {
		t.Fatalf("expected 1 VM create and %d VM deletes, got %d creates and %d deletes", wantDeletes, created, deleted)
	}
	if !offline {
		return
	}
	if actions < 2 || wakes != 1 || links != 1 || snapshots != 1 || forks != 1 || restores != 1 {
		t.Errorf("missing smoke traffic (actions %d, wakes %d, link deletes %d, snapshot deletes %d, forks %d, restores %d)",
			actions, wakes, links, snapshots, forks, restores)
	}
	var binaryStdin, largeFallback, largeStdin bool
	var pushArchive, pullArchive bool
	var invalidListings int
	for _, s := range server.Sessions() {
		<-s.Done()
		switch s.Command {
		case "sha256sum":
			binaryStdin = len(smokeStdin(s)) == 128<<10
		case "sh":
			stdin := smokeStdin(s)
			largeStdin = len(stdin) > wsproto.MaxCommand && bytes.HasSuffix(stdin, []byte("\necho bruny-smoke-script-tail\n"))
		}
		if strings.Contains(s.Command, "bruny-smoke-large") {
			msg, _ := json.Marshal(map[string]string{"command": s.Command})
			largeFallback = !s.HeaderAccepted && len(msg) > wsproto.MaxCommand-1024 && len(msg) <= wsproto.MaxCommand
		}
		pushArchive = pushArchive || strings.Contains(s.Command, `tar -xpf "$stage/archive"`)
		pullArchive = pullArchive || strings.Contains(s.Command, "exec tar --null --no-recursion")
		if strings.Contains(s.Command, `-sync/names'`) && strings.Contains(s.Command, "exec find") {
			invalidListings++
		}
	}
	if !binaryStdin || !largeFallback || !largeStdin {
		t.Errorf("exec coverage: binary stdin %t, near-limit command in the first WebSocket message %t, large script stdin %t",
			binaryStdin, largeFallback, largeStdin)
	}
	if !pushArchive || !pullArchive || invalidListings != 2 {
		t.Errorf("sync coverage: push archive %t, pull archive %t, invalid-name listings %d", pushArchive, pullArchive, invalidListings)
	}
}

func smokeStdin(session *fakebruny.WSSession) []byte {
	var stdin []byte
	for _, msg := range session.Messages() {
		if msg.Binary {
			stdin = append(stdin, msg.Data...)
		}
	}
	return stdin
}
