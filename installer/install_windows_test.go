package installer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestInstall(t *testing.T) {
	// Record inputs read by subprocesses so go test invalidates its result when they change.
	for _, path := range []string{
		"install.ps1", "install_test.ps1", "testdata/installer.Tests.ps1", "testdata/release/main.go",
		"testdata/redirect_test.ps1",
		"../cmd/bruny/main.go", "../internal/update/install_windows.go",
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	release := installerRelease(t)
	for _, shell := range []struct{ name, version string }{
		{"powershell.exe", "5.1"},
		{"pwsh.exe", "7"},
	} {
		t.Run(shell.name, func(t *testing.T) {
			path, err := exec.LookPath(shell.name)
			if err != nil {
				if strings.EqualFold(os.Getenv("CI"), "true") {
					t.Fatalf("CI requires %s: %v", shell.name, err)
				}
				t.Skipf("%s is unavailable: %v", shell.name, err)
			}
			t.Run("GitHubReleaseRedirects", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				cmd := exec.CommandContext(ctx, path, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
					"-File", "testdata/redirect_test.ps1", "-ExpectedPSVersion", shell.version)
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%s: %v\n%s", path, err, output)
				}
				t.Logf("%s", output)
			})
			for _, scenario := range []string{
				"FreshInstall", "ChecksumMismatch", "Arm64", "WowOverride", "ReplaceRunningExe",
				"CrossOriginRedirect", "PercentInstallDir", "ProtectedStage", "OccupiedPublish", "ShortInstallDir",
			} {
				t.Run(scenario, func(t *testing.T) {
					runInstallTest(t, path, shell.version, release, scenario)
				})
			}
			if shell.version == "5.1" {
				t.Run("InheritedModulePath", func(t *testing.T) {
					pwsh, err := exec.LookPath("pwsh.exe")
					if err != nil {
						t.Skipf("pwsh.exe is unavailable: %v", err)
					}
					runInstallTest(t, pwsh, shell.version, release, "InheritedModulePath")
				})
			}
		})
	}
}

func windowsPathName(t *testing.T, path string, getPathName func(*uint16, *uint16, uint32) (uint32, error)) string {
	t.Helper()
	input, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var name [32768]uint16
	n, err := getPathName(input, &name[0], uint32(len(name)))
	if err != nil || n == 0 || n >= uint32(len(name)) {
		t.Fatalf("resolve Windows path name for %q: length %d, error %v", path, n, err)
	}
	return windows.UTF16ToString(name[:n])
}

type testRelease struct {
	url   string
	probe string
}

func installerRelease(t *testing.T) testRelease {
	t.Helper()
	goExe := filepath.Join(os.Getenv("GOROOT"), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		goExe = "go.exe"
	}
	dir := windowsPathName(t, t.TempDir(), windows.GetLongPathName)
	build := func(name, version, pkg string) []byte {
		t.Helper()
		path := filepath.Join(dir, name)
		cmd := exec.Command(goExe, "build", "-ldflags", "-X main.version="+version, "-o", path, pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s fixture: %v\n%s", name, err, output)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	assets := make(map[string][]byte)
	var checksums, badChecksums strings.Builder
	// Both assets run on the test host. Their versions distinguish the two download names.
	for _, variant := range []struct{ arch, version string }{
		{"amd64", "v0.6.2"},
		{"arm64", "v0.6.3"},
	} {
		name := "bruny-windows-" + variant.arch + ".exe"
		data := build(name, variant.version, "./testdata/release")
		assets["/"+name] = data
		assets["/bad/"+name] = data
		fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256(data), name)
		fmt.Fprintf(&badChecksums, "%064x  %s\n", 0, name)
	}
	assets["/SHA256SUMS"] = []byte(checksums.String())
	assets["/bad/SHA256SUMS"] = []byte(badChecksums.String())
	const cleanupAsset = "bruny-windows-amd64.exe"
	bruny := build("bruny.exe", "v0.6.3", "../cmd/bruny")
	assets["/cleanup/"+cleanupAsset] = bruny
	assets["/cleanup/SHA256SUMS"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(bruny), cleanupAsset)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := assets[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Logf("serve %s: %v", r.URL.Path, err)
		}
	}))
	t.Cleanup(server.Close)
	return testRelease{url: server.URL, probe: filepath.Join(dir, cleanupAsset)}
}

func rejectedInstallRelease(t *testing.T, scenario string) string {
	t.Helper()
	var requests atomic.Int32
	handler := http.NotFound
	wantRequests := int32(0)
	if scenario == "CrossOriginRedirect" {
		var connections atomic.Int32
		target := httptest.NewUnstartedServer(http.NotFoundHandler())
		// Count accepted connections even if the client rejects the fixture certificate.
		target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
		target.Config.ErrorLog = log.New(io.Discard, "", 0)
		target.StartTLS()
		t.Cleanup(func() {
			target.Close()
			if got := connections.Load(); got != 0 {
				t.Errorf("unrelated HTTPS origin accepted %d connections, want 0", got)
			}
		})
		handler = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
		}
		wantRequests = 1
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(func() {
		source.Close()
		if got := requests.Load(); got != wantRequests {
			t.Errorf("release server received %d requests, want %d", got, wantRequests)
		}
	})
	return source.URL
}

func runInstallTest(t *testing.T, shell, version string, release testRelease, scenario string) {
	t.Helper()
	var id [16]byte
	rand.Read(id[:])
	key := fmt.Sprintf(`Software\BrunyInstallTest-%x`, id)
	t.Cleanup(func() {
		err := registry.DeleteKey(registry.CURRENT_USER, key)
		if !errors.Is(err, registry.ErrNotExist) {
			t.Errorf("PowerShell left test registry key %s (fallback deletion: %v)", key, err)
		}
	})

	script, err := filepath.Abs("install_test.ps1")
	if err != nil {
		t.Fatal(err)
	}
	dir := windowsPathName(t, t.TempDir(), windows.GetLongPathName)
	installDir := filepath.Join(dir, "Bruny test install")
	if scenario == "PercentInstallDir" {
		installDir = filepath.Join(dir, "Bruny %BRUNY_INSTALL_TEST_SEED% install")
	}
	var inputDir string
	if scenario == "ShortInstallDir" {
		shortDir := windowsPathName(t, dir, windows.GetShortPathName)
		if strings.EqualFold(shortDir, dir) {
			t.Skip("test directory has no 8.3 alias")
		}
		inputDir = filepath.Join(shortDir, filepath.Base(installDir))
	}
	if scenario == "CrossOriginRedirect" || scenario == "PercentInstallDir" {
		release.url = rejectedInstallRelease(t, scenario)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(),
		"BRUNY_INSTALL_TEST_BASE="+release.url,
		"BRUNY_INSTALL_TEST_DIR="+installDir,
		"BRUNY_INSTALL_TEST_INPUT_DIR="+inputDir,
		"BRUNY_INSTALL_TEST_PROBE="+release.probe,
		`BRUNY_INSTALL_TEST_REG_PATH=HKCU:\`+key,
		"BRUNY_INSTALL_TEST_CASE="+scenario,
		"BRUNY_INSTALL_TEST_PS_VERSION="+version,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", shell, err, output)
	}
	t.Logf("%s", output)
}
