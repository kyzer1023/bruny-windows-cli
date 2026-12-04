package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	t4CurrentVersion = "v0.6.2"
	t4ReleaseVersion = "v0.6.3"
)

func TestSelfUpdateT4(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs Windows CLI executables")
	}
	buildDir := t.TempDir()
	current := buildBruny(t, buildDir, t4CurrentVersion)
	release := buildBruny(t, buildDir, t4ReleaseVersion)
	dev := buildBruny(t, buildDir, "dev")
	asset := "bruny-windows-" + runtime.GOARCH + ".exe"
	assetPath := "/cli/" + asset
	sums := fmt.Sprintf("%x  %s\n", sha256.Sum256(release), asset)
	allRequests := []string{"/cli/VERSION", "/cli/SHA256SUMS", assetPath}

	t.Run("force cannot bypass a public build's signature requirement", func(t *testing.T) {
		// Model a public build whose signature was stripped after linking.
		public := buildBruny(t, t.TempDir(), t4CurrentVersion, "-X github.com/kyzer1023/bruny-windows-cli/internal/update.requireUpdateSignature=true")
		exe := installBruny(t, t.TempDir(), public)
		server, requests := serveRelease(t, assetPath, release, sums)
		mustFailBruny(t, exe, server.URL+"/cli", "update", "--force")
		requests.assert(t, allRequests...)
		assertFileBytes(t, exe, public)
		assertNoUpdateFiles(t, exe)
	})

	t.Run("cleans a committed backup while another install holds the mutex", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		server, requests := serveRelease(t, assetPath, release, sums)
		mustRunBruny(t, exe, server.URL+"/cli/", "update")
		requests.assert(t, allRequests...)
		assertFileBytes(t, exe, release)
		assertOwnedUpdateBackup(t, exe, current)
		unlock, err := lockInstall(2500)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		assertBrunyVersion(t, exe, t4ReleaseVersion)
		assertNoUpdateFiles(t, exe)
	})

	t.Run("cleans the committed backup after the previous executable exits", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		checking := make(chan struct{})
		finishCheck := make(chan struct{})
		checkServer, _ := recordReleaseRequests(t, func(w http.ResponseWriter, r *http.Request) {
			close(checking)
			select {
			case <-finishCheck:
				fmt.Fprintln(w, t4ReleaseVersion)
			case <-r.Context().Done():
			}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, exe, "update", "--check")
		cmd.Dir = filepath.Dir(exe)
		cmd.Env = append(cmd.Environ(), "BRUNY_UPDATE_URL="+checkServer.URL+"/cli")
		finished := make(chan struct{})
		var checkOutput []byte
		var checkErr error
		go func() {
			checkOutput, checkErr = cmd.CombinedOutput()
			close(finished)
		}()
		defer func() {
			cancel()
			<-finished
		}()
		select {
		case <-checking:
		case <-finished:
			t.Fatalf("the previous executable exited before checking: %v\n%s", checkErr, checkOutput)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}

		server, _ := serveRelease(t, assetPath, release, sums)
		mustRunBruny(t, exe, server.URL+"/cli", "update")
		assertBrunyVersion(t, exe, t4ReleaseVersion)
		assertOwnedUpdateBackup(t, exe, current)

		close(finishCheck)
		<-finished
		if checkErr != nil {
			t.Fatalf("the previous executable could not complete its check: %v\n%s", checkErr, checkOutput)
		}
		assertBrunyVersion(t, exe, t4ReleaseVersion)
		assertNoUpdateFiles(t, exe)
	})

	t.Run("leaves user-owned old files in place on version check and update", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		oldFiles := map[string][]byte{
			exe + ".old":     []byte("user backup"),
			exe + ".old-123": []byte("numbered user backup"),
		}
		for path, data := range oldFiles {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		server, requests := serveRelease(t, assetPath, release, sums)
		assertBackups := func() {
			t.Helper()
			for path, data := range oldFiles {
				assertFileBytes(t, path, data)
			}
		}
		assertBrunyVersion(t, exe, t4CurrentVersion)
		assertBackups()
		mustRunBruny(t, exe, server.URL+"/cli", "update", "--check")
		assertBackups()
		mustRunBruny(t, exe, server.URL+"/cli", "update")
		requests.assert(t, append([]string{"/cli/VERSION"}, allRequests...)...)
		assertBackups()
		backup := assertOwnedUpdateBackup(t, exe, current)
		assertBrunyVersion(t, exe, t4ReleaseVersion)
		assertBackups()
		for _, path := range []string{backup, backup + backupOwnerSuffix} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("owned file survived startup cleanup %s: %v", path, err)
			}
		}
	})

	t.Run("check fetches only VERSION even with force", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		server, requests := serveRelease(t, assetPath, release, sums)
		for _, args := range [][]string{{"update", "--check"}, {"update", "--check", "--force"}} {
			out := mustRunBruny(t, exe, server.URL+"/cli", args...)
			if !strings.Contains(out, t4ReleaseVersion) {
				t.Errorf("update %v did not report %s: %s", args[1:], t4ReleaseVersion, out)
			}
		}
		requests.assert(t, "/cli/VERSION", "/cli/VERSION")
		assertFileBytes(t, exe, current)
		assertNoUpdateFiles(t, exe)
	})

	for _, tc := range []struct {
		name       string
		sums       string
		diagnostic string
	}{
		{"checksum mismatch", fmt.Sprintf("%x  %s\n", sha256.Sum256(current), asset), "the download did not match its checksum; try again"},
		{"manifest lacks requested asset", fmt.Sprintf("%x  other.exe\n", sha256.Sum256(release)), "no checksum"},
		{"manifest has non-hex checksum", strings.Repeat("z", 64) + "  " + asset + "\n", "SHA256SUMS"},
		{"manifest has short checksum", "0123  " + asset + "\n", "SHA256SUMS"},
		{"manifest uses a single space", fmt.Sprintf("%x %s\n", sha256.Sum256(release), asset), "SHA256SUMS"},
		{"manifest repeats requested asset", sums + sums, "SHA256SUMS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe := installBruny(t, t.TempDir(), current)
			server, requests := serveRelease(t, assetPath, release, tc.sums)
			out := mustFailBruny(t, exe, server.URL+"/cli", "update")
			if !strings.Contains(out, tc.diagnostic) {
				t.Errorf("update did not report %q: %s", tc.diagnostic, out)
			}
			if tc.name == "checksum mismatch" {
				requests.assert(t, allRequests...)
			} else {
				requests.assert(t, "/cli/VERSION", "/cli/SHA256SUMS")
			}
			assertFileBytes(t, exe, current)
			assertNoUpdateFiles(t, exe)
			assertBrunyVersion(t, exe, t4CurrentVersion)
		})
	}

	t.Run("dev requires force", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), dev)
		server, requests := serveRelease(t, assetPath, release, sums)
		out := mustRunBruny(t, exe, server.URL+"/cli", "update")
		if !strings.Contains(out, "--force") {
			t.Errorf("update did not tell the user how to update a dev build: %s", out)
		}
		requests.assert(t)
		assertFileBytes(t, exe, dev)
		assertNoUpdateFiles(t, exe)

		mustRunBruny(t, exe, server.URL+"/cli", "update", "--force")
		requests.assert(t, allRequests...)
		assertBrunyVersion(t, exe, t4ReleaseVersion)
	})

	for _, tc := range []struct {
		dir     string
		upgrade string
	}{
		{`scoop\apps\bruny\current`, "scoop update bruny"},
		{`Scoop\shims`, "scoop update bruny"},
		{`Microsoft\WinGet\Packages\Bruny.Bruny`, "winget upgrade Bruny.Bruny"},
		{`Microsoft\WinGet\Links`, "winget upgrade Bruny.Bruny"},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			exe := installBruny(t, filepath.Join(t.TempDir(), tc.dir), current)
			server, requests := serveRelease(t, assetPath, release, sums)
			out := mustRunBruny(t, exe, server.URL+"/cli", "update", "--force")
			if got := strings.TrimSpace(out); got != tc.upgrade {
				t.Errorf("update printed %q, want %q", got, tc.upgrade)
			}
			requests.assert(t)
			assertFileBytes(t, exe, current)
			assertNoUpdateFiles(t, exe)
		})
	}

	t.Run("rejects cross-origin redirect without reaching the target", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		cdn, cdnRequests := serveRelease(t, assetPath, release, sums)
		origin, originRequests := recordReleaseRequests(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, cdn.URL+"/cli/"+filepath.Base(r.URL.Path), http.StatusFound)
		})
		out := mustFailBruny(t, exe, origin.URL+"/release/download", "update")
		if !strings.Contains(out, "configured release origin") {
			t.Errorf("update did not report the cross-origin redirect: %s", out)
		}
		originRequests.assert(t, "/release/download/VERSION")
		cdnRequests.assert(t)
		assertFileBytes(t, exe, current)
		assertNoUpdateFiles(t, exe)
	})

	t.Run("rejects a redirect to non-loopback HTTP", func(t *testing.T) {
		proxy, proxyRequests := recordReleaseRequests(t, http.NotFound)
		t.Setenv("HTTP_PROXY", proxy.URL)
		t.Setenv("NO_PROXY", "")
		origin, originRequests := recordReleaseRequests(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://release.invalid/cli/VERSION", http.StatusFound)
		})
		exe := installBruny(t, t.TempDir(), current)
		out := mustFailBruny(t, exe, origin.URL+"/cli", "update")
		if !strings.Contains(strings.ToLower(out), "https") {
			t.Errorf("update did not report the prohibited URL scheme: %s", out)
		}
		originRequests.assert(t, "/cli/VERSION")
		proxyRequests.assert(t)
		assertFileBytes(t, exe, current)
		assertNoUpdateFiles(t, exe)
	})

	t.Run("rejects URL credentials before sending requests", func(t *testing.T) {
		exe := installBruny(t, t.TempDir(), current)
		cdn, cdnRequests := serveRelease(t, assetPath, release, sums)
		credentialURL, err := url.Parse(cdn.URL + "/cli")
		if err != nil {
			t.Fatal(err)
		}
		credentialURL.User = url.UserPassword("test-user", "test-password")
		mustFailBruny(t, exe, credentialURL.String(), "update")

		origin, originRequests := recordReleaseRequests(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, credentialURL.String()+"/VERSION", http.StatusFound)
		})
		mustFailBruny(t, exe, origin.URL+"/cli", "update")
		originRequests.assert(t, "/cli/VERSION")
		cdnRequests.assert(t)
		assertFileBytes(t, exe, current)
		assertNoUpdateFiles(t, exe)
	})
}

func buildBruny(t *testing.T, dir, version string, linkerFlags ...string) []byte {
	t.Helper()
	exe := filepath.Join(dir, "bruny-"+version+".exe")
	flags := append([]string{"-s -w -X main.version=" + version}, linkerFlags...)
	cmd := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-ldflags", strings.Join(flags, " "), "-o", exe, "./cmd/bruny")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(cmd.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOOS=windows", "GOARCH="+runtime.GOARCH, "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build bruny %s: %v\n%s", version, err, out)
	}
	return readUpdateFile(t, exe)
}

func installBruny(t *testing.T, dir string, binary []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "bruny.exe")
	if err := os.WriteFile(exe, binary, 0700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func runBruny(t *testing.T, exe, releaseURL string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.Env = append(cmd.Environ(),
		"BRUNY_UPDATE_URL="+releaseURL,
		"BRUNY_URL=http://127.0.0.1:1",
		"BRUNY_API_KEY=abx_t4_test_only",
		"BRUNY_CONFIG="+filepath.Join(cmd.Dir, "config.json"),
		"NO_COLOR=1",
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("bruny %v: %v\n%s", args, ctx.Err(), out)
	}
	return string(out), err
}

func mustRunBruny(t *testing.T, exe, releaseURL string, args ...string) string {
	t.Helper()
	out, err := runBruny(t, exe, releaseURL, args...)
	if err != nil {
		t.Fatalf("bruny %v: %v\n%s", args, err, out)
	}
	return out
}

func mustFailBruny(t *testing.T, exe, releaseURL string, args ...string) string {
	t.Helper()
	out, err := runBruny(t, exe, releaseURL, args...)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("bruny %v: expected a nonzero exit status, got %v\n%s", args, err, out)
	}
	return out
}

func assertBrunyVersion(t *testing.T, exe, want string) {
	t.Helper()
	if got := strings.TrimSpace(mustRunBruny(t, exe, "", "version")); got != want {
		t.Errorf("bruny version = %q, want %q", got, want)
	}
}

func readUpdateFile(t *testing.T, path string) []byte {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	if got := readUpdateFile(t, path); !bytes.Equal(got, want) {
		t.Errorf("%s SHA-256 = %x, want %x", path, sha256.Sum256(got), sha256.Sum256(want))
	}
}

func assertNoUpdateFiles(t *testing.T, exe string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), filepath.Base(exe)+".old") || strings.HasPrefix(entry.Name(), ".bruny-update-") {
			t.Errorf("unexpected updater file %q", entry.Name())
		}
	}
}

type releaseRequestLog struct {
	mu       sync.Mutex
	paths    []string
	problems []string
}

func recordReleaseRequests(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *releaseRequestLog) {
	t.Helper()
	log := &releaseRequestLog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.paths = append(log.paths, r.URL.Path)
		if r.Method != http.MethodGet {
			log.problems = append(log.problems, fmt.Sprintf("%s %s, want GET", r.Method, r.URL.Path))
		}
		if len(r.Header.Values("Authorization")) != 0 {
			log.problems = append(log.problems, "Authorization sent to "+r.URL.Path)
		}
		log.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server, log
}

func (log *releaseRequestLog) assert(t *testing.T, want ...string) {
	t.Helper()
	log.mu.Lock()
	defer log.mu.Unlock()
	got := slices.Clone(log.paths)
	want = slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("release requests = %v, want %v", got, want)
	}
	for _, problem := range log.problems {
		t.Error(problem)
	}
}

func serveRelease(t *testing.T, assetPath string, release []byte, sums string) (*httptest.Server, *releaseRequestLog) {
	t.Helper()
	return recordReleaseRequests(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/VERSION":
			fmt.Fprintln(w, t4ReleaseVersion)
		case "/cli/SHA256SUMS":
			fmt.Fprint(w, sums)
		case assetPath:
			w.Write(release)
		default:
			http.NotFound(w, r)
		}
	})
}
