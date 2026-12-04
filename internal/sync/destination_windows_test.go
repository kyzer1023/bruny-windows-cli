package sync

import (
	"archive/tar"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

func TestPullDestinationWindowsCreatesAndPinsMissingDirectories(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(parent, 0755); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(parent, "missing", "destination")
	dest, err := openPullDestination(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("owned handles", func(t *testing.T) {
		defer dest.close()
		if dest.existingPath() != parent || dest.exists() {
			t.Fatalf("existing destination folder = %q, destination exists = %v", dest.existingPath(), dest.exists())
		}
		assertDestinationAbsent(t, filepath.Dir(base))
		if err := os.Rename(parent, parent+"-moved"); err == nil {
			t.Fatal("renamed the anchor during planning")
		}
		if err := dest.create(); err != nil {
			t.Fatal(err)
		}
		if !dest.exists() || dest.existingPath() != base {
			t.Fatalf("created destination folder = %q, destination exists = %v", dest.existingPath(), dest.exists())
		}
		for _, dir := range []string{filepath.Dir(base), base} {
			if err := os.Rename(dir, dir+"-moved"); err == nil {
				t.Fatalf("renamed pinned folder %q", dir)
			}
		}
	})
	if t.Failed() {
		return
	}
	if err := os.Rename(parent, parent+"-moved"); err != nil {
		t.Fatalf("rename with sync handles closed: %v", err)
	}
}

func TestPullDestinationWindowsRefusesNewlyPresentDirectory(t *testing.T) {
	parent := t.TempDir()
	first := filepath.Join(parent, "missing")
	base := filepath.Join(first, "destination")
	dest, err := openPullDestination(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.close()
	if err := os.Mkdir(first, 0755); err != nil {
		t.Fatal(err)
	}
	if err := dest.create(); !errors.Is(err, os.ErrExist) {
		t.Fatalf("create with a newly present directory = %v", err)
	}
	assertDestinationAbsent(t, base)
}

func TestPullDestinationWindowsRefusesJunction(t *testing.T) {
	outside := t.TempDir()
	junction := filepath.Join(t.TempDir(), "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if dest, err := openPullDestination(filepath.Join(junction, "missing")); err == nil {
		dest.close()
		t.Fatal("accepted a junction as a destination ancestor")
	} else if !strings.Contains(err.Error(), "ordinary folder") {
		t.Fatalf("destination junction error: %v", err)
	}
	assertDestinationAbsent(t, filepath.Join(outside, "missing"))
}

func TestPullDestinationWindowsRunPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, records, destinationName, wantErr string
		dryRun                                  bool
	}{
		{name: "dry run", dryRun: true},
		{name: "invalid source name", records: "f\t0\t1740000000\t644\x00./NUL\x00\x00", wantErr: "reserved device name"},
		{name: "invalid destination name", destinationName: "NUL", wantErr: "Windows device path"},
		{name: "empty transfer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "missing")
			name := tc.destinationName
			if name == "" {
				name = "destination"
			}
			base := filepath.Join(missing, name)
			dialer, vm := destinationTestMachine(t, func(script string, _ []byte) fakebruny.ExecResult {
				if !strings.Contains(script, "exec find") {
					return fakebruny.ExecResult{Exit: 1}
				}
				return fakebruny.ExecResult{Stdout: []byte(magic + "D\x00" + tc.records)}
			})
			err := Run(t.Context(), dialer, vm, false, "~/source/", base, Options{DryRun: tc.dryRun})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("pull error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.dryRun || tc.wantErr != "" {
				assertDestinationAbsent(t, missing)
				return
			}
			entries, err := os.ReadDir(base)
			if err != nil || len(entries) != 0 {
				t.Fatalf("empty pull destination entries = %v, %v", entries, err)
			}
		})
	}
}

func TestPullDestinationWindowsRunKeepsRootThroughDeletesAndMetadata(t *testing.T) {
	base := filepath.Join(t.TempDir(), "destination")
	stamp := time.Unix(1740000000, 0)
	for _, rel := range []string{"replaced/child", "kept/extra"} {
		file := localPath(base, rel)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(localPath(base, "kept"), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	var observed []string
	var mu sync.Mutex
	dialer, vm := destinationTestMachine(t, func(script string, input []byte) fakebruny.ExecResult {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(script, "exec find") {
			return fakebruny.ExecResult{Stdout: []byte(magic + "D\x00d\t0\t1740000000\t755\x00./kept\x00\x00f\t3\t1740000000\t644\x00./replaced\x00\x00")}
		}
		if err := os.Rename(base, base+"-moved"); err == nil {
			observed = append(observed, "destination was unlocked")
			return fakebruny.ExecResult{Exit: 1}
		}
		var absent string
		var item pullTarItem
		switch string(input) {
		case "./replaced\x00":
			absent = "replaced"
			item = pullTarItem{header: tar.Header{Name: "./replaced", Typeflag: tar.TypeReg, Size: 3}, data: "new"}
		case "./kept\x00":
			absent = "kept/extra"
			item = pullTarItem{header: tar.Header{Name: "./kept/", Typeflag: tar.TypeDir}}
		default:
			observed = append(observed, fmt.Sprintf("unexpected request %q", input))
			return fakebruny.ExecResult{Exit: 1}
		}
		if _, err := os.Lstat(localPath(base, absent)); !errors.Is(err, os.ErrNotExist) {
			observed = append(observed, fmt.Sprintf("%s remained: %v", absent, err))
			return fakebruny.ExecResult{Exit: 1}
		}
		observed = append(observed, absent)
		return fakebruny.ExecResult{Stdout: pullFixtureGzip(pullTarBytes(item))}
	})
	err := Run(t.Context(), dialer, vm, false, "~/source/", base, Options{Delete: true})
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		t.Fatalf("pull failed: %v (observed %v)", err, observed)
	}
	if strings.Join(observed, ",") != "replaced,kept/extra" {
		t.Fatalf("observed deletion and restore order = %v", observed)
	}
	pullTestFile(t, base, "replaced", "new")
	info, err := os.Stat(localPath(base, "kept"))
	if err != nil || !info.ModTime().Equal(stamp) {
		t.Fatalf("kept directory metadata = %v, %v", info, err)
	}
	if err := os.Rename(base, base+"-moved"); err != nil {
		t.Fatalf("rename after Run returned: %v", err)
	}
}

func destinationTestMachine(t *testing.T, exec func(string, []byte) fakebruny.ExecResult) (*wsproto.Dialer, string) {
	t.Helper()
	const key = "destination-test"
	fake := fakebruny.New(key)
	t.Cleanup(fake.Close)
	fake.WS.Exec = exec
	return &wsproto.Dialer{BaseURL: fake.URL, APIKey: key, HTTP: fake.Client()}, fake.AddVM("sync-test", "default-4g")
}

func assertDestinationAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected destination folder %q to be absent, stat = %v", path, err)
	}
}
