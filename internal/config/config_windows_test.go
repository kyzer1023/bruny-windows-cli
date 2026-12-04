//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// grantEveryoneModify adds an "Everyone: Modify" ACE, as a shared folder
// such as D:\tools often has for Authenticated Users.
func grantEveryoneModify(t *testing.T, path string) {
	t.Helper()
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	grant := "*S-1-1-0:M" // icacls ignores (OI)(CI) on files
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		grant = "*S-1-1-0:(OI)(CI)M"
	}
	if out, err := exec.Command(icacls, path, "/grant", grant).CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
}

// Regression (review): a config folder others can write to lets them swap
// config.json, so neither Save nor Load may trust it.
func TestSharedConfigFolderIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := winsec.MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.json")
	if err := Save(p, &Config{APIKey: "abx_x"}); err != nil {
		t.Fatal(err)
	}
	grantEveryoneModify(t, dir)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "not private") {
		t.Fatalf("Load from a shared folder: %v", err)
	}
	if err := Save(p, &Config{APIKey: "abx_y"}); err == nil {
		t.Fatal("Save into a shared folder succeeded")
	}
}

func TestWritableConfigFileIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".bruny")
	p := filepath.Join(dir, "config.json")
	if err := Save(p, &Config{APIKey: "abx_x"}); err != nil {
		t.Fatal(err)
	}
	grantEveryoneModify(t, p)
	if _, err := Load(p); err == nil {
		t.Fatal("Load accepted a config file everyone can modify")
	}
}

// Regression (re-review #1): Save must not replace an existing config.json
// that others control, even when its folder is private.
func TestSaveRefusesUnsafeExistingDestination(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".bruny")
	p := filepath.Join(dir, "config.json")
	if err := Save(p, &Config{APIKey: "abx_x"}); err != nil {
		t.Fatal(err)
	}
	grantEveryoneModify(t, p)
	if err := Save(p, &Config{APIKey: "abx_y"}); err == nil || !strings.Contains(err.Error(), "not private") {
		t.Fatalf("Save over an unsafe destination: %v", err)
	}
}

// Regression (re-review #1): BRUNY_CONFIG through a junction is refused for
// both Load and Save, even when the junction points at a private folder.
func TestConfigThroughJunctionIsRefused(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	p := filepath.Join(real, "config.json")
	if err := Save(p, &Config{APIKey: "abx_x"}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, real).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if _, err := Load(filepath.Join(link, "config.json")); err == nil {
		t.Fatal("Load followed a junction")
	}
	if err := Save(filepath.Join(link, "config.json"), &Config{}); err == nil {
		t.Fatal("Save followed a junction")
	}
}
