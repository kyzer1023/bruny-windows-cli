package packaging

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReleaseGates(t *testing.T) {
	for _, path := range []string{
		"check-signing-configuration.ps1", "sign.ps1", "verify-authenticode.ps1", "publish-release.ps1",
		"../.github/workflows/ci.yml", "../.github/workflows/release.yml", "../.goreleaser.yaml",
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	pwsh, err := exec.LookPath("pwsh.exe")
	if err != nil {
		if strings.EqualFold(os.Getenv("CI"), "true") {
			t.Fatalf("CI requires PowerShell 7: %v", err)
		}
		t.Skipf("PowerShell 7 unavailable: %v", err)
	}
	script, err := filepath.Abs("testdata/release.Tests.ps1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
	cmd.Dir = t.TempDir()
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}
