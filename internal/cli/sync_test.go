package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

func TestSyncUsage(t *testing.T) {
	for _, cmd := range []string{"push", "pull"} {
		t.Run(cmd, func(t *testing.T) {
			h := newHarness(t)
			h.run("help", cmd).want(t, ExitOK, "usage: bruny "+cmd+" NAME PATH [TO]",
				"--exclude", "--delete", "--dry-run|-n", "--no-wake")
			h.run(cmd).want(t, ExitUsage, "name the machine")
			h.run(cmd, "box").want(t, ExitUsage, "give the source path")
			h.run(cmd, "box", "").want(t, ExitUsage, "give the source path")
			h.run(cmd, "box", "source", "dest", "extra").want(t, ExitUsage, "at most one destination")
			h.run(cmd, "box", "source", "--skip-invalid").want(t, ExitUsage, "unknown option -skip-invalid")
			h.run(cmd, "box", "source").want(t, ExitError, "not signed in")
			if sent := h.sent(); len(sent) != 0 {
				t.Fatalf("unexpected requests: %v", sent)
			}
		})
	}
}

func TestSyncNoWake(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("box", "default-4g")
	h.fb.SetVMStatus(id, "stopped", true)
	for _, cmd := range []string{"push", "pull"} {
		h.run(cmd, "box", "source", "--no-wake").want(t, ExitError,
			`box is paused, and --no-wake was given. "bruny resume box" starts it`)
	}
	if len(h.fb.Sessions()) != 0 {
		t.Fatal("connected to a paused machine")
	}
	for _, req := range h.fb.Requests() {
		if req.Method == "POST" && req.Path == "/v1/vms/"+id+"/wake" {
			t.Fatal("woke a paused machine despite --no-wake")
		}
	}
}

func TestPushDryRunWakesAndPlans(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("box", "default-4g")
	h.fb.SetVMStatus(id, "stopped", true)
	h.fb.WS.Exec = func(_ string, _ []byte) fakebruny.ExecResult {
		return fakebruny.ExecResult{
			Stdout: []byte("BRUNY-SYNC\x00D\x00f\t1\t0\t644\x00./stale.txt\x00\x00" +
				"f\t1\t0\t644\x00./omit.tmp\x00\x00"),
			Stderr: []byte("listing warning\n"),
		}
	}
	source := t.TempDir()
	for _, name := range []string{"copy.txt", "omit.tmp", "omit.log"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := h.run("push", "--exclude", "*.tmp", "box", source+string(filepath.Separator),
		"--exclude=*.log", "/tmp/bruny-test", "--delete", "-n")
	r.want(t, ExitOK)
	if !strings.Contains(r.stdout, `copy "copy.txt"`) || !strings.Contains(r.stdout, `delete "stale.txt"`) || strings.Contains(r.stdout, "omit.") {
		t.Fatalf("unexpected push plan: %q", r.stdout)
	}
	if r.stderr != "listing warning\n" {
		t.Fatalf("unexpected push stderr: %q", r.stderr)
	}
	lastBody(t, h.fb, "POST", "/v1/vms/"+id+"/wake")
	s := lastWS(t, h.fb)
	if s.Kind != "exec" || s.VMID != id || !strings.Contains(s.Command, "/tmp/bruny-test") || len(h.fb.Sessions()) != 1 {
		t.Fatalf("expected one listing for the remote destination, got %d sessions ending in %s %s %q", len(h.fb.Sessions()), s.Kind, s.VMID, s.Command)
	}
}

func TestPullDryRunDefaultsToCurrentDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("stale.txt", []byte("local data"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.signIn()
	id := h.fb.AddVM("box", "default-4g")
	h.fb.WS.Exec = func(_ string, _ []byte) fakebruny.ExecResult {
		return fakebruny.ExecResult{Stdout: []byte("BRUNY-SYNC\x00D\x00f\t1\t0\t644\x00./remote.txt\x00\x00")}
	}
	r := h.run("pull", "box", "--no-wake", "--delete", "--dry-run", "--", "-remote/")
	r.want(t, ExitOK)
	if !strings.Contains(r.stdout, `copy "remote.txt"`) || !strings.Contains(r.stdout, `delete "stale.txt"`) {
		t.Fatalf("unexpected pull plan: %q", r.stdout)
	}
	if _, err := os.Stat("remote.txt"); !os.IsNotExist(err) {
		t.Fatalf("dry-run created the destination file (stat: %v)", err)
	}
	if data, err := os.ReadFile("stale.txt"); err != nil || string(data) != "local data" {
		t.Fatalf("dry-run changed the destination file: %q, %v", data, err)
	}
	s := lastWS(t, h.fb)
	if s.Kind != "exec" || s.VMID != id || !strings.Contains(s.Command, "-remote") || len(h.fb.Sessions()) != 1 {
		t.Fatalf("expected one listing for the remote source, got %d sessions ending in %s %s %q", len(h.fb.Sessions()), s.Kind, s.VMID, s.Command)
	}
}
