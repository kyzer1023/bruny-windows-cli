package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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
	if r.stdout != "copy   copy.txt\ndelete stale.txt\nWould copy 1 file (4 B) to box:/tmp/bruny-test and delete 1 path; 0 paths already match.\n" {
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
	if r.stdout != "copy   remote.txt\ndelete stale.txt\nWould copy 1 file (1 B) to . and delete 1 path; 0 paths already match.\n" {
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

func TestPushSummaryAndTerminalProgress(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.fb.WS.Exec = func(script string, stdin []byte) fakebruny.ExecResult {
		if strings.Contains(script, "find .") {
			return fakebruny.ExecResult{Stdout: []byte("BRUNY-SYNC\x00D\x00")}
		}
		if len(stdin) > 0 {
			// The directory entry is still pending when the archive completes.
			time.Sleep(1100 * time.Millisecond)
		}
		return fakebruny.ExecResult{}
	}
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first.txt", filepath.Join("nested", "second.txt")} {
		if err := os.WriteFile(filepath.Join(source, name), make([]byte, 550_000), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"push", "box", source + string(filepath.Separator), "dst/"}
	summary := regexp.MustCompile(`^Pushed 2 files \(1\.1 MB\) to box:~/dst in [0-9.]+s\.\n$`)
	r := h.run(args...)
	r.want(t, ExitOK)
	if !summary.MatchString(r.stdout) || r.stderr != "" {
		t.Fatalf("piped push stdout = %q, stderr = %q", r.stdout, r.stderr)
	}

	var stdout, stderr bytes.Buffer
	cio := &IO{
		Stdout: &stdout, Stderr: &stderr,
		Getenv:           func(key string) string { return h.env[key] },
		StdoutIsTerminal: func() bool { return true },
		StderrIsTerminal: func() bool { return true },
		HTTPClient:       h.httpClient(),
	}
	code := Main(t.Context(), args, cio)
	if code != ExitOK || !summary.MatchString(stdout.String()) || stderr.String() != "2 of 3 entries, 1100000 bytes of 1100000 bytes\n" {
		t.Fatalf("terminal push exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
}

func TestPullUpToDateSummary(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("pulled", 0o755); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join("pulled", "same.txt")
	if err := os.WriteFile(name, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(info.ModTime().Unix()/2*2, 0)
	if err := os.Chtimes(name, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.signIn()
	h.fb.AddVM("box", "default-4g")
	h.fb.WS.Exec = func(_ string, _ []byte) fakebruny.ExecResult {
		return fakebruny.ExecResult{
			Stdout: fmt.Appendf(nil, "BRUNY-SYNC\x00D\x00f\t4\t%d\t600\x00./same.txt\x00\x00", stamp.Unix()),
		}
	}
	r := h.run("pull", "box", "~/source/", "pulled/")
	r.want(t, ExitOK)
	if r.stdout != "./pulled is up to date; 1 path already matched.\n" || r.stderr != "" || len(h.fb.Sessions()) != 1 {
		t.Fatalf("no-op pull stdout = %q, stderr = %q, sessions = %d", r.stdout, r.stderr, len(h.fb.Sessions()))
	}
}
