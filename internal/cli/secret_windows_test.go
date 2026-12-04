//go:build windows

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

const secretChildEnv = "BRUNY_TEST_SECRET_CHILD"

// Regression (re-review #4): Ctrl+C at the "API key:" prompt, through the
// real Windows console input path, exits 130 and leaves the console mode
// (echo included) exactly as it was. The test re-runs itself in a child
// process with its own hidden console; the child runs "bruny login" on
// CONIN$ and sends itself a real CTRL_C_EVENT.
func TestSecretPromptCtrlCRestoresConsole(t *testing.T) {
	if os.Getenv(secretChildEnv) == "1" {
		secretChild()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecretPromptCtrlCRestoresConsole$", "-test.count=1")
	cmd.Env = append(os.Environ(), secretChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE, HideWindow: true}
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the child did not finish: the prompt was not interrupted")
	}
	m := regexp.MustCompile(`RESULT code=(\d+) before=(0x[0-9a-f]+) after=(0x[0-9a-f]+)`).FindSubmatch(out)
	if m == nil {
		if s := regexp.MustCompile(`SKIP (.*)`).FindSubmatch(out); s != nil {
			t.Skipf("no console available: %s", s[1])
		}
		t.Fatalf("child output (err %v):\n%s", err, out)
	}
	if !regexp.MustCompile(`API key: `).Match(out) {
		t.Fatalf("the child never reached the API key prompt:\n%s", out)
	}
	t.Logf("child output:\n%s", out)
	code, _ := strconv.Atoi(string(m[1]))
	before, _ := strconv.ParseUint(string(m[2]), 0, 32)
	after, _ := strconv.ParseUint(string(m[3]), 0, 32)
	if code != ExitInterrupt {
		t.Errorf("exit code %d, want %d\n%s", code, ExitInterrupt, out)
	}
	if before != after {
		t.Errorf("console input mode changed: before %#x, after %#x", before, after)
	}
	if after&windows.ENABLE_ECHO_INPUT == 0 {
		t.Errorf("echo is off after the prompt (mode %#x)", after)
	}
}

func secretChild() {
	conin, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		fmt.Println("SKIP open CONIN$:", err)
		return
	}
	defer conin.Close()
	// Make sure Ctrl+C is not ignored in case the parent disabled it.
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	_, _, _ = proc.Call(0, 0)

	var before uint32
	if err := windows.GetConsoleMode(windows.Handle(conin.Fd()), &before); err != nil {
		fmt.Println("SKIP GetConsoleMode:", err)
		return
	}
	fb := fakebruny.New("abx_child")
	defer fb.Close()
	home, _ := os.MkdirTemp("", "bruny-secret-child")
	defer os.RemoveAll(home)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	io := systemIO(conin, os.Stdout, os.Stdout)
	env := map[string]string{"BRUNY_URL": fb.URL, "USERPROFILE": home, "BRUNY_CONFIG": filepath.Join(home, ".bruny", "config.json")}
	io.Getenv = func(k string) string { return env[k] }
	io.HTTPClient = fb.Client()
	io.OpenBrowser = func(string) error { return nil }

	go func() {
		time.Sleep(1500 * time.Millisecond) // well after the prompt appears
		_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0)
	}()
	code := Main(ctx, []string{"login", "--no-browser"}, io)

	var after uint32
	_ = windows.GetConsoleMode(windows.Handle(conin.Fd()), &after)
	fmt.Printf("RESULT code=%d before=%#x after=%#x\n", code, before, after)
}
