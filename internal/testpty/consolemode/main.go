//go:build windows

// Command consolemode is a helper for the ConPTY tests (PLAN §3.1, T3a). It
// runs inside the same pseudoconsole as bruny.exe:
//
//	consolemode report FILE      write the console's modes and code pages to FILE
//	consolemode break PID        send CTRL_BREAK_EVENT to process group PID
//	consolemode watch FILE       wait for a process id in FILE.pid, wait for
//	                             that process to exit, then report to FILE;
//	                             survives CTRL_CLOSE_EVENT long enough to do so
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Modes is what report writes.
type Modes struct {
	In    uint32 `json:"in"`
	Out   uint32 `json:"out"`
	CP    uint32 `json:"cp"`
	OutCP uint32 `json:"out_cp"`
	Err   string `json:"err,omitempty"`
}

func openCon(name string) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(name)
	return windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

func read() Modes {
	var m Modes
	in, err := openCon("CONIN$")
	if err != nil {
		m.Err = "CONIN$: " + err.Error()
		return m
	}
	defer windows.CloseHandle(in)
	out, err := openCon("CONOUT$")
	if err != nil {
		m.Err = "CONOUT$: " + err.Error()
		return m
	}
	defer windows.CloseHandle(out)
	if err := windows.GetConsoleMode(in, &m.In); err != nil {
		m.Err = "input mode: " + err.Error()
	}
	if err := windows.GetConsoleMode(out, &m.Out); err != nil {
		m.Err = "output mode: " + err.Error()
	}
	m.CP, _ = windows.GetConsoleCP()
	m.OutCP, _ = windows.GetConsoleOutputCP()
	return m
}

func report(file string) {
	b, _ := json.Marshal(read())
	if err := os.WriteFile(file+".tmp", b, 0o600); err != nil {
		fail(err)
	}
	if err := os.Rename(file+".tmp", file); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "consolemode:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 3 {
		fail(fmt.Errorf("usage: consolemode report FILE | break PID | watch PID FILE"))
	}
	switch os.Args[1] {
	case "report":
		report(os.Args[2])
	case "break":
		pid, err := strconv.Atoi(os.Args[2])
		if err != nil {
			fail(err)
		}
		if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(pid)); err != nil {
			fail(err)
		}
	case "watch":
		file := os.Args[2]
		// Catching SIGTERM makes the Go runtime hold CTRL_CLOSE_EVENT open
		// while the main goroutine finishes.
		signal.Ignore(os.Interrupt)
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM)
		_ = os.WriteFile(file+".ready", nil, 0o600)
		var pid int
		deadline := time.Now().Add(20 * time.Second)
		for pid == 0 && time.Now().Before(deadline) {
			if b, err := os.ReadFile(file + ".pid"); err == nil {
				pid, _ = strconv.Atoi(string(b))
			}
			time.Sleep(10 * time.Millisecond)
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
		if err != nil {
			fail(err)
		}
		_ = os.WriteFile(file+".watching", nil, 0o600)
		if _, err := windows.WaitForSingleObject(h, uint32((20 * time.Second).Milliseconds())); err != nil {
			fail(err)
		}
		report(file)
	default:
		fail(fmt.Errorf("unknown mode %q", os.Args[1]))
	}
}
