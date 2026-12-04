//go:build windows

// smokeconpty drives the interactive steps of the Windows smoke script.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/testpty"
)

const timeout = 25 * time.Second

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: smokeconpty BRUNY_EXE MACHINE")
		os.Exit(2)
	}
	if err := smoke(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func smoke(exe, name string) error {
	const scrollback = "bruny-smoke-scrollback"
	err := terminal(exe, "attach", name, func(pty *testpty.PTY) error {
		if err := expect(pty, "Started a new session on "+name+"."); err != nil {
			return err
		}
		// The marker is split in the command so terminal echo cannot pass.
		if err := pty.Write("echo hi; printf '%s%s\\n' bruny-smoke- scrollback\r"); err != nil {
			return err
		}
		return expect(pty, "hi\r\n"+scrollback)
	})
	if err != nil {
		return fmt.Errorf("new attach: %w", err)
	}
	err = terminal(exe, "attach", name, func(pty *testpty.PTY) error {
		if err := expect(pty, "Resumed the session on "+name); err != nil {
			return err
		}
		return expect(pty, scrollback)
	})
	if err != nil {
		return fmt.Errorf("resumed attach: %w", err)
	}
	err = terminal(exe, "ssh", name, func(pty *testpty.PTY) error {
		if err := pty.Write("printf '%s%s\\n' bruny-smoke- ssh-ready\r"); err != nil {
			return err
		}
		if err := expect(pty, "bruny-smoke-ssh-ready"); err != nil {
			return err
		}
		if err := pty.Resize(113, 37); err != nil {
			return fmt.Errorf("resize pseudoconsole: %w", err)
		}
		// Console resize and terminal input are delivered independently.
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if err := pty.Write("printf 'bruny-size-%s\\n' \"$(stty size)\"\r"); err != nil {
				return err
			}
			if pty.WaitFor("bruny-size-37 113", time.Second) {
				return nil
			}
		}
		return fmt.Errorf("remote stty did not report 37 rows and 113 columns: %q", pty.Text())
	})
	if err != nil {
		return fmt.Errorf("interactive ssh: %w", err)
	}
	return nil
}

func terminal(exe, command, name string, probe func(*testpty.PTY) error) error {
	pty, err := testpty.New(100, 30)
	if err != nil {
		return err
	}
	defer pty.Close()
	process, err := pty.Start([]string{exe, command, name}, os.Environ(), 0)
	if err != nil {
		return err
	}
	defer process.Kill()
	if err := probe(pty); err != nil {
		return err
	}
	keys := "exit\r"
	if command == "attach" {
		keys = "~."
	}
	if err := pty.Write(keys); err != nil {
		return err
	}
	exit, err := process.Wait(timeout)
	if err != nil {
		return fmt.Errorf("wait for %s to exit: %w", command, err)
	}
	if exit != 0 {
		return fmt.Errorf("%s exited %d: %q", command, exit, pty.Text())
	}
	if command == "attach" {
		return expect(pty, "Left "+name+"'s session running.")
	}
	return nil
}

func expect(pty *testpty.PTY, text string) error {
	if !pty.WaitFor(text, timeout) {
		return fmt.Errorf("expected %q in terminal output: %q", text, pty.Text())
	}
	return nil
}
