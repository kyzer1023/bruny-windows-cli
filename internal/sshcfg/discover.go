package sshcfg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Client is an OpenSSH client found on this computer.
type Client struct {
	// Kind is "Windows OpenSSH", "Git for Windows" or "PATH".
	Kind string
	Path string
	// Version is the first line of "ssh -V", or the error running it.
	Version string
	// Missing is true when a configured client (VS Code's
	// remote.SSH.path) does not exist.
	Missing bool
	// Unusable is true when the client is missing, or "ssh -V" did not run
	// or did not report an OpenSSH version.
	Unusable bool
}

// VSCodeKind is the Kind of the client VS Code's remote.SSH.path names.
const VSCodeKind = "VS Code remote.SSH.path"

// InstallHint is how to add the inbox OpenSSH client on Windows.
const InstallHint = "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0"

// DiscoverClients finds OpenSSH clients: the inbox Win32-OpenSSH in
// System32\OpenSSH, the one on PATH, and Git for Windows' usr\bin\ssh.exe.
// Each distinct file is listed once.
func DiscoverClients(ctx context.Context, env Env) []Client {
	var out []Client
	seen := map[string]bool{}
	add := func(kind, p string) {
		if p == "" {
			return
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			return
		}
		key := strings.ToLower(filepath.Clean(p))
		if seen[key] {
			return
		}
		seen[key] = true
		v, ok := clientVersion(ctx, p)
		out = append(out, Client{Kind: kind, Path: p, Version: v, Unusable: !ok})
	}
	if runtime.GOOS == "windows" {
		add("Windows OpenSSH", InboxSSH(env))
	}
	if p, err := exec.LookPath("ssh"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		add("PATH", p)
	}
	if runtime.GOOS == "windows" {
		for _, p := range GitSSHCandidates(env) {
			add("Git for Windows", p)
		}
	}
	// VS Code's Remote-SSH setting is listed even when it names one of the
	// clients above, so people can see which one VS Code uses.
	for _, s := range VSCodeSettingsFiles(env) {
		p, err := VSCodeSSHPath(s)
		if err != nil || p == "" {
			continue
		}
		c := Client{Kind: VSCodeKind, Path: p}
		if !filepath.IsAbs(p) {
			if lp, err := exec.LookPath(p); err == nil {
				c.Path = lp
			}
		}
		if fi, err := os.Stat(c.Path); err != nil || fi.IsDir() {
			c.Missing, c.Unusable = true, true
			c.Version = "not found (set in " + s + ")"
		} else {
			v, ok := clientVersion(ctx, c.Path)
			c.Version, c.Unusable = v, !ok
			if !ok {
				c.Version += " (set in " + s + ")"
			}
		}
		out = append(out, c)
	}
	return out
}

// VSCodeSettingsFiles lists VS Code's user settings files (stable and
// Insiders): %APPDATA%\Code\User\settings.json on Windows.
func VSCodeSettingsFiles(env Env) []string {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = env("APPDATA")
	case "darwin":
		if h := env("HOME"); h != "" {
			base = filepath.Join(h, "Library", "Application Support")
		}
	default:
		if x := env("XDG_CONFIG_HOME"); x != "" {
			base = x
		} else if h := env("HOME"); h != "" {
			base = filepath.Join(h, ".config")
		}
	}
	if base == "" {
		return nil
	}
	return []string{
		filepath.Join(base, "Code", "User", "settings.json"),
		filepath.Join(base, "Code - Insiders", "User", "settings.json"),
	}
}

// VSCodeSSHPath reads "remote.SSH.path" from a VS Code settings file.
// VS Code writes JSON with comments and trailing commas (JSONC); both are
// accepted. A missing file or setting is "" and no error.
func VSCodeSSHPath(settings string) (string, error) {
	b, err := os.ReadFile(settings)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(b) > 4<<20 {
		return "", fmt.Errorf("%s is too large", settings)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(StripJSONC(b), &m); err != nil {
		return "", fmt.Errorf("%s: %w", settings, err)
	}
	raw, ok := m["remote.SSH.path"]
	if !ok {
		return "", nil
	}
	var p string
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", fmt.Errorf("%s: remote.SSH.path is not a string", settings)
	}
	return strings.TrimSpace(p), nil
}

// StripJSONC removes // and /* */ comments outside strings, trailing
// commas before } or ], and a UTF-8 byte order mark.
func StripJSONC(b []byte) []byte {
	b = bytes.TrimPrefix(b, utf8BOM)
	out := make([]byte, 0, len(b))
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out = append(out, c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out = append(out, c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
		case c == '}' || c == ']':
			// Drop a trailing comma (and the space after it).
			j := len(out) - 1
			for j >= 0 && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j--
			}
			if j >= 0 && out[j] == ',' {
				out = append(out[:j], out[j+1:]...)
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// InboxSSH is the path of the inbox Win32-OpenSSH client
// (%SystemRoot%\System32\OpenSSH\ssh.exe), whether or not it is installed.
func InboxSSH(env Env) string {
	root := env("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
}

// GitSSHCandidates lists where Git for Windows keeps ssh.exe: next to the
// git on PATH (…\cmd\git.exe or …\bin\git.exe → …\usr\bin\ssh.exe), and
// the default install folders.
func GitSSHCandidates(env Env) []string {
	var out []string
	if g, err := exec.LookPath("git"); err == nil {
		dir := filepath.Dir(g)
		switch strings.ToLower(filepath.Base(dir)) {
		case "cmd", "bin":
			root := filepath.Dir(dir)
			if strings.EqualFold(filepath.Base(root), "mingw64") || strings.EqualFold(filepath.Base(root), "usr") {
				root = filepath.Dir(root)
			}
			out = append(out, filepath.Join(root, "usr", "bin", "ssh.exe"))
		}
	}
	for _, v := range []string{"ProgramFiles", "ProgramW6432", "LOCALAPPDATA"} {
		base := env(v)
		if base == "" {
			continue
		}
		if v == "LOCALAPPDATA" {
			base = filepath.Join(base, "Programs")
		}
		out = append(out, filepath.Join(base, "Git", "usr", "bin", "ssh.exe"))
	}
	return out
}

// openSSHBanner is the start of "ssh -V" output: OpenSSH_10.3p1 (Git for
// Windows, Unix) or OpenSSH_for_Windows_9.5p2 (Win32-OpenSSH).
var openSSHBanner = regexp.MustCompile(`^OpenSSH_(for_Windows_)?[0-9]`)

// clientVersion runs "ssh -V" and returns the first line it prints; ok is
// false when it did not run, failed, or did not print an OpenSSH version
// banner (a line merely mentioning OpenSSH is not one).
func clientVersion(ctx context.Context, p string) (version string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "-V")
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	line, _, _ := strings.Cut(strings.TrimSpace(b.String()), "\n")
	line = strings.TrimSpace(line)
	switch {
	case err != nil && line == "":
		return "could not run it: " + err.Error(), false
	case err != nil:
		return line + " (" + err.Error() + ")", false
	case !openSSHBanner.MatchString(line):
		if line == "" {
			line = "no output"
		}
		return "not an OpenSSH client: " + line, false
	}
	return line, true
}
