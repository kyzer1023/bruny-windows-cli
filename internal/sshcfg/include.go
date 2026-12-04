package sshcfg

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// AddInclude returns data with line added at the top, or data unchanged
// (and false) when top-level Includes already reach the target for every
// OpenSSH client (match reports which clients resolve an Include argument
// to bruny's ssh_config; see Paths.IncludeMatcher). A UTF-8 byte order
// mark stays first. The Include and the blank line after it use the file's
// own line ending (CRLF if the file has any CRLF, else LF). Nothing else
// in the file changes.
func AddInclude(data []byte, line string, match func(arg string) Clients) ([]byte, bool) {
	var bom []byte
	body := data
	if bytes.HasPrefix(data, utf8BOM) {
		bom, body = utf8BOM, data[len(utf8BOM):]
	}
	if HasInclude(body, match) {
		return data, false
	}
	nl := "\n"
	if bytes.Contains(body, []byte("\r\n")) {
		nl = "\r\n"
	}
	out := make([]byte, 0, len(data)+len(line)+2*len(nl))
	out = append(out, bom...)
	out = append(out, line...)
	out = append(out, nl...)
	out = append(out, nl...)
	out = append(out, body...)
	return out, true
}

// HasInclude reports whether the config's Include lines before its first
// Host or Match block reach bruny's ssh_config for every OpenSSH client
// this system has (AllClients): an argument only Win32-OpenSSH resolves
// (C:/...) does not count for Git for Windows ssh, and the reverse. An
// Include inside a block only applies to that block, so it does not count.
// The keyword is matched case-insensitively.
func HasInclude(data []byte, match func(arg string) Clients) bool {
	var got Clients
	for _, raw := range strings.Split(string(data), "\n") {
		kw, args := directive(raw)
		switch kw {
		case "host", "match":
			return false
		case "include":
			for _, a := range args {
				got |= match(a)
			}
			if got&AllClients == AllClients {
				return true
			}
		}
	}
	return false
}

// Clients is a set of OpenSSH clients.
type Clients uint8

const (
	// NativeSSH is Win32-OpenSSH on Windows, the system ssh elsewhere.
	NativeSSH Clients = 1 << iota
	// MSYSSSH is Git for Windows' ssh (MSYS2), Windows only.
	MSYSSSH
)

// AllClients are the clients an Include must work for.
var AllClients = func() Clients {
	if runtime.GOOS == "windows" {
		return NativeSSH | MSYSSSH
	}
	return NativeSSH
}()

// IncludeMatcher reports which OpenSSH clients resolve an Include argument
// in ~/.ssh/config to this ~/.bruny/ssh_config, the way each resolves it
// (verified with ssh -G -F against both clients): "~" is TildeHome, a
// relative path is relative to ~/.ssh. Win32-OpenSSH takes C:/..., C:\...
// and UNC paths and finds nothing at /c/...; Git for Windows ssh takes
// /c/... and //server/share, reads C:/... as a relative path (no match),
// and treats a backslash as a pattern escape. A wildcard argument matches
// when its pattern matches the file. An Include of some other profile's
// .bruny/ssh_config does not count.
//
// "~" (and a relative path) must reach the file both with $HOME as it is
// now and with $HOME unset, when "~" is the profile folder: "ssh -F" run
// from a shell without HOME resolves it there. So with a redirected home,
// an existing "Include ~/.bruny/ssh_config" does not count even while
// $HOME points at that home.
func (p Paths) IncludeMatcher() func(arg string) Clients {
	target := normPath(filepath.Join(p.Bruny, ConfigFile))
	tildes := []string{p.TildeHome}
	if p.TildeHome == "" {
		tildes[0] = p.Home
	}
	if p.SSHHome != "" && !samePath(p.SSHHome, tildes[0]) {
		tildes = append(tildes, p.SSHHome)
	}
	every := func(resolve func(arg, tilde string) string, arg string) bool {
		for _, t := range tildes {
			if r := resolve(arg, t); r == "" || !pathMatches(arg, r, target) {
				return false
			}
		}
		return true
	}
	return func(arg string) Clients {
		// glob expands a wildcard component before ".." is applied, so
		// ~/[.]bruny/../.bruny/ssh_config matches nothing; Clean would
		// collapse it into the target. Such patterns are never counted.
		if wildcardBeforeDotDot(arg) {
			return 0
		}
		var c Clients
		if every(resolveNative, arg) {
			c |= NativeSSH
		}
		if runtime.GOOS == "windows" && every(resolveMSYS, arg) {
			c |= MSYSSSH
		}
		return c
	}
}

// wildcardBeforeDotDot reports whether a path component holding a
// wildcard (* ? [ ]) comes before a ".." component.
func wildcardBeforeDotDot(arg string) bool {
	wild := false
	for _, seg := range strings.FieldsFunc(arg, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." && wild {
			return true
		}
		wild = wild || strings.ContainsAny(seg, "*?[]")
	}
	return false
}

// pathMatches compares a resolved Include argument with the target. A
// wildcard argument matches as OpenSSH's glob does, which (in both
// Windows clients, verified with ssh -G -F, as in POSIX glob) never lets
// *, ? or [...] match the leading "." of a path component: ~/*/ssh_config
// does not reach ~/.bruny/ssh_config, ~/.b*/ssh_config does.
func pathMatches(arg, resolved, target string) bool {
	if !strings.ContainsAny(arg, "*?[") {
		return normPath(resolved) == target
	}
	pattern := normPath(resolved)
	if ok, err := filepath.Match(pattern, target); err != nil || !ok {
		return false
	}
	sep := string(filepath.Separator)
	ps, ts := strings.Split(pattern, sep), strings.Split(target, sep)
	if len(ps) != len(ts) {
		return false
	}
	for i := range ts {
		if strings.HasPrefix(ts[i], ".") && !strings.HasPrefix(ps[i], ".") {
			return false
		}
	}
	return true
}

// resolveTilde expands "~" and "~/..." ("" and false for anything else;
// "" and true for ~user and ${VAR}, which bruny does not resolve).
func resolveTilde(arg, tilde string, backslash bool) (string, bool) {
	switch {
	case arg == "~":
		return tilde, true
	case strings.HasPrefix(arg, "~/") || backslash && strings.HasPrefix(arg, `~\`):
		return filepath.Join(tilde, filepath.FromSlash(strings.ReplaceAll(arg[2:], `\`, "/"))), true
	case strings.HasPrefix(arg, "~"):
		return "", true
	}
	return "", false
}

// resolveNative resolves an Include argument as Win32-OpenSSH (or the
// system ssh elsewhere) does; "" if it cannot be resolved.
func resolveNative(arg, tilde string) string {
	if arg == "" || strings.Contains(arg, "${") {
		return ""
	}
	if r, ok := resolveTilde(arg, tilde, filepath.Separator == '\\'); ok {
		return r
	}
	s := filepath.FromSlash(arg)
	if filepath.Separator == '\\' {
		s = strings.ReplaceAll(arg, "/", `\`)
		if filepath.IsAbs(s) {
			return s // C:\... or \\server\share\...
		}
		if strings.HasPrefix(s, `\`) || filepath.VolumeName(s) != "" {
			return "" // \c\... or C:relative: not a file Win32-OpenSSH finds
		}
	} else if filepath.IsAbs(s) {
		return s
	}
	return filepath.Join(tilde, ".ssh", s)
}

// resolveMSYS resolves an Include argument as Git for Windows ssh does;
// "" if it cannot be resolved.
func resolveMSYS(arg, tilde string) string {
	if arg == "" || strings.Contains(arg, "${") || strings.Contains(arg, `\`) {
		return ""
	}
	if r, ok := resolveTilde(arg, tilde, false); ok {
		return r
	}
	if strings.HasPrefix(arg, "/") {
		if w, ok := fromMSYS(arg); ok {
			return w
		}
		return "" // inside the MSYS root (the Git install), never bruny's
	}
	if len(arg) >= 2 && isLetter(arg[0]) && arg[1] == ':' {
		return "" // relative to ~/.ssh: ~/.ssh/C:/...
	}
	return filepath.Join(tilde, ".ssh", filepath.FromSlash(arg))
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// normPath cleans a path for comparison (case-insensitively on Windows).
func normPath(s string) string {
	s = filepath.Clean(s)
	if filepath.Separator == '\\' {
		s = strings.ToLower(s)
	}
	return s
}

// directive splits an ssh_config line into its lowercased keyword and
// arguments ("Keyword arg", "Keyword=arg", double-quoted arguments).
// Blank lines and comments give "".
func directive(line string) (string, []string) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	line = strings.TrimPrefix(line, string(utf8BOM))
	if line == "" || line[0] == '#' {
		return "", nil
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	kw := strings.ToLower(line[:end])
	rest := strings.TrimLeft(line[end:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	var args []string
	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" || rest[0] == '#' {
			break
		}
		if rest[0] == '"' {
			j := strings.IndexByte(rest[1:], '"')
			if j < 0 {
				args = append(args, rest[1:])
				break
			}
			args = append(args, rest[1:1+j])
			rest = rest[2+j:]
			continue
		}
		j := strings.IndexAny(rest, " \t")
		if j < 0 {
			args = append(args, rest)
			break
		}
		args = append(args, rest[:j])
		rest = rest[j:]
	}
	return kw, args
}

// IncludeResult says what EnsureInclude did.
type IncludeResult struct {
	// Added is true when the Include line was written.
	Added bool
	// Line is the Include line (whether or not it was added).
	Line string
	// Backup is the backup's path when this run made one.
	Backup string
	// Created is true when ~/.ssh/config did not exist.
	Created bool
}

// EnsureInclude makes ~/.ssh/config include ~/.bruny/ssh_config (SPEC
// §6.3): ~/.ssh is created privately when missing, and refused when it or
// the config file is a link or can be changed by other users. When the
// Include is missing, any existing file (even an empty one) is copied to
// ~/.ssh/config.bruny-backup with create-if-absent semantics (an existing
// backup is never replaced), the line is added at the top, and the file is
// replaced atomically, keeping its access list. Concurrent runs are
// serialized by the ~/.bruny lock.
func (p Paths) EnsureInclude() (IncludeResult, error) {
	line, err := p.IncludeLine()
	if err != nil {
		return IncludeResult{}, err
	}
	var res IncludeResult
	err = p.locked(func(*winsec.SafeDir) error {
		var err error
		res, err = p.ensureInclude(line)
		return err
	})
	return res, err
}

func (p Paths) ensureInclude(line string) (IncludeResult, error) {
	res := IncludeResult{Line: line}
	if err := winsec.MkdirPrivate(p.SSH); err != nil {
		return res, err
	}
	d, err := winsec.OpenSafeDir(p.SSH)
	if err != nil {
		return res, sshDirErr(p.SSH, err)
	}
	defer d.Close()
	orig, err := d.ReadPrivateFile(UserConfig)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return res, sshDirErr(p.SSH, err)
	}
	out, changed := AddInclude(orig, line, p.IncludeMatcher())
	if !changed {
		return res, nil
	}
	if !missing {
		switch err := d.CreateFileExclusive(BackupFile, orig); {
		case err == nil:
			res.Backup = filepath.Join(p.SSH, BackupFile)
		case errors.Is(err, os.ErrExist):
			// The first backup is the one that matters; keep it.
		default:
			return res, fmt.Errorf("backing up ~/.ssh/config: %w", err)
		}
	}
	if err := d.WriteFileAtomicKeepACL(UserConfig, out); err != nil {
		return res, sshDirErr(p.SSH, err)
	}
	res.Added, res.Created = true, missing
	return res, nil
}

func sshDirErr(dir string, err error) error {
	var ue *winsec.UnsafeError
	if errors.As(err, &ue) {
		return fmt.Errorf("%s is not private: %s %s. OpenSSH would refuse it too; fix its permissions, then run \"bruny ssh-config\" again", ue.Path, ue.Who, ue.Why)
	}
	return err
}
