// Package sshcfg connects OpenSSH to Bruny machines (SPEC §5, §6.3): the
// ed25519 key in ~/.bruny, the generated ~/.bruny/ssh_config, the Include
// line in ~/.ssh/config, ~/.bruny/known_hosts, installing the key on a
// machine over exec, and finding the OpenSSH clients on this computer.
//
// Every file is written through winsec: the folder is verified and held
// open, links are not followed, and bruny's own files get the private
// security descriptor (owner, SYSTEM and Administrators only; 0600 on
// POSIX), which Win32-OpenSSH requires for keys and config files.
package sshcfg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// File names inside ~/.bruny and ~/.ssh.
const (
	KeyFile        = "id_ed25519"
	PubFile        = "id_ed25519.pub"
	ConfigFile     = "ssh_config"
	KnownHostsFile = "known_hosts"
	UserConfig     = "config"
	BackupFile     = "config.bruny-backup"
)

// Paths are the folders bruny's SSH files live in.
type Paths struct {
	// Home is the home folder bruny uses (%USERPROFILE%).
	Home string
	// Bruny is Home\.bruny and SSH is Home\.ssh.
	Bruny, SSH string
	// Ref is how ssh_config files spell Home: "~" when every OpenSSH
	// client expands "~" to Home, else Home's absolute path (see HomeRef).
	Ref string
	// SSHHome is the user's profile folder, where ssh looks for
	// ~/.ssh/config by default; "" when unknown.
	SSHHome string
	// TildeHome is what "~" (and a relative path's ~/.ssh) means in an
	// Include for both Win32-OpenSSH and Git for Windows ssh: $HOME when
	// it is set, else the profile folder (both verified with ssh -G -F).
	TildeHome string
}

// Redirected reports whether Home is not the folder OpenSSH treats as
// home: ssh then reads another ~/.ssh/config by default, and the one bruny
// edits only applies with "ssh -F".
func (p Paths) Redirected() bool { return p.SSHHome != "" && !samePath(p.Home, p.SSHHome) }

// UserConfigPath is Home\.ssh\config.
func (p Paths) UserConfigPath() string { return filepath.Join(p.SSH, UserConfig) }

// Env reads environment variables. os.Getenv satisfies it.
type Env func(string) string

// Home returns the home folder: USERPROFILE, then HOME, then the system's
// idea of it (the same rule as the config file).
func Home(env Env) (string, error) {
	home := strings.TrimSpace(env("USERPROFILE"))
	if home == "" {
		home = strings.TrimSpace(env("HOME"))
	}
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("finding your home folder: %w", err)
		}
		home = h
	}
	return home, nil
}

// PathsFor returns the paths for a home folder in this process's
// environment.
func PathsFor(home string) Paths {
	return PathsForEnv(home, os.Getenv)
}

// PathsForEnv returns the paths for a home folder, reading $HOME from env.
func PathsForEnv(home string, env Env) Paths {
	return pathsWith(home, sshHome(), homeVar(env))
}

// homeVar is $HOME as an absolute native path ("" when unset or not
// absolute). An MSYS spelling (/c/Users/jane) is converted on Windows.
func homeVar(env Env) string {
	h := strings.TrimSpace(env("HOME"))
	if h == "" {
		return ""
	}
	if filepath.Separator == '\\' {
		if w, ok := fromMSYS(h); ok {
			h = w
		}
	}
	if !filepath.IsAbs(h) {
		return ""
	}
	return filepath.Clean(h)
}

func pathsWith(home, sshHome, homeVar string) Paths {
	home = filepath.Clean(home)
	tilde := homeVar
	if tilde == "" {
		tilde = sshHome
	}
	return Paths{
		Home:      home,
		Bruny:     filepath.Join(home, ".bruny"),
		SSH:       filepath.Join(home, ".ssh"),
		Ref:       HomeRef(home, sshHome, tilde),
		SSHHome:   sshHome,
		TildeHome: tilde,
	}
}

// HomeRef is how a config file read by OpenSSH refers to home. "~" is
// used only when it means home everywhere: OpenSSH's default ~/.ssh/config
// is in the profile folder (sshHome), while "~" in a config file follows
// $HOME when it is set (tilde) — in both Win32-OpenSSH and Git for
// Windows ssh. Otherwise (a redirected USERPROFILE, a different $HOME, or
// a test) the absolute path is used, with forward slashes, so it does not
// depend on $HOME at all. In an Include, Git for Windows ssh reads
// "C:/..." as relative, so IncludeLine adds the MSYS spelling as well.
func HomeRef(home, sshHome, tilde string) string {
	if (sshHome == "" || samePath(home, sshHome)) && (tilde == "" || samePath(home, tilde)) {
		return "~"
	}
	return filepath.ToSlash(home)
}

// fromMSYS turns an MSYS path (/c/Users/jane, //server/share) into a
// Windows one.
func fromMSYS(s string) (string, bool) {
	switch {
	case strings.HasPrefix(s, "//") && len(s) > 2 && s[2] != '/':
		return `\\` + strings.ReplaceAll(s[2:], "/", `\`), true
	case len(s) >= 2 && s[0] == '/' && isLetter(s[1]) && (len(s) == 2 || s[2] == '/'):
		return strings.ToUpper(s[1:2]) + `:\` + strings.ReplaceAll(strings.TrimPrefix(s[2:], "/"), "/", `\`), true
	}
	return "", false
}

// toMSYS is the MSYS spelling of an absolute Windows path in forward-slash
// form: C:/Users/jane becomes /c/Users/jane.
func toMSYS(s string) string {
	if len(s) >= 3 && isLetter(s[0]) && s[1] == ':' && s[2] == '/' {
		return "/" + strings.ToLower(s[:1]) + s[2:]
	}
	return s // UNC (//server/share) is the same in MSYS
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if filepath.Separator == '\\' {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// ---- machine names --------------------------------------------------------

// ValidName checks that a machine name is safe as an OpenSSH Host alias
// and as the %n argument of the ProxyCommand: lowercase letters, digits
// and "-", not starting with "-". Anything else (spaces, line breaks,
// control characters, glob characters such as * ? !, quotes, "%") could
// change the meaning of the generated config, so it is refused.
func ValidName(name string) error {
	if name == "" {
		return errors.New("the machine name is empty")
	}
	if len(name) > 253 {
		return fmt.Errorf("the machine name %q is too long for an SSH host name", name)
	}
	if name[0] == '-' {
		return fmt.Errorf("the machine name %q starts with \"-\", which ssh would read as an option", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return fmt.Errorf("the machine name %q has %q, which cannot be used in an SSH config (only a-z, 0-9 and \"-\")", name, string(rune(c)))
		}
	}
	return nil
}

// ---- config file values ---------------------------------------------------

// configValue renders a path for an ssh_config keyword. ssh splits values
// on spaces unless they are in double quotes, so a value with a space is
// quoted. tokens is true for keywords that expand %-tokens (IdentityFile,
// UserKnownHostsFile, ProxyCommand), where "%" is written "%%". Characters
// with no safe spelling are refused: '"' (ends the quote), '$' and '`'
// (Git for Windows runs ProxyCommand through bash, and recent OpenSSH
// expands ${VAR} in paths), and control characters (a line break would
// start a new directive). For keywords without tokens, '%' is refused
// too, because newer OpenSSH versions may expand it.
func configValue(s string, tokens bool) (string, error) {
	for _, r := range s {
		switch {
		case !tokens && strings.ContainsRune("*?[]", r):
			return "", fmt.Errorf("the path %q contains %q, which ssh would read as a wildcard in an Include line", s, string(r))
		case r == '"' || r == '$' || r == '`':
			return "", fmt.Errorf("the path %q contains %q, which cannot be written safely in an SSH config", s, string(r))
		case r < 0x20 || r == 0x7f || r == 0xfffd:
			return "", fmt.Errorf("the path %q contains a control or invalid character, which cannot be written in an SSH config", s)
		case r == '%' && !tokens:
			return "", fmt.Errorf("the path %q contains %%, which cannot be written safely in an SSH Include line", s)
		}
	}
	if tokens {
		s = strings.ReplaceAll(s, "%", "%%")
	}
	if strings.ContainsAny(s, " \t'#=,") {
		s = `"` + s + `"`
	}
	return s, nil
}

// ---- ~/.bruny/ssh_config --------------------------------------------------

// Header is the comment at the top of the generated ssh_config.
const Header = `# Generated by bruny; do not edit. "bruny ssh-config" rewrites this file.
# Run "bruny ssh-config" again after making machines, or
# "bruny ssh-config --remove MACHINE" to drop one.
`

// RenderConfig returns ~/.bruny/ssh_config for the machines in names
// (sorted, de-duplicated), with LF line endings. proxy is the bruny
// executable as it should appear in ProxyCommand (see ProxyPath); ref is
// Paths.Ref.
func RenderConfig(proxy, ref string, names []string) ([]byte, error) {
	cmd, err := configValue(proxy, true)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(cmd, `"`) {
		cmd = `"` + cmd + `"`
	}
	key, err := configValue(ref+"/.bruny/"+KeyFile, true)
	if err != nil {
		return nil, err
	}
	known, err := configValue(ref+"/.bruny/"+KnownHostsFile, true)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(Header)
	for _, n := range sortedUnique(names) {
		if err := ValidName(n); err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "\nHost %s\n", n)
		b.WriteString("  User user\n")
		fmt.Fprintf(&b, "  ProxyCommand %s ssh --stdio %%n\n", cmd)
		fmt.Fprintf(&b, "  IdentityFile %s\n", key)
		b.WriteString("  IdentitiesOnly yes\n")
		fmt.Fprintf(&b, "  UserKnownHostsFile %s\n", known)
		b.WriteString("  ServerAliveInterval 30\n")
	}
	return []byte(b.String()), nil
}

// ParseConfigHosts returns the machine names in a generated ssh_config
// ("Host NAME" lines). Lines that are not valid names are ignored.
func ParseConfigHosts(data []byte) []string {
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "Host") && ValidName(f[1]) == nil {
			out = append(out, f[1])
		}
	}
	return sortedUnique(out)
}

func sortedUnique(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// openBruny creates ~/.bruny if needed (private) and opens it verified.
func (p Paths) openBruny() (*winsec.SafeDir, error) {
	if err := winsec.MkdirPrivate(p.Bruny); err != nil {
		return nil, err
	}
	return winsec.OpenSafeDir(p.Bruny)
}

// readBruny reads a file in ~/.bruny; a missing folder or file is nil.
func (p Paths) readBruny(name string) ([]byte, error) {
	d, err := winsec.OpenSafeDir(p.Bruny)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	b, err := d.ReadPrivateFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// ConfiguredHosts returns the machines in ~/.bruny/ssh_config.
func (p Paths) ConfiguredHosts() ([]string, error) {
	b, err := p.readBruny(ConfigFile)
	if err != nil {
		return nil, err
	}
	return ParseConfigHosts(b), nil
}

// locked runs f with ~/.bruny open and its lock held, so read-merge-write
// updates from concurrent bruny processes are serialized.
func (p Paths) locked(f func(d *winsec.SafeDir) error) error {
	d, err := p.openBruny()
	if err != nil {
		return err
	}
	defer d.Close()
	unlock, err := d.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	return f(d)
}

// readIn reads name in d; a missing file is nil.
func readIn(d *winsec.SafeDir, name string) ([]byte, error) {
	b, err := d.ReadPrivateFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// IncludeLine is the line added to ~/.ssh/config: "Include
// ~/.bruny/ssh_config" when "~" is home for every client (see HomeRef).
// Otherwise the absolute path, twice on Windows: Win32-OpenSSH reads
// "C:/..." and finds no file at "/c/...", Git for Windows ssh the reverse
// (a pattern that matches no file is skipped). Either way the line does
// not depend on $HOME.
func (p Paths) IncludeLine() (string, error) {
	target := p.Ref + "/.bruny/" + ConfigFile
	v, err := configValue(target, false)
	if err != nil {
		return "", err
	}
	if p.Ref != "~" && filepath.Separator == '\\' {
		if m := toMSYS(target); m != target {
			mv, err := configValue(m, false)
			if err != nil {
				return "", err
			}
			v += " " + mv
		}
	}
	return "Include " + v, nil
}
