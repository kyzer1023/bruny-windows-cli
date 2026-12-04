package sshcfg

import (
	"bytes"
	"fmt"
	"path/filepath"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// Finding is one line of "ssh-config --check".
type Finding struct {
	What   string
	OK     bool
	Detail string
}

// Check reports on bruny's SSH files: the key and config are private
// (as Win32-OpenSSH requires), ssh_config matches what bruny would write
// now (proxy is the current ProxyPath), and ~/.ssh/config includes it.
func (p Paths) Check(proxy string) []Finding {
	var out []Finding
	add := func(what string, ok bool, format string, a ...any) {
		out = append(out, Finding{What: what, OK: ok, Detail: fmt.Sprintf(format, a...)})
	}
	if note := p.RedirectNote(); note != "" {
		add("home folder", false, "%s", note)
	}
	private := func(name string) (bool, string) {
		err := winsec.CheckPrivate(filepath.Join(p.Bruny, name))
		if isNotExist(err) {
			return false, "missing"
		}
		if err != nil {
			return false, err.Error()
		}
		return true, "private"
	}

	if ok, s := private(KeyFile); ok {
		add("~/.bruny/"+KeyFile, true, "%s", s)
	} else if s == "missing" {
		add("~/.bruny/"+KeyFile, false, "missing; \"bruny ssh-config\" creates it")
	} else {
		add("~/.bruny/"+KeyFile, false, "%s", s)
	}

	if ok, s := private(ConfigFile); !ok {
		if s == "missing" {
			s = "missing; run \"bruny ssh-config\""
		}
		add("~/.bruny/"+ConfigFile, false, "%s", s)
	} else if data, err := p.readBruny(ConfigFile); err != nil {
		add("~/.bruny/"+ConfigFile, false, "%v", err)
	} else {
		hosts := ParseConfigHosts(data)
		want, rerr := RenderConfig(proxy, p.Ref, hosts)
		switch {
		case rerr != nil:
			add("~/.bruny/"+ConfigFile, false, "%v", rerr)
		case !bytes.Equal(want, data):
			add("~/.bruny/"+ConfigFile, false, "private, %d machine(s), but out of date (bruny moved?); run \"bruny ssh-config\"", len(hosts))
		default:
			add("~/.bruny/"+ConfigFile, true, "private, %d machine(s)", len(hosts))
		}
	}

	if ok, s := private(KnownHostsFile); !ok && s != "missing" {
		add("~/.bruny/"+KnownHostsFile, false, "%s", s)
	} else if kh, err := p.ReadKnownHosts(); err != nil {
		add("~/.bruny/"+KnownHostsFile, false, "%v", err)
	} else if ok {
		add("~/.bruny/"+KnownHostsFile, true, "private, host keys for %d machine(s)", len(kh))
	} else {
		add("~/.bruny/"+KnownHostsFile, true, "none yet (recorded when a machine is set up)")
	}

	d, err := winsec.OpenSafeDir(p.SSH)
	switch {
	case isNotExist(err):
		add("~/.ssh/config", false, "missing; \"bruny ssh-config\" creates it with the Include line")
	case err != nil:
		add("~/.ssh/config", false, "%v", sshDirErr(p.SSH, err))
	default:
		data, rerr := d.ReadPrivateFile(UserConfig)
		d.Close()
		switch {
		case isNotExist(rerr):
			add("~/.ssh/config", false, "missing; \"bruny ssh-config\" creates it with the Include line")
		case rerr != nil:
			add("~/.ssh/config", false, "%v", sshDirErr(p.SSH, rerr))
		case HasInclude(bytes.TrimPrefix(data, utf8BOM), p.IncludeMatcher()):
			add("~/.ssh/config", true, "includes ~/.bruny/ssh_config")
		default:
			add("~/.ssh/config", false, "does not include ~/.bruny/ssh_config at the top; run \"bruny ssh-config\"")
		}
	}
	return out
}

// RedirectNote explains, when Home is not the folder OpenSSH treats as
// home, that ssh will not read this ~/.ssh/config by default and how to
// point it there. It is "" otherwise.
func (p Paths) RedirectNote() string {
	if !p.Redirected() {
		return ""
	}
	return fmt.Sprintf("USERPROFILE (%s) is not your Windows profile folder (%s), where ssh looks for ~/.ssh/config, so plain \"ssh MACHINE\" will not see these settings. Use: ssh -F \"%s\" MACHINE (scp and sftp take -F too)", p.Home, p.SSHHome, p.UserConfigPath())
}
