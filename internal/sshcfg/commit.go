package sshcfg

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// Commit is a change to ~/.bruny/ssh_config, known_hosts and
// ssh_state.json, applied together by Apply.
type Commit struct {
	// Proxy is the ProxyCommand executable (see ProxyPath); needed when
	// Hosts is set.
	Proxy string
	// Hosts gets the machines in ssh_config as it is under the lock and
	// returns the machines to write. nil leaves ssh_config alone.
	Hosts func(existing []string) []string
	// HostKeys sets machines' host keys (an empty list drops the machine).
	HostKeys KnownHosts
	// KeepHost drops the known_hosts machines for which it returns false
	// (nil keeps all). It runs before HostKeys are set.
	KeepHost func(name string) bool
	// Installed records keys installed, by machine id.
	Installed map[string]Installed
	// KeepMachine drops the installed-key records for which it returns
	// false (nil keeps all). It runs before Installed is recorded.
	KeepMachine func(vmID, name string) bool
}

// Apply makes the change under the ~/.bruny lock, so concurrent bruny
// processes serialize: each file is re-read under the lock, every new
// content is worked out before anything is written, and the three files
// are written while the lock is held. A "ssh-config NAME" and a
// "ssh-config --remove NAME" racing each other therefore end as one ran
// after the other, never with a stanza from one and host keys from the
// other. A file whose content would not change is not written, and a
// missing file is not created empty. Apply returns the machines in
// ssh_config afterwards (nil when Hosts is nil).
func (p Paths) Apply(c Commit) ([]string, error) {
	for n := range c.HostKeys {
		if err := ValidName(n); err != nil {
			return nil, err
		}
	}
	for id, in := range c.Installed {
		if id == "" || in.Fingerprint == "" {
			return nil, errors.New("recording an installed key: empty machine id or fingerprint")
		}
	}
	var names []string
	err := p.locked(func(d *winsec.SafeDir) error {
		type change struct {
			name     string
			old, new []byte
			empty    bool
		}
		var changes []change

		if c.HostKeys != nil || c.KeepHost != nil {
			old, err := readIn(d, KnownHostsFile)
			if err != nil {
				return err
			}
			kh := ParseKnownHosts(old)
			for n := range kh {
				if c.KeepHost != nil && !c.KeepHost(n) {
					delete(kh, n)
				}
			}
			for n, keys := range c.HostKeys {
				if len(keys) == 0 {
					delete(kh, n)
					continue
				}
				kh[n] = append([]string(nil), keys...)
			}
			changes = append(changes, change{KnownHostsFile, old, kh.Render(), len(kh) == 0})
		}

		if c.Installed != nil || c.KeepMachine != nil {
			old, err := readIn(d, StateFile)
			if err != nil {
				return err
			}
			st := parseState(old)
			for id, m := range st.Machines {
				if c.KeepMachine != nil && !c.KeepMachine(id, m.Name) {
					delete(st.Machines, id)
				}
			}
			for id, in := range c.Installed {
				st.add(id, in)
			}
			changes = append(changes, change{StateFile, old, st.render(), len(st.Machines) == 0})
		}

		// ssh_config last: a crash in between leaves at worst host keys
		// without a stanza, which the next setup rewrites.
		if c.Hosts != nil {
			old, err := readIn(d, ConfigFile)
			if err != nil {
				return err
			}
			names = sortedUnique(c.Hosts(ParseConfigHosts(old)))
			data, err := RenderConfig(c.Proxy, p.Ref, names)
			if err != nil {
				return err
			}
			changes = append(changes, change{ConfigFile, old, data, len(names) == 0})
		}

		// If a write fails, the files already written are put back as they
		// were (or removed, if this commit created them), still under the
		// lock, so a failure never leaves the three files disagreeing.
		var written []change
		for _, ch := range changes {
			if bytes.Equal(ch.old, ch.new) || ch.old == nil && ch.empty {
				continue
			}
			err := testBeforeWrite(ch.name)
			if err == nil {
				err = d.WriteFileAtomic(ch.name, ch.new)
			}
			if err != nil {
				for i := len(written) - 1; i >= 0; i-- {
					w := written[i]
					var rerr error
					if w.old == nil {
						rerr = d.RemoveFile(w.name)
					} else {
						rerr = d.WriteFileAtomic(w.name, w.old)
					}
					if rerr != nil {
						err = errors.Join(err, fmt.Errorf("restoring ~/.bruny/%s: %w", w.name, rerr))
					}
				}
				return err
			}
			written = append(written, ch)
		}
		return nil
	})
	return names, err
}

// testBeforeWrite lets tests fail a write in Apply.
var testBeforeWrite = func(name string) error { return nil }

// UpdateConfig rewrites ~/.bruny/ssh_config under the lock: merge gets
// the machines in the file as it is now and returns the machines to
// write. It returns the names written.
func (p Paths) UpdateConfig(proxy string, merge func(existing []string) []string) ([]string, error) {
	return p.Apply(Commit{Proxy: proxy, Hosts: merge})
}

// WriteConfig writes ~/.bruny/ssh_config for exactly names.
func (p Paths) WriteConfig(proxy string, names []string) error {
	_, err := p.UpdateConfig(proxy, func([]string) []string { return names })
	return err
}

// UpdateKnownHosts sets the host keys of the machines in set (an empty
// list drops the machine) and drops those for which keep returns false
// (nil keeps all), under the lock.
func (p Paths) UpdateKnownHosts(set KnownHosts, keep func(name string) bool) error {
	if set == nil {
		set = KnownHosts{}
	}
	_, err := p.Apply(Commit{HostKeys: set, KeepHost: keep})
	return err
}
