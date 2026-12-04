package sshcfg

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// KnownHosts is the content of ~/.bruny/known_hosts: for each machine name,
// its host keys as "type base64" strings, in the order the machine gave
// them.
type KnownHosts map[string][]string

// MaxHostKeysOutput bounds what a machine may send for its host keys.
const MaxHostKeysOutput = 64 << 10

// hostKeyTypes are the host key algorithms written to known_hosts.
var hostKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:  true,
	ssh.KeyAlgoECDSA256: true,
	ssh.KeyAlgoECDSA384: true,
	ssh.KeyAlgoECDSA521: true,
	ssh.KeyAlgoRSA:      true,
}

// ParseHostKeys reads the output of "cat /etc/ssh/ssh_host_*_key.pub":
// one public key per line. Each key is parsed and written back in
// canonical form, so nothing but "type base64" from the machine reaches
// known_hosts. Certificates, keys with options and unknown types are
// skipped. At least one key is required.
func ParseHostKeys(out []byte) ([]string, error) {
	if len(out) > MaxHostKeysOutput {
		return nil, errors.New("the machine sent too much data for its host keys")
	}
	var keys []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(opts) > 0 || len(strings.TrimSpace(string(rest))) > 0 || !hostKeyTypes[pub.Type()] {
			continue
		}
		k := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the machine did not report any SSH host keys")
	}
	return keys, nil
}

// ParseKnownHosts reads a known_hosts file written by Render. Entries for
// names that are not valid machine names, and lines that do not parse,
// are dropped.
func ParseKnownHosts(data []byte) KnownHosts {
	kh := KnownHosts{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || ValidName(f[0]) != nil {
			continue
		}
		k := f[1] + " " + f[2]
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil || !hostKeyTypes[pub.Type()] {
			continue
		}
		k = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
		if !contains(kh[f[0]], k) {
			kh[f[0]] = append(kh[f[0]], k)
		}
	}
	return kh
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Render writes the known_hosts file: "name type base64" lines, sorted by
// name, LF endings.
func (kh KnownHosts) Render() []byte {
	names := make([]string, 0, len(kh))
	for n := range kh {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		for _, k := range kh[n] {
			fmt.Fprintf(&b, "%s %s\n", n, k)
		}
	}
	return []byte(b.String())
}

// ReadKnownHosts reads ~/.bruny/known_hosts (empty when missing).
func (p Paths) ReadKnownHosts() (KnownHosts, error) {
	b, err := p.readBruny(KnownHostsFile)
	if err != nil {
		return nil, err
	}
	return ParseKnownHosts(b), nil
}

// HasKnownHost reports whether known_hosts has keys for name.
func (p Paths) HasKnownHost(name string) (bool, error) {
	kh, err := p.ReadKnownHosts()
	if err != nil {
		return false, err
	}
	return len(kh[name]) > 0, nil
}
