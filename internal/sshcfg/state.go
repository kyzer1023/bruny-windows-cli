package sshcfg

import (
	"encoding/json"
	"sort"
)

// StateFile records which of bruny's public keys are installed on which
// machine, so a key made after a machine was set up (a deleted or
// regenerated ~/.bruny/id_ed25519) is installed again on the next
// connection. Host keys in known_hosts say nothing about the client key.
// It is written only through Apply, together with ssh_config and
// known_hosts.
const StateFile = "ssh_state.json"

// Installed is bruny's key as installed on a machine.
type Installed struct {
	// Name is the machine's name when the key was installed (for
	// "ssh-config --remove NAME").
	Name string
	// Fingerprint is the key's SHA256 fingerprint (Key.Fingerprint).
	Fingerprint string
}

type state struct {
	// Machines maps a machine id to what is installed on it.
	Machines map[string]*machineState `json:"machines"`
}

type machineState struct {
	Name string `json:"name"`
	// Keys are the SHA256 fingerprints of the keys installed on it.
	Keys []string `json:"keys"`
}

func parseState(b []byte) state {
	var st state
	if len(b) > 0 {
		// A damaged file only means keys get installed again.
		if json.Unmarshal(b, &st) != nil {
			st = state{}
		}
	}
	if st.Machines == nil {
		st.Machines = map[string]*machineState{}
	}
	for id, m := range st.Machines {
		if m == nil {
			delete(st.Machines, id)
		}
	}
	return st
}

func (st state) render() []byte {
	b, _ := json.MarshalIndent(st, "", "  ")
	return append(b, '\n')
}

func (st state) add(id string, in Installed) {
	m := st.Machines[id]
	if m == nil {
		m = &machineState{}
		st.Machines[id] = m
	}
	if in.Name != "" {
		m.Name = in.Name
	}
	if !contains(m.Keys, in.Fingerprint) {
		m.Keys = append(m.Keys, in.Fingerprint)
		sort.Strings(m.Keys)
	}
}

// KeyInstalled reports whether the key with fingerprint fp is recorded as
// installed on the machine vmID.
func (p Paths) KeyInstalled(vmID, fp string) (bool, error) {
	b, err := p.readBruny(StateFile)
	if err != nil {
		return false, err
	}
	m := parseState(b).Machines[vmID]
	return m != nil && contains(m.Keys, fp), nil
}
