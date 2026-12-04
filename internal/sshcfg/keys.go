package sshcfg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// KeyComment is the comment on bruny's public key (and in authorized_keys).
const KeyComment = "bruny"

// Key is bruny's SSH identity.
type Key struct {
	Public ssh.PublicKey
	// Created is true when this call generated the key.
	Created bool
}

// AuthorizedLine is the key as one authorized_keys line, without a line
// break: "ssh-ed25519 AAAA... bruny".
func (k Key) AuthorizedLine() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public))) + " " + KeyComment
}

// EnsureKey returns ~/.bruny/id_ed25519, creating an ed25519 key in
// OpenSSH format if there is none. It runs under the ~/.bruny lock, and a
// new key is published with create-if-absent semantics, so two processes
// setting up at once can never replace each other's key: the loser uses
// the winner's. The key is read through one handle that does not follow
// links; permissions looser than OpenSSH accepts (inherited entries, or
// read access for others) are repaired through that handle. The public
// key is always derived from the private key on disk, and
// id_ed25519.pub is rewritten when it does not match. A
// passphrase-protected key is used through its .pub file.
func (p Paths) EnsureKey() (Key, error) {
	var k Key
	err := p.locked(func(d *winsec.SafeDir) error {
		var err error
		k, err = ensureKey(d, filepath.Join(p.Bruny, KeyFile))
		return err
	})
	return k, err
}

func ensureKey(d *winsec.SafeDir, shown string) (Key, error) {
	created := false
	priv, _, err := d.ReadKeyFile(KeyFile)
	if isNotExist(err) {
		fresh, gerr := newPrivateKey()
		if gerr != nil {
			return Key{}, gerr
		}
		switch cerr := d.CreateFileExclusive(KeyFile, fresh); {
		case cerr == nil:
			created = true
		case errors.Is(cerr, os.ErrExist):
			// Another bruny won the race; use its key.
		default:
			return Key{}, cerr
		}
		priv, _, err = d.ReadKeyFile(KeyFile)
	}
	if err != nil {
		return Key{}, err
	}

	pub, err := publicFromPrivate(priv)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if missing.PublicKey != nil {
			pub, err = missing.PublicKey, nil
		} else {
			pubData, rerr := d.ReadPrivateFile(PubFile)
			if rerr != nil {
				return Key{}, fmt.Errorf("%s is protected by a passphrase and %s cannot be read: %w", shown, PubFile, rerr)
			}
			pub, _, _, _, err = ssh.ParseAuthorizedKey(pubData)
		}
	}
	if err != nil {
		return Key{}, fmt.Errorf("reading %s: %w", shown, err)
	}
	k := Key{Public: pub, Created: created}
	want := []byte(k.AuthorizedLine() + "\n")
	if have, err := d.ReadPrivateFile(PubFile); err != nil || !samePublic(have, pub) {
		if err != nil && !isNotExist(err) {
			return Key{}, err
		}
		if err := d.WriteFileAtomic(PubFile, want); err != nil {
			return Key{}, err
		}
	}
	return k, nil
}

// Fingerprint is the key's SHA256 fingerprint ("SHA256:...").
func (k Key) Fingerprint() string { return ssh.FingerprintSHA256(k.Public) }

func newPrivateKey() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, KeyComment)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}

func publicFromPrivate(data []byte) (ssh.PublicKey, error) {
	s, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	return s.PublicKey(), nil
}

func samePublic(line []byte, pub ssh.PublicKey) bool {
	have, _, _, _, err := ssh.ParseAuthorizedKey(line)
	return err == nil && bytes.Equal(have.Marshal(), pub.Marshal())
}
