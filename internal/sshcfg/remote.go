package sshcfg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

// Execer runs a command on a machine (wsproto.Dialer satisfies it).
type Execer interface {
	Exec(ctx context.Context, vmID string, o wsproto.ExecOptions) (int, error)
}

// InstallKeyScript adds the public key it reads on standard input to the
// machine's ~/.ssh/authorized_keys, once. The key never appears in the
// command, so it is not parsed by any shell: it is read with "read -r"
// and only used in double quotes. The script checks that the line looks
// like a public key, creates ~/.ssh (700) and authorized_keys (600), adds
// a missing final line break before appending, and does nothing if the
// key is already on an active line. Each line is parsed as sshd does
// (sshkey_advance_past_options): a line not starting with a key type
// starts with one options field (restrict,command="..."), which ends at
// the first space or tab outside double quotes; a backslash escapes only
// a following double quote (\" is skipped whole, any other backslash is
// literal, so in "foo\\" the last quote is escaped and the string goes
// on), and a line whose quote never closes holds no key. Then come the
// key type and the base64 blob, and only those two fields are compared;
// the comment after them never counts.
// Commented-out ("#") and blank lines are skipped.
const InstallKeyScript = `umask 077
IFS= read -r key || [ -n "$key" ] || { echo "bruny: no key on standard input" >&2; exit 64; }
case "$key" in
  ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-*\ *) ;;
  *) echo "bruny: that is not a public key" >&2; exit 65 ;;
esac
set -f
set -- $key
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" || exit 1
f="$HOME/.ssh/authorized_keys"
touch "$f" && chmod 600 "$f" || exit 1
if ! awk -v t="$1" -v b="$2" '
  { s = $0; sub(/^[ \t]+/, "", s) }
  s == "" || s ~ /^#/ { next }
  {
    if (s !~ /^(ssh-|ecdsa-sha2-|sk-)/) {
      n = length(s); q = 0
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\" && substr(s, i + 1, 1) == "\"") { i++; continue }
        if (c == "\"") q = !q
        else if (!q && (c == " " || c == "\t")) break
      }
      if (q) next
      s = substr(s, i + 1)
    }
    split(s, k)
    if (k[1] == t && k[2] == b) { found = 1; exit }
  }
  END { exit !found }' "$f"; then
  if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then printf '\n' >> "$f"; fi
  printf '%s\n' "$key" >> "$f"
fi
`

// HostKeysCommand prints the machine's SSH host public keys.
const HostKeysCommand = "cat /etc/ssh/ssh_host_*_key.pub"

// limitWriter keeps at most n bytes and then reports an overflow.
type limitWriter struct {
	buf  bytes.Buffer
	n    int
	over bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.n {
		w.over = true
		w.buf.Write(p[:max(0, w.n-w.buf.Len())])
		return len(p), nil
	}
	return w.buf.Write(p)
}

// InstallKey adds the public key line (see Key.AuthorizedLine) to the
// machine's authorized_keys. The line is checked locally first: it must
// parse as exactly one public key with no options, so nothing else can be
// smuggled onto the machine.
func InstallKey(ctx context.Context, x Execer, vmID, line string) error {
	if strings.ContainsAny(line, "\r\n\x00") {
		return errors.New("the public key must be a single line")
	}
	pub, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return fmt.Errorf("the public key is not valid: %w", err)
	}
	if len(opts) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("the public key line must hold exactly one key and no options")
	}
	canon := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment = strings.TrimSpace(comment); comment != "" {
		for _, r := range comment {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@._-", r)) {
				return fmt.Errorf("the key comment %q has characters bruny does not send", comment)
			}
		}
		canon += " " + comment
	}
	stderr := &limitWriter{n: 4096}
	stdout := &limitWriter{n: 4096}
	code, err := x.Exec(ctx, vmID, wsproto.ExecOptions{
		Command: InstallKeyScript,
		Stdin:   strings.NewReader(canon + "\n"),
		Stdout:  stdout,
		Stderr:  stderr,
	})
	if err != nil {
		return fmt.Errorf("installing your SSH key: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("installing your SSH key failed (exit %d)%s", code, detail(stderr))
	}
	return nil
}

// FetchHostKeys reads the machine's host keys (see ParseHostKeys).
func FetchHostKeys(ctx context.Context, x Execer, vmID string) ([]string, error) {
	stdout := &limitWriter{n: MaxHostKeysOutput}
	stderr := &limitWriter{n: 4096}
	code, err := x.Exec(ctx, vmID, wsproto.ExecOptions{Command: HostKeysCommand, Stdout: stdout, Stderr: stderr})
	if err != nil {
		return nil, fmt.Errorf("reading the machine's SSH host keys: %w", err)
	}
	if stdout.over {
		return nil, errors.New("the machine sent too much data for its host keys")
	}
	keys, perr := ParseHostKeys(stdout.buf.Bytes())
	if perr != nil {
		if code != 0 {
			return nil, fmt.Errorf("reading the machine's SSH host keys failed (exit %d)%s", code, detail(stderr))
		}
		return nil, perr
	}
	return keys, nil
}

func detail(w *limitWriter) string {
	s := strings.TrimSpace(strings.ToValidUTF8(w.buf.String(), "?"))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return ""
	}
	return ": " + s
}
