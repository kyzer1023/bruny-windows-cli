package fakebruny

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// SSHD is an in-process SSH server (golang.org/x/crypto/ssh) behind the
// fake's tcp endpoint (PLAN §3.1, tier T3b), so the real OpenSSH clients
// can be tested against "bruny ssh --stdio". It plays the machine's side
// of the OpenSSH integration:
//
//   - exec commands that touch ~/.ssh/authorized_keys add the public key
//     read from standard input to the machine's authorized keys (the
//     fake's stand-in for the install script);
//   - "cat /etc/ssh/ssh_host_*_key.pub" prints the server's host keys
//     (ed25519 and ecdsa-sha2-nistp256);
//   - the tcp endpoint carries an SSH connection: public-key auth for user
//     "user" with the installed keys; session channels run "echo TEXT",
//     "cat", and legacy scp ("scp -t" upload and "scp -f" download, one
//     file) inside Root; direct-tcpip channels (ssh -L) connect to loopback
//     addresses only.
type SSHD struct {
	// Root is the machine's home folder for scp.
	Root string

	signers []ssh.Signer

	mu         sync.Mutex
	beforeExec func(vmID, cmd string)
	authorized map[string][][]byte // vm id -> marshalled public keys
	commands   []string
	logins     int
}

// EnableSSH turns on the SSH server for the fake; root is the folder scp
// reads and writes.
func (s *Server) EnableSSH(root string) (*SSHD, error) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, k := range []any{edKey, ecKey} {
		sg, err := ssh.NewSignerFromKey(k)
		if err != nil {
			return nil, err
		}
		signers = append(signers, sg)
	}
	d := &SSHD{Root: root, signers: signers, authorized: map[string][][]byte{}}
	s.mu.Lock()
	s.sshd = d
	s.mu.Unlock()
	return d, nil
}

// HostKeys returns the server's host public keys.
func (d *SSHD) HostKeys() []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, s := range d.signers {
		out = append(out, s.PublicKey())
	}
	return out
}

// AuthorizedKeys returns the keys installed on a machine.
func (d *SSHD) AuthorizedKeys(vmID string) []ssh.PublicKey {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []ssh.PublicKey
	for _, b := range d.authorized[vmID] {
		if k, err := ssh.ParsePublicKey(b); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// Commands returns the SSH exec commands run so far.
func (d *SSHD) Commands() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.commands...)
}

// Logins is how many SSH connections authenticated.
func (d *SSHD) Logins() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.logins
}

// Authorize adds a key to a machine directly.
func (d *SSHD) Authorize(vmID string, k ssh.PublicKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, have := range d.authorized[vmID] {
		if bytes.Equal(have, k.Marshal()) {
			return
		}
	}
	d.authorized[vmID] = append(d.authorized[vmID], k.Marshal())
}

// SetBeforeExec sets a function called before each exec command is
// handled (tests use it to hold a setup in the middle of its remote work).
func (d *SSHD) SetBeforeExec(f func(vmID, cmd string)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.beforeExec = f
}

// execHook handles the exec commands the OpenSSH setup uses.
func (d *SSHD) execHook(vmID, cmd string, stdin []byte) (ExecResult, bool) {
	d.mu.Lock()
	before := d.beforeExec
	d.mu.Unlock()
	if before != nil {
		before(vmID, cmd)
	}
	switch {
	case strings.Contains(cmd, "authorized_keys"):
		line, _, _ := strings.Cut(string(stdin), "\n")
		k, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(opts) > 0 {
			return ExecResult{Stderr: []byte("bruny: that is not a public key\n"), Exit: 65}, true
		}
		d.Authorize(vmID, k)
		return ExecResult{}, true
	case strings.TrimSpace(cmd) == "cat /etc/ssh/ssh_host_*_key.pub":
		var b bytes.Buffer
		for _, k := range d.HostKeys() {
			b.Write(bytes.TrimSpace(ssh.MarshalAuthorizedKey(k)))
			b.WriteString(" root@fake\n")
		}
		return ExecResult{Stdout: b.Bytes()}, true
	}
	return ExecResult{}, false
}

// bridge carries a tcp WebSocket session to the SSH server over a real
// loopback TCP connection (so half-close works as it does on a machine).
func (d *SSHD) bridge(ss *WSSession) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ss.Close(1011, "fake sshd: "+err.Error())
		return
	}
	go func() {
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			return
		}
		d.serve(c, ss.VMID)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		ss.Close(1011, "fake sshd: "+err.Error())
		return
	}
	tc := conn.(*net.TCPConn)
	defer tc.Close()
	go func() {
		for {
			m, err := ss.Recv()
			if err != nil {
				_ = tc.Close()
				return
			}
			if m.Binary {
				if _, err := tc.Write(m.Data); err != nil {
					return
				}
				continue
			}
			var eof struct {
				EOF bool `json:"eof"`
			}
			if json.Unmarshal(m.Data, &eof) == nil && eof.EOF {
				_ = tc.CloseWrite()
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := tc.Read(buf)
		if n > 0 {
			if ss.SendBinary(append([]byte(nil), buf[:n]...)) != nil {
				return
			}
		}
		if err != nil {
			ss.Close(1000, "")
			return
		}
	}
}

func (d *SSHD) serve(c net.Conn, vmID string) {
	defer c.Close()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "user" {
				return nil, fmt.Errorf("unknown user %q", meta.User())
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, k := range d.authorized[vmID] {
				if bytes.Equal(k, key.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("key not authorized")
		},
	}
	for _, s := range d.signers {
		cfg.AddHostKey(s)
	}
	sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	d.mu.Lock()
	d.logins++
	d.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			go d.session(nc)
		case "direct-tcpip":
			go directTCPIP(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "not supported by the fake")
		}
	}
}

func (d *SSHD) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var p struct{ Command string }
			if ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			go func() {
				for r := range reqs {
					_ = r.Reply(false, nil)
				}
			}()
			d.mu.Lock()
			d.commands = append(d.commands, p.Command)
			d.mu.Unlock()
			code := d.run(ch, p.Command)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
			_ = ch.CloseWrite()
			return
		case "env", "pty-req":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// run executes the fake's command language on a session channel.
func (d *SSHD) run(ch ssh.Channel, cmd string) int {
	words := strings.Fields(cmd)
	if len(words) == 0 {
		fmt.Fprintln(ch.Stderr(), "fake sshd: empty command")
		return 127
	}
	switch words[0] {
	case "echo":
		fmt.Fprintln(ch, strings.Join(words[1:], " "))
		return 0
	case "cat":
		_, _ = io.Copy(ch, ch)
		return 0
	case "scp":
		if err := d.scp(ch, words[1:]); err != nil {
			fmt.Fprintf(ch.Stderr(), "fake scp: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(ch.Stderr(), "fake sshd: %s: command not found\n", words[0])
	return 127
}

// remotePath maps an scp path into Root, refusing anything outside it.
func (d *SSHD) remotePath(p string) (string, error) {
	p = strings.Trim(p, "'\"")
	p = strings.TrimPrefix(p, "~/")
	p = strings.TrimLeft(p, "/")
	if p == "" || p == "~" {
		p = "."
	}
	clean := filepath.Clean(filepath.FromSlash(p))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return "", fmt.Errorf("%q is outside the machine's home", p)
	}
	return filepath.Join(d.Root, clean), nil
}

// scp speaks the legacy scp protocol for a single file: "-t" receives
// (upload), "-f" sends (download). Other flags (-p, -v, -d, --) are
// accepted and ignored; -r is refused.
func (d *SSHD) scp(ch ssh.Channel, args []string) error {
	var sink, source bool
	var paths []string
	for _, a := range args {
		switch {
		case a == "-t":
			sink = true
		case a == "-f":
			source = true
		case a == "-r":
			return errors.New("recursive copies are not supported")
		case a == "--" || strings.HasPrefix(a, "-"):
		default:
			paths = append(paths, a)
		}
	}
	if sink == source || len(paths) != 1 {
		return fmt.Errorf("unsupported scp arguments %q", args)
	}
	target, err := d.remotePath(paths[0])
	if err != nil {
		return err
	}
	r := bufio.NewReader(ch)
	if sink {
		return scpSink(ch, r, target)
	}
	return scpSource(ch, r, target)
}

func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b != 0 {
		msg, _ := r.ReadString('\n')
		return fmt.Errorf("the client refused: %q", msg)
	}
	return nil
}

func scpSink(ch ssh.Channel, r *bufio.Reader, target string) error {
	ok := func() error { _, err := ch.Write([]byte{0}); return err }
	if err := ok(); err != nil {
		return err
	}
	for {
		line, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) && line == "" {
			return nil
		}
		if err != nil {
			return err
		}
		switch line[0] {
		case 'T':
			if err := ok(); err != nil {
				return err
			}
		case 'C':
			f := strings.SplitN(strings.TrimSuffix(line[1:], "\n"), " ", 3)
			if len(f) != 3 {
				return fmt.Errorf("bad scp header %q", line)
			}
			size, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || size < 0 {
				return fmt.Errorf("bad size in %q", line)
			}
			name := f[2]
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				return fmt.Errorf("bad file name %q", name)
			}
			dest := target
			if fi, err := os.Stat(target); err == nil && fi.IsDir() {
				dest = filepath.Join(target, name)
			}
			if err := ok(); err != nil {
				return err
			}
			out, err := os.Create(dest)
			if err != nil {
				return err
			}
			_, cerr := io.CopyN(out, r, size)
			if err := out.Close(); cerr == nil {
				cerr = err
			}
			if cerr != nil {
				return cerr
			}
			if err := scpAck(r); err != nil {
				return err
			}
			if err := ok(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported scp message %q", line)
		}
	}
}

func scpSource(ch ssh.Channel, r *bufio.Reader, path string) error {
	if err := scpAck(r); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(ch, "\x01scp: %s: No such file or directory\n", filepath.Base(path))
		return err
	}
	if _, err := fmt.Fprintf(ch, "C0644 %d %s\n", len(data), filepath.Base(path)); err != nil {
		return err
	}
	if err := scpAck(r); err != nil {
		return err
	}
	if _, err := ch.Write(append(data, 0)); err != nil {
		return err
	}
	return scpAck(r)
}

// directTCPIP serves "ssh -L": a connection to a loopback address.
func directTCPIP(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &p) != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	ip := net.ParseIP(p.Host)
	if p.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		_ = nc.Reject(ssh.Prohibited, "the fake only forwards to loopback")
		return
	}
	c, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	tc := c.(*net.TCPConn)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tc, ch)
		_ = tc.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, tc)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = ch.Close()
	_ = tc.Close()
}
