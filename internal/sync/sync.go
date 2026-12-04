package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

type Options struct {
	Exclude                 []string
	Delete, DryRun          bool
	BigThreshold, ChunkSize int64
	Machine                 string
	Out, Warn, Progress     io.Writer
}

const defaultChunkSize = 95 << 20

type session struct {
	local        string
	pushSource   *pushSource
	dest         *pullDestination
	remote       RemotePath
	source       []Entry
	namedFile    string
	skippedLinks int
	opts         Options
	matcher      *matcher
	run          func(context.Context, string, io.Reader, io.Writer) error
	progress     *transferProgress
}

type transferProgress struct {
	entries, totalEntries int
	bytes, totalBytes     int64
	last                  time.Time
}

func fileBytes(entries []Entry) int64 {
	var size int64
	for _, e := range entries {
		if e.Kind == KindFile {
			size += e.Size
		}
	}
	return size
}

func (s *session) advance(entries int, bytes int64) {
	p := s.progress
	if p == nil {
		return
	}
	p.entries += entries
	p.bytes += bytes
	if time.Since(p.last) >= time.Second && p.entries < p.totalEntries {
		fmt.Fprintf(s.opts.Progress, "%d of %d entries, %d bytes of %d bytes\n", p.entries, p.totalEntries, p.bytes, p.totalBytes)
		p.last = time.Now()
	}
}

// Run copies source into the destination directory. A trailing separator on
// source copies its children directly into destination.
func Run(ctx context.Context, dialer *wsproto.Dialer, vmID string, pushing bool, source, destination string, opts Options) error {
	start := time.Now()
	if source == "" {
		return errors.New("give a source path")
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Warn == nil {
		opts.Warn = io.Discard
	}
	if opts.BigThreshold <= 0 {
		opts.BigThreshold = defaultChunkSize
	}
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = defaultChunkSize
	}
	s := session{opts: opts}
	s.run = func(ctx context.Context, script string, in io.Reader, out io.Writer) error {
		code, err := dialer.Exec(ctx, vmID, wsproto.ExecOptions{Command: script, Stdin: in, Stdout: out, Stderr: opts.Warn})
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("remote sync command exited with status %d", code)
		}
		return nil
	}
	var name string
	var err error
	if pushing {
		s.local, name, err = SplitLocal(source)
		if err != nil {
			return err
		}
		s.remote, _, err = ParseRemote(destination)
	} else {
		remote, contents, err := ParseRemote(source)
		if err != nil {
			return err
		}
		s.remote, name = remote.Split(contents)
		if destination == "" {
			destination = "."
		}
		s.local, err = filepath.Abs(destination)
		if err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	target := localSummaryPath(destination)
	if pushing {
		machine := opts.Machine
		if machine == "" {
			machine = vmID
		}
		target = machine + ":" + s.remote.String()
	}
	m, err := newMatcher(opts.Exclude, name, runtime.GOOS == "windows", runtime.GOOS == "windows")
	if err != nil {
		return err
	}
	s.matcher = m
	var local *Listing
	if pushing {
		s.pushSource, err = openPushSource(s.local)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("source %q does not exist", source)
			}
			return err
		}
		defer s.pushSource.close()
		if runtime.GOOS == "windows" {
			local, err = s.pushSource.list(name, m, opts.Warn)
			if err != nil {
				return err
			}
			if local.Root == 'N' {
				return fmt.Errorf("source %q does not exist", source)
			}
		}
	}
	remote, err := s.listRemote(ctx, name)
	if err != nil {
		return err
	}
	var invalidNames error
	var aliases pullAliases
	if !pushing {
		if remote.Root == 'N' {
			return fmt.Errorf("remote source %q does not exist", source)
		}
		// Never hand a name obtained from a POSIX path to a Windows API
		// until its syntax and device-name rules have been checked.
		invalidNames = validatePullNames(remote, m, name)
		if name != "" && validRel(name, true) != nil {
			if m.excluded(name) {
				(plan{}).report(opts, target, pushing, false, time.Since(start), 0)
				return nil
			}
			return invalidNames
		}
		s.dest, err = openPullDestination(s.local)
		if err != nil {
			return err
		}
		defer s.dest.close()
		// Check stored short names before a named local listing can resolve one.
		aliases, err = readPullAliases(s.local, s.dest.existingPath(), remote, m)
		if err != nil {
			return errors.Join(invalidNames, err)
		}
	}
	planningBase := s.local
	if s.dest != nil && !s.dest.exists() {
		local = &Listing{Root: 'N'}
		planningBase = s.dest.existingPath()
	} else if local == nil {
		if pushing {
			local, err = s.pushSource.list(name, m, opts.Warn)
		} else {
			local, err = listLocal(s.local, name, m, opts.Warn, false)
		}
		if err != nil {
			return err
		}
	}
	src, dst := remote, local
	if pushing {
		src, dst = local, remote
	}
	if src.Root == 'N' {
		return fmt.Errorf("source %q does not exist", source)
	}
	var keys func(string) string
	var precision time.Duration
	if pushing {
		// The Linux destination distinguishes case. Use the retained source
		// volume for timestamp precision.
		keys = func(s string) string { return s }
		precision, err = s.pushSource.precision()
	} else {
		keys, precision, err = localKeys(planningBase, local)
	}
	if err != nil {
		return err
	}
	p, err := makePlan(src, dst, m, keys, precision, pushing, opts.Delete)
	if err != nil || invalidNames != nil {
		return errors.Join(invalidNames, err)
	}
	if !pushing {
		if err := aliases.checkPlan(p); err != nil {
			return err
		}
	}
	s.source = m.filter(src.Entries)
	if src.Root == 'F' {
		s.namedFile = name
	}
	create := name == "" && dst.Root == 'N'
	if opts.DryRun {
		if create {
			writePlanPath(opts.Out, "create", strings.TrimSuffix(target, "/")+"/")
		}
		for _, e := range p.before {
			writePlanEntry(opts.Out, "delete", e)
		}
		for _, e := range p.copy {
			writePlanEntry(opts.Out, "copy", e)
		}
		for _, e := range p.after {
			writePlanEntry(opts.Out, "delete", e)
		}
		p.report(opts, target, pushing, create, time.Since(start), 0)
		return nil
	}
	if err = s.applyRemovals(ctx, p.before, pushing); err != nil {
		return err
	}
	if opts.Progress != nil {
		s.progress = &transferProgress{totalEntries: len(p.copy), totalBytes: fileBytes(p.copy), last: time.Now()}
	}
	if len(p.copy) > 0 || create {
		if pushing {
			err = s.push(ctx, p.copy, dst.Parts)
		} else if len(p.copy) > 0 {
			err = s.pull(ctx, p.copy, dst.Parts)
		} else {
			err = s.dest.create()
		}
		if err != nil {
			return err
		}
	}
	if err = s.applyRemovals(ctx, p.after, pushing); err != nil {
		return err
	}
	s.progress = nil
	if len(p.restore) != 0 {
		if pushing {
			err = s.push(ctx, p.restore, nil)
		} else {
			err = s.pull(ctx, p.restore, nil)
		}
		if err != nil {
			return err
		}
	}
	p.report(opts, target, pushing, create, time.Since(start), s.skippedLinks)
	return nil
}

func (s *session) listRemote(ctx context.Context, name string) (*Listing, error) {
	var listing listingBuffer
	script := listScript(s.remote, name)
	if err := retryMoved(ctx, func() error {
		listing.Reset()
		return s.run(ctx, script, nil, &listing)
	}); err != nil {
		return nil, err
	}
	return ParseListing(listing.Bytes(), name)
}

func (s *session) applyRemovals(ctx context.Context, entries []Entry, pushing bool) error {
	if pushing && len(entries) != 0 {
		if err := s.pushSource.verify(s.source); err != nil {
			return err
		}
	}
	return s.remove(ctx, entries, pushing)
}

type listingBuffer struct{ bytes.Buffer }

func (b *listingBuffer) Write(p []byte) (int, error) {
	if len(p) > 256<<20-b.Len() {
		return 0, errors.New("remote file listing exceeds 256 MiB")
	}
	return b.Buffer.Write(p)
}

func retryMoved(ctx context.Context, f func() error) error {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := f()
		if attempt >= 2 || wsproto.CloseCode(err) != wsproto.CodeMachineMoved {
			return err
		}
	}
}

func validatePullNames(l *Listing, m *matcher, name string) error {
	var issues []string
	check := func(rel string) {
		if err := validRel(rel, true); err != nil {
			issues = append(issues, err.Error())
		}
	}
	for _, e := range l.Entries {
		if !m.excluded(e.Rel) {
			check(e.Rel)
		}
	}
	for rel := range l.Parts {
		if !m.excluded(rel) {
			check(rel)
		}
	}
	if len(issues) > 0 {
		return fmt.Errorf("cannot copy these paths to Windows; use --exclude to omit them:\n%s", strings.Join(issues, "\n"))
	}
	if name != "" {
		return validRel(name, true)
	}
	return nil
}
