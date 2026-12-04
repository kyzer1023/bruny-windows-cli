package sync

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func pullAncestors(base string) []string {
	dirs := []string{base}
	for parent := filepath.Dir(base); parent != base; parent = filepath.Dir(base) {
		dirs = append(dirs, parent)
		base = parent
	}
	slices.Reverse(dirs)
	return dirs
}

func (s *session) pull(ctx context.Context, entries []Entry, parts map[string]int64) error {
	if len(entries) == 0 {
		return nil
	}
	dest := s.dest
	if dest == nil {
		var err error
		dest, err = openPullDestination(s.local)
		if err != nil {
			return err
		}
		defer dest.close()
	}
	// Validate the whole plan before creating any directory or stage file.
	for _, e := range entries {
		if err := dest.checkParents(e.Rel); err != nil {
			return err
		}
	}
	if err := dest.create(); err != nil {
		return err
	}
	type chunkedFile struct {
		entry      Entry
		resumePart string
	}
	var small, dirs []Entry
	var big []chunkedFile
	names := make(map[string]Entry, len(s.source)+len(entries))
	reserved := make(map[string]bool, len(s.source)+len(entries))
	for _, list := range [][]Entry{s.source, entries} {
		for _, e := range list {
			names[e.Rel] = e
			reserved[pullNameKey(e.Rel)] = true
		}
	}
	partsByDir := make(map[string]map[string]bool)
	for part := range parts {
		dir, leaf := path.Dir(part), path.Base(part)
		key := pullNameKey(dir)
		if partsByDir[key] == nil {
			partsByDir[key] = make(map[string]bool)
		}
		partsByDir[key][pullNameKey(leaf)] = true
	}
	for _, e := range entries {
		if e.Kind == KindFile {
			if e.Size >= s.opts.BigThreshold && e.Size > 0 {
				big = append(big, chunkedFile{entry: e})
				continue
			}
			siblings := partsByDir[pullNameKey(path.Dir(e.Rel))]
			if len(siblings) > 0 || e.Rel == s.namedFile {
				part, err := s.findPullPart(dest, e, siblings, reserved)
				if err != nil {
					return err
				}
				if part != "" {
					big = append(big, chunkedFile{entry: e, resumePart: part})
					continue
				}
			}
		}
		small = append(small, e)
		if e.Kind == KindDir {
			dirs = append(dirs, e)
		}
	}
	// Each archive is fully validated before its staging handles are published.
	// Limit the number of handles held while unpacking a large directory.
	const archiveBatchSize = 128
	for batch := range slices.Chunk(small, archiveBatchSize) {
		if err := s.pullArchive(ctx, dest, batch, names, reserved); err != nil {
			return err
		}
		s.advance(len(batch), fileBytes(batch))
	}
	for _, f := range big {
		if err := s.pullBig(ctx, dest, f.entry, f.resumePart, parts, reserved); err != nil {
			return err
		}
		s.advance(1, 0)
	}
	// Writing children changes the directory timestamp. Apply it from the
	// deepest directory up, after the files and links are in place.
	slices.SortFunc(dirs, func(a, b Entry) int {
		return strings.Count(b.Rel, "/") - strings.Count(a.Rel, "/")
	})
	for _, e := range dirs {
		parent, err := dest.openParent(e.Rel, false)
		if err != nil {
			return err
		}
		err = parent.setDirMetadata(e)
		parent.close()
		if err != nil {
			return err
		}
	}
	return nil
}

func pullNameKey(rel string) string {
	if runtime.GOOS == "windows" {
		return foldKey(rel)
	}
	return rel
}

func (s *session) pullArchive(ctx context.Context, dest *pullDestination, entries []Entry, names map[string]Entry, reserved map[string]bool) (result error) {
	wanted := make(map[string]Entry, len(entries))
	var input strings.Builder
	for _, e := range entries {
		wanted[e.Rel] = e
		input.WriteString("./" + e.Rel + "\x00")
	}
	script := "cd " + s.remote.Shell() + " || exit 1\n" + magicShell +
		"\nexec tar --null --no-recursion --hard-dereference -T - -czf -\n"
	type stagedFile struct {
		parent *pullParent
		part   string
		file   *os.File
	}
	staged := make(map[string]stagedFile)
	clean := func() error {
		var cleanupErr error
		for rel, stage := range staged {
			if err := stage.parent.discardStage(stage.part, stage.file); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			}
			stage.parent.close()
			delete(staged, rel)
		}
		return cleanupErr
	}
	defer func() {
		if err := clean(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	err := retryMoved(ctx, func() error {
		if err := clean(); err != nil {
			return err
		}
		return s.readPullStream(ctx, script, strings.NewReader(input.String()), func(r io.Reader) error {
			if err := unpackTar(r, wanted, func(e Entry, content io.Reader) error {
				if e.Kind != KindFile {
					return nil
				}
				parent, err := dest.openParent(e.Rel, true)
				if err != nil {
					return err
				}
				part, f, err := s.tempPullStage(parent, e.Rel, reserved)
				if err != nil {
					parent.close()
					return err
				}
				staged[e.Rel] = stagedFile{parent: parent, part: part, file: f}
				hash := sha256.New()
				if _, err := io.CopyN(io.MultiWriter(f, hash), content, e.Size); err != nil {
					return err
				}
				actual, err := digestPullStage(f, e.Size)
				if err != nil {
					return err
				}
				if !bytes.Equal(actual, hash.Sum(nil)) {
					return fmt.Errorf("staging file for %q failed SHA-256 verification", e.Rel)
				}
				return nil
			}); err != nil {
				return err
			}
			return readTarPadding(r)
		})
	})
	if err != nil {
		return err
	}

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch e.Kind {
		case KindDir:
			parent, err := dest.openParent(e.Rel, true)
			if err != nil {
				return err
			}
			err = parent.mkdir(e.Rel)
			parent.close()
			if err != nil {
				return err
			}
		case KindFile:
			stage := staged[e.Rel]
			if err := stage.parent.publishStage(stage.part, stage.file, e); err != nil {
				return err
			}
			delete(staged, e.Rel)
			err := stage.file.Close()
			stage.parent.close()
			if err != nil {
				return err
			}
		case KindLink:
			parent, err := dest.openParent(e.Rel, true)
			if err != nil {
				return err
			}
			isDir := s.pullLinkKind(e, names) == KindDir
			skipped, err := s.publishPullLink(parent, e, isDir, reserved)
			parent.close()
			if err != nil {
				return err
			}
			if skipped {
				s.skippedLinks++
				if s.skippedLinks == 1 && s.opts.Warn != nil {
					fmt.Fprintln(s.opts.Warn, "warning: skipped symbolic links because Windows requires Developer Mode or elevated privileges to create them")
				}
			}
		}
	}
	return nil
}

// unpackTar accepts only the listed name, kind, and payload size for each
// requested entry. GNU tar emits a leading "./" and a slash after directory names.
func unpackTar(r io.Reader, wanted map[string]Entry, receive func(Entry, io.Reader) error) error {
	tr := tar.NewReader(r)
	seen := make(map[string]bool, len(wanted))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			rel = strings.TrimSuffix(rel, "/")
		}
		if err := validRel(rel, runtime.GOOS == "windows"); err != nil {
			return err
		}
		e, ok := wanted[rel]
		if !ok {
			return fmt.Errorf("the machine sent %q, which was not asked for; nothing more was copied", rel)
		}
		if seen[rel] {
			return fmt.Errorf("the machine sent %q twice", rel)
		}
		seen[rel] = true
		matches := (h.Typeflag == tar.TypeReg && e.Kind == KindFile && h.Size == e.Size) ||
			(h.Typeflag == tar.TypeDir && e.Kind == KindDir) ||
			(h.Typeflag == tar.TypeSymlink && e.Kind == KindLink && h.Linkname == e.Target)
		if !matches {
			return fmt.Errorf("the machine sent unexpected archive metadata for %q", rel)
		}
		if err := receive(e, tr); err != nil {
			return err
		}
	}
	for rel := range wanted {
		if !seen[rel] {
			return fmt.Errorf("the machine did not send %q", rel)
		}
	}
	return nil
}

func readTarPadding(r io.Reader) error {
	var block [10240]byte
	n, err := io.ReadFull(r, block[:])
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		if bytes.Count(block[:n], []byte{0}) == n {
			return nil
		}
	}
	if err != nil && err != io.ErrUnexpectedEOF {
		return err
	}
	return errors.New("unexpected data after the tar archive")
}

func (s *session) pullLinkKind(e Entry, entries map[string]Entry) Kind {
	dir := path.Dir(e.Rel)
	target := e.Target
	for links := 0; links < 40; links++ {
		if strings.HasPrefix(target, "/") {
			if !s.remote.Abs {
				return KindFile
			}
			remoteBase := "/" + s.remote.Rel
			if remoteBase == "/" {
				target = strings.TrimPrefix(target, "/")
			} else {
				relative, ok := strings.CutPrefix(target, remoteBase+"/")
				if !ok && target != remoteBase {
					return KindFile
				}
				target = relative
			}
			dir = "."
		}
		components := strings.Split(target, "/")
		followed := false
		for i, c := range components {
			switch c {
			case "", ".":
				continue
			case "..":
				if dir == "." {
					return KindFile
				}
				dir = path.Dir(dir)
			default:
				rel := path.Join(dir, c)
				entry, ok := entries[rel]
				if !ok {
					return KindFile
				}
				if entry.Kind == KindLink {
					target = entry.Target
					if i+1 < len(components) {
						target += "/" + strings.Join(components[i+1:], "/")
					}
					followed = true
					break
				}
				if entry.Kind != KindDir {
					return KindFile
				}
				dir = rel
			}
			if followed {
				break
			}
		}
		if !followed {
			return KindDir
		}
	}
	return KindFile
}

func (s *session) pullBig(ctx context.Context, dest *pullDestination, e Entry, resumePart string, parts map[string]int64, reserved map[string]bool) (result error) {
	if s.opts.ChunkSize <= 0 {
		return errors.New("pull chunk size must be positive")
	}
	parent, err := dest.openParent(e.Rel, true)
	if err != nil {
		return err
	}
	defer parent.close()
	part, f, off, err := s.openPullPart(ctx, parent, e, resumePart, parts, reserved)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	s.advance(0, off)
	if off < e.Size {
		if err := s.pullRanges(ctx, parent, e, f, off, reserved); err != nil {
			return err
		}
		matches, err := s.verifyPullPrefix(ctx, f, e, e.Size)
		if err != nil {
			return err
		}
		if !matches {
			return fmt.Errorf("the machine's file %q changed during the pull", e.Rel)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return parent.publishStage(part, f, e)
}

func (s *session) pullRanges(ctx context.Context, parent *pullParent, e Entry, f *os.File, off int64, reserved map[string]bool) (result error) {
	// Append only verified bytes to the resumable part. A killed client can
	// leave a short append of a verified range, which is still a valid prefix.
	temp, chunk, err := s.tempPullStage(parent, e.Rel, reserved)
	if err != nil {
		return err
	}
	defer func() {
		if err := parent.discardStage(temp, chunk); err != nil {
			result = errors.Join(result, err)
		}
	}()
	src := s.remote.Join(e.Rel).Shell()
	for off < e.Size {
		n := min(s.opts.ChunkSize, e.Size-off)
		script := fmt.Sprintf("p=%s\n[ -f \"$p\" ] && [ ! -L \"$p\" ] || exit 1\n%s\ntail -c +%d -- \"$p\" | head -c %d | gzip -1c\n", src, magicShell, off+1, n)
		err := retryMoved(ctx, func() error {
			if _, err := chunk.Seek(0, io.SeekStart); err != nil {
				return err
			}
			return s.readPullStream(ctx, script, nil, func(r io.Reader) error {
				if _, err := io.CopyN(chunk, r, n); err != nil {
					return err
				}
				var extra [1]byte
				switch _, err := io.ReadFull(r, extra[:]); err {
				case io.EOF:
					return nil
				case nil:
					return fmt.Errorf("the machine sent more than %d bytes for %q", n, e.Rel)
				default:
					return err
				}
			})
		})
		if err != nil {
			return fmt.Errorf("pulling %q at byte %d: %w", e.Rel, off, err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := chunk.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(f, chunk, n); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		off += n
		s.advance(0, n)
	}
	return nil
}

const pullStageAttempts = 64

func (s *session) pullStageAllowed(part string, reserved map[string]bool) bool {
	return !s.matcher.excluded(part) && !reserved[pullNameKey(part)]
}

func unavailablePullStage(rel string) error {
	return fmt.Errorf("no available %s staging path for %q after %d attempts; check --exclude patterns and name conflicts", partSuffix, rel, pullStageAttempts)
}

func (s *session) tempPullNames(rel string, reserved map[string]bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		for range pullStageAttempts {
			part := path.Join(path.Dir(rel), ".bruny-"+rand.Text()+partSuffix)
			if s.pullStageAllowed(part, reserved) && !yield(part) {
				return
			}
		}
	}
}

func (s *session) publishPullLink(parent *pullParent, e Entry, isDir bool, reserved map[string]bool) (bool, error) {
	for part := range s.tempPullNames(e.Rel, reserved) {
		skipped, err := parent.publishLink(e.Target, part, e.Rel, isDir)
		if err != os.ErrExist {
			return skipped, err
		}
	}
	return false, unavailablePullStage(e.Rel)
}

func (s *session) tempPullStage(parent *pullParent, rel string, reserved map[string]bool) (string, *os.File, error) {
	for part := range s.tempPullNames(rel, reserved) {
		f, err := parent.openStage(part, true, false)
		if !errors.Is(err, os.ErrExist) {
			return part, f, err
		}
	}
	return "", nil, unavailablePullStage(rel)
}

func (s *session) pullPartNames(rel, first string, reserved map[string]bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		if first != "" && !yield(first) {
			return
		}
		for i := range pullStageAttempts {
			part := rel + partSuffix
			if i > 0 {
				sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", rel, i)))
				part = path.Join(path.Dir(rel), fmt.Sprintf(".bruny-%x%s", sum[:16], partSuffix))
			}
			if part == first || !s.pullStageAllowed(part, reserved) || len(path.Base(part)) > 255 || validRel(part, runtime.GOOS == "windows") != nil {
				continue
			}
			if !yield(part) {
				return
			}
		}
	}
}

func (s *session) findPullPart(dest *pullDestination, e Entry, siblings, reserved map[string]bool) (string, error) {
	var parent *pullParent
	for part := range s.pullPartNames(e.Rel, "", reserved) {
		// A named file's staging siblings aren't present in its listing.
		if e.Rel != s.namedFile && !siblings[pullNameKey(path.Base(part))] {
			continue
		}
		if parent == nil {
			var err error
			parent, err = dest.openParent(e.Rel, false)
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			if err != nil {
				return "", err
			}
			defer parent.close()
		}
		info, err := parent.inspectPart(part)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if resumablePullPart(info, e.Size) && (info.Mode().Perm()&0200 != 0 || info.Size() == e.Size) {
			return part, nil
		}
	}
	return "", nil
}

func resumablePullPart(info os.FileInfo, size int64) bool {
	return info.Mode().IsRegular() && !pullReparse(info) && info.Size() <= size
}

func (s *session) openPullPart(ctx context.Context, parent *pullParent, e Entry, resumePart string, parts map[string]int64, reserved map[string]bool) (string, *os.File, int64, error) {
	for part := range s.pullPartNames(e.Rel, resumePart, reserved) {
		expected, listed := parts[part]
		info, err := parent.inspectPart(part)
		if errors.Is(err, os.ErrNotExist) {
			f, err := parent.openStage(part, true, false)
			return part, f, 0, err
		}
		if err != nil {
			return "", nil, 0, err
		}
		if !resumablePullPart(info, e.Size) {
			continue
		}
		if !listed {
			// A named-file listing walks the final path and may never see its
			// staging sibling. The prefix digest still has to match.
			expected = info.Size()
		}
		readOnly := info.Mode().Perm()&0200 == 0
		if readOnly && expected != e.Size {
			continue
		}
		f, err := parent.openStage(part, false, readOnly)
		if err != nil {
			return "", nil, 0, err
		}
		actual, err := f.Stat()
		if err == nil && (!os.SameFile(info, actual) || actual.Size() != expected) {
			err = fmt.Errorf("partial file %q changed since the local listing", part)
		}
		if err != nil {
			_ = f.Close()
			return "", nil, 0, err
		}
		if expected > 0 {
			match, err := s.verifyPullPrefix(ctx, f, e, expected)
			if err != nil || !match {
				_ = f.Close()
				if err != nil {
					return "", nil, 0, err
				}
				continue
			}
		}
		return part, f, expected, nil
	}
	return "", nil, 0, unavailablePullStage(e.Rel)
}

func digestPullStage(f *os.File, n int64) ([]byte, error) {
	hash := sha256.New()
	if _, err := io.CopyN(hash, io.NewSectionReader(f, 0, n), n); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

func (s *session) verifyPullPrefix(ctx context.Context, f *os.File, e Entry, n int64) (bool, error) {
	actual, err := digestPullStage(f, n)
	if err != nil {
		return false, err
	}
	script := fmt.Sprintf("p=%s\n[ -f \"$p\" ] && [ ! -L \"$p\" ] || exit 1\n", s.remote.Join(e.Rel).Shell())
	if n == e.Size {
		script += fmt.Sprintf("[ \"$(stat -c %%s -- \"$p\")\" -eq %d ] || exit 1\n", e.Size) +
			magicShell + "\nexec sha256sum -b < \"$p\"\n"
	} else {
		script += magicShell + fmt.Sprintf("\nhead -c %d -- \"$p\" | sha256sum -b\n", n)
	}
	var digest [sha256.Size]byte
	err = retryMoved(ctx, func() error {
		return s.readPullOutput(ctx, script, nil, func(r io.Reader) error {
			br := bufio.NewReader(r)
			if err := readPullMagic(br); err != nil {
				return err
			}
			line, err := io.ReadAll(io.LimitReader(br, sha256.Size*2+5))
			if err != nil {
				return err
			}
			if len(line) != sha256.Size*2+4 || string(line[sha256.Size*2:]) != " *-\n" {
				return errors.New("invalid SHA-256 response from the machine")
			}
			_, err = hex.Decode(digest[:], line[:sha256.Size*2])
			return err
		})
	})
	if err != nil {
		return false, fmt.Errorf("verifying %q: %w", e.Rel, err)
	}
	return bytes.Equal(actual, digest[:]), nil
}

func (s *session) readPullStream(ctx context.Context, script string, input io.Reader, consume func(io.Reader) error) error {
	return s.readPullOutput(ctx, script, input, func(r io.Reader) error {
		return readGzipPull(r, consume)
	})
}

func (s *session) readPullOutput(ctx context.Context, script string, input io.Reader, consume func(io.Reader) error) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.run(runCtx, script, input, writer)
		_ = writer.CloseWithError(err)
		done <- err
	}()
	err := consume(reader)
	_ = reader.Close()
	if err != nil {
		cancel()
	}
	runErr := <-done
	if err != nil {
		return err
	}
	return runErr
}

func readPullMagic(br *bufio.Reader) error {
	for i, matched := 0, 0; ; i++ {
		if i == 1<<20 {
			return errNoMagic
		}
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errNoMagic
			}
			return err
		}
		if b != magic[matched] {
			matched = 0
		}
		if b == magic[matched] {
			matched++
			if matched == len(magic) {
				return nil
			}
		}
	}
}

func readGzipPull(r io.Reader, consume func(io.Reader) error) error {
	br := bufio.NewReader(r)
	if err := readPullMagic(br); err != nil {
		return err
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return err
	}
	defer gz.Close()
	gz.Multistream(false)
	if err := consume(gz); err != nil {
		return err
	}
	if _, err := br.ReadByte(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("unexpected data after the gzip stream")
	}
	return nil
}
