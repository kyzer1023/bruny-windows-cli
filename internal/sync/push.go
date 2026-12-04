package sync

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
)

// pushEnter checks each path component from an anchored working directory.
// Once inside a directory, later commands do not resolve its ancestors again.
const pushEnter = `set -eu
fail() { printf '%s\n' "$*" >&2; exit 1; }
enter() {
	walk=$1
	while [ -n "$walk" ]; do
		component=./${walk%%/*}
		[ ! -L "$component" ] || fail "symbolic link in destination: $PWD/$component"
		if [ ! -d "$component" ]; then
			create_dir "$component" || [ -d "$component" ] || exit 1
		fi
		identity=$(stat -c '%d:%i' -- "$component")
		[ ! -L "$component" ] && cd -P "$component" &&
			[ "$(stat -c '%d:%i' -- .)" = "$identity" ] ||
			fail "destination directory changed: $component"
		case "$walk" in
			*/*) walk=${walk#*/} ;;
			*) break ;;
		esac
	done
}
check_target() {
	if [ -L "$1" ] || [ -f "$1" ] || [ ! -e "$1" ]; then return; fi
	fail "cannot replace destination: $PWD/$1"
}
`

func (s *session) pushBase() string {
	script := pushEnter
	if runtime.GOOS == "windows" {
		script += "create_dir() { mkdir -m 0755 -- \"$1\"; }\n"
	} else {
		script += "create_dir() { mkdir -- \"$1\"; }\n"
	}
	if s.remote.Abs {
		script += "cd -P /\n"
	} else {
		script += "cd -P \"$HOME\"\n"
	}
	return script + "enter " + shq(s.remote.Rel) + "\n"
}

// Leave room in the command limit for JSON escaping and the common script.
const pushBatchLimit = 24 << 10

func (s *session) push(ctx context.Context, entries []Entry, parts map[string]int64) error {
	var dirs, small, big []Entry
	for _, e := range entries {
		if err := validRel(e.Rel, runtime.GOOS == "windows"); err != nil {
			return err
		}
		switch e.Kind {
		case KindDir:
			dirs = append(dirs, e)
		case KindLink:
			if e.Target == "" || strings.IndexByte(e.Target, 0) >= 0 {
				return fmt.Errorf("invalid symbolic link target for %q", e.Rel)
			}
			small = append(small, e)
		case KindFile:
			if e.Size < 0 {
				return fmt.Errorf("invalid size for %q", e.Rel)
			}
			chunked := e.Size > 0 && e.Size >= s.opts.BigThreshold
			if part := pushPartPath(e.Rel); !chunked && !s.matcher.excluded(part) {
				_, chunked = parts[part]
				if !chunked && e.Rel == s.namedFile {
					// The named-file listing omits the staging sibling.
					listing, err := s.listRemote(ctx, part)
					if err != nil {
						return err
					}
					_, chunked = listing.Parts[part]
				}
			}
			if chunked {
				big = append(big, e)
			} else {
				small = append(small, e)
			}
		default:
			return fmt.Errorf("cannot send %q (%s)", e.Rel, e.Kind)
		}
	}

	if err := s.pushSource.prepare(len(entries) != 0); err != nil {
		return err
	}
	base := s.pushBase()
	if len(entries) == 0 {
		return retryMoved(ctx, func() error { return s.run(ctx, base, nil, nil) })
	}
	for len(small) > 0 {
		var commands strings.Builder
		n := 0
		var size int64
		for _, e := range small {
			dir, name := path.Split(e.Rel)
			line := fmt.Sprintf("(enter %s; check_target %s; mv -fT -- \"$anchored_stage/%d\" %s)\n",
				shq(strings.TrimSuffix(dir, "/")), dotq(name), n, dotq(name))
			if n > 0 && (commands.Len()+len(line) > pushBatchLimit || e.Size > s.opts.BigThreshold-size) {
				break
			}
			commands.WriteString(line)
			size += e.Size
			n++
		}
		if err := s.pushArchive(ctx, base+pushStage+commands.String(), small[:n]); err != nil {
			return err
		}
		s.advance(n, fileBytes(small[:n]))
		small = small[n:]
	}
	for _, e := range big {
		if err := s.pushBig(ctx, base, e); err != nil {
			return fmt.Errorf("sending %q: %w", e.Rel, err)
		}
		s.advance(1, 0)
	}

	// Creating children changes their parents' mtimes. Set metadata from the
	// leaves up, after every file has been installed.
	slices.SortFunc(dirs, func(a, b Entry) int { return strings.Compare(b.Rel, a.Rel) })
	for len(dirs) > 0 {
		var commands strings.Builder
		n := 0
		for _, e := range dirs {
			line := fmt.Sprintf("(enter %s; touch -m -d %s -- .", shq(e.Rel), shq(pushEpoch(e.MTime)))
			if runtime.GOOS != "windows" {
				line += fmt.Sprintf("; chmod %04o -- .", e.Mode&07777)
			}
			line += ")\n"
			if n > 0 && commands.Len()+len(line) > pushBatchLimit {
				break
			}
			commands.WriteString(line)
			n++
		}
		if err := retryMoved(ctx, func() error {
			return s.run(ctx, base+commands.String(), nil, nil)
		}); err != nil {
			return err
		}
		s.advance(n, 0)
		dirs = dirs[n:]
	}
	return nil
}

// Extract privately using flat numeric member names, so neither an existing
// remote link nor a link from the archive can act as an extraction parent.
const pushStage = `exec 4< .
stage=$(mktemp -d ./.bruny-push.XXXXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
gzip -dc > "$stage/archive"
tar -xpf "$stage/archive" --no-same-owner -C "$stage"
anchored_stage=/proc/self/fd/4/$stage
`

func (s *session) pushArchive(ctx context.Context, script string, entries []Entry) error {
	archive, err := os.CreateTemp("", "bruny-push-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()

	gz := gzip.NewWriter(archive)
	tw := tar.NewWriter(gz)
	for i, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		h := tar.Header{
			Name:     fmt.Sprint(i),
			Mode:     int64(e.Mode & 07777),
			ModTime:  e.MTime,
			Typeflag: tar.TypeReg,
			Size:     e.Size,
			Format:   tar.FormatPAX,
		}
		if e.Kind == KindLink {
			h.Typeflag, h.Size, h.Linkname = tar.TypeSymlink, 0, e.Target
		}
		if err := tw.WriteHeader(&h); err != nil {
			return fmt.Errorf("archiving %q: %w", e.Rel, err)
		}
		if e.Kind == KindFile {
			if err := s.packPushFile(tw, e); err != nil {
				return fmt.Errorf("archiving %q: %w", e.Rel, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return retryMoved(ctx, func() error {
		if _, err := archive.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return s.run(ctx, script, archive, nil)
	})
}

func (s *session) packPushFile(out io.Writer, e Entry) error {
	f, err := s.pushSource.openFile(e)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.CopyN(out, f, e.Size)
	if err == nil {
		err = checkPushFile(f, e)
	}
	return err
}

func checkPushFile(f *os.File, e Entry) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !pushFileUnchanged(info, e) {
		return fmt.Errorf("%q changed during the push", e.Rel)
	}
	return nil
}

func pushFileUnchanged(info os.FileInfo, e Entry) bool {
	return info.Size() == e.Size && info.ModTime().Equal(e.MTime)
}

func pushEpoch(t time.Time) string {
	sec, ns := t.Unix(), t.Nanosecond()
	if sec < 0 && ns != 0 {
		return fmt.Sprintf("@-%d.%09d", -(sec + 1), 1e9-ns)
	}
	return fmt.Sprintf("@%d.%09d", sec, ns)
}
