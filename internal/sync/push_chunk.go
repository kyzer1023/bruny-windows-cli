package sync

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

// The lock is on the staging inode. Recheck its identity after taking the
// lock in case another push finished while this shell waited.
const pushPart = `part_fd=/proc/self/fd/3
open_part() {
	if [ "${1-}" = create ] && [ ! -e "$part" ] && [ ! -L "$part" ]; then
		(umask 077; set -C; : > "$part") 2>/dev/null || :
	fi
	[ ! -L "$part" ] && [ -f "$part" ] || fail "unsafe staging file: $PWD/$part"
	identity=$(stat -c '%d:%i:%u:%h' -- "$part")
	case "$identity" in *:1) ;; *) fail "staging file has multiple links: $PWD/$part" ;; esac
	case "$identity" in *:"$(id -u)":1) ;; *) fail "staging file belongs to another user: $PWD/$part" ;; esac
	exec 3< "$part"
	flock -x 3
	[ "$(stat -Lc '%d:%i:%u:%h' -- "$part_fd")" = "$identity" ] &&
		[ "$(stat -c '%d:%i:%u:%h' -- "$part")" = "$identity" ] ||
		fail "staging file changed: $PWD/$part"
	part_size=$(stat -Lc %s -- "$part_fd")
}
digest() {
	raw_digest=$(sha256sum < "$1")
	printf '%s' "${raw_digest%% *}"
}
`

const pushReceiveChunk = `chunk=$(mktemp ./.bruny-push.XXXXXXXXXX)
trap 'rm -f -- "$chunk"' EXIT
trap 'exit 1' HUP INT TERM
gzip -dc > "$chunk"
[ "$(stat -c %s -- "$chunk")" -eq "$length" ] || fail "incomplete chunk for $PWD/$target"
open_part
[ "$part_size" -ge "$offset" ] && [ "$part_size" -le "$end" ] ||
	fail "staging size changed for $PWD/$target"
exec 5<> "$part_fd"
dd if="$chunk" bs=1M seek="$offset" oflag=seek_bytes conv=notrunc status=none >&5
[ "$(stat -Lc %s -- "$part_fd")" -eq "$end" ] || fail "incomplete write to $PWD/$part"
`

const pushFinishBig = `check_target "$target"
if [ ! -e "$part" ] && [ ! -L "$part" ]; then
	# The rename may have completed before the connection closed.
	[ ! -L "$target" ] && [ -f "$target" ] &&
		[ "$(digest "$target")" = "$wanted" ] &&
		[ "$(stat -c %a -- "$target")" = "$mode" ] &&
		[ "$(date -r "$target" '+%s.%N')" = "$stamp" ] && exit 0
	fail "staging file disappeared: $PWD/$part"
fi
open_part
[ "$(digest "$part_fd")" = "$wanted" ] || fail "staging contents changed: $PWD/$part"
touch -m -d "$mtime" -- "$part_fd"
trap 'if [ "$(stat -c "%d:%i:%u:%h" -- "$part" 2>/dev/null)" = "$identity" ]; then chmod u+rw -- "$part_fd"; fi' EXIT
trap 'exit 1' HUP INT TERM
chmod "$mode" -- "$part_fd"
mv -fT -- "$part" "$target"
`

func (s *session) pushBig(ctx context.Context, base string, e Entry) error {
	if s.opts.ChunkSize <= 0 {
		return fmt.Errorf("chunk size must be positive")
	}
	f, err := s.pushSource.openFile(e)
	if err != nil {
		return err
	}
	defer f.Close()
	dir, name := path.Split(e.Rel)
	partName := name + partSuffix
	if len(partName) > 255 {
		sum := sha256.Sum256([]byte(name))
		partName = fmt.Sprintf(".bruny-%x%s", sum[:16], partSuffix)
	}
	base += fmt.Sprintf("enter %s\ntarget=%s\npart=%s\ncheck_target \"$target\"\n",
		shq(strings.TrimSuffix(dir, "/")), dotq(name), dotq(partName)) + pushPart
	offset, remoteHash, err := s.probePushPart(ctx, base)
	if err != nil {
		return err
	}

	h := sha256.New()
	if offset > 0 && offset <= e.Size {
		if _, err := io.CopyN(h, f, offset); err != nil {
			return err
		}
	}
	if offset > e.Size || hex.EncodeToString(h.Sum(nil)) != remoteHash {
		reset := fmt.Sprintf("open_part\nif [ \"$part_size\" -ne 0 ]; then\n"+
			"  [ \"$part_size\" -eq %d ] && [ \"$(digest \"$part_fd\")\" = %s ] || fail 'staging contents changed'\n"+
			"  truncate -s 0 -- \"$part_fd\"\nfi\n", offset, shq(remoteHash))
		if err := retryMoved(ctx, func() error { return s.run(ctx, base+reset, nil, nil) }); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		h.Reset()
		offset = 0
	}

	s.advance(0, offset)
	chunk, err := os.CreateTemp("", "bruny-push-*.gz")
	if err != nil {
		return err
	}
	defer os.Remove(chunk.Name())
	defer chunk.Close()
	for offset < e.Size {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := min(e.Size-offset, s.opts.ChunkSize)
		if err := compressPushChunk(chunk, io.TeeReader(f, h), length); err != nil {
			return err
		}
		end := offset + length
		command := fmt.Sprintf("%soffset=%d\nlength=%d\nend=%d\n%s", base, offset, length, end, pushReceiveChunk)
		if err := retryMoved(ctx, func() error {
			if _, err := chunk.Seek(0, io.SeekStart); err != nil {
				return err
			}
			return s.run(ctx, command, chunk, nil)
		}); err != nil {
			return err
		}
		offset = end
		s.advance(0, length)
	}
	if err := checkPushFile(f, e); err != nil {
		return err
	}
	command := fmt.Sprintf("%swanted=%s\nmode=%o\nmtime=%s\nstamp='%d.%09d'\n%s",
		base, shq(hex.EncodeToString(h.Sum(nil))), e.Mode&07777, shq(pushEpoch(e.MTime)),
		e.MTime.Unix(), e.MTime.Nanosecond(), pushFinishBig)
	return retryMoved(ctx, func() error { return s.run(ctx, command, nil, nil) })
}

func (s *session) probePushPart(ctx context.Context, base string) (int64, string, error) {
	var out bytes.Buffer
	if err := retryMoved(ctx, func() error {
		out.Reset()
		return s.run(ctx, base+"open_part create\n"+magicShell+
			"\nprintf '%s %s\\n' \"$part_size\" \"$(digest \"$part_fd\")\"\n", nil, &out)
	}); err != nil {
		return 0, "", err
	}
	record, err := afterMagic(out.Bytes())
	if err != nil {
		return 0, "", err
	}
	fields := strings.Fields(string(record))
	if len(fields) == 2 {
		size, sizeErr := strconv.ParseInt(fields[0], 10, 64)
		hash, hashErr := hex.DecodeString(fields[1])
		if sizeErr == nil && size >= 0 && hashErr == nil && len(hash) == sha256.Size {
			return size, fields[1], nil
		}
	}
	return 0, "", fmt.Errorf("invalid staging file status from the machine")
}

func compressPushChunk(chunk *os.File, input io.Reader, length int64) error {
	if err := chunk.Truncate(0); err != nil {
		return err
	}
	if _, err := chunk.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(chunk, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(gz, input, length); err != nil {
		return err
	}
	return gz.Close()
}
