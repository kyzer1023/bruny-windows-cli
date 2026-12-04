package sync

import (
	"context"
	"strings"
)

// Directory deletion is deliberately nonrecursive. Excluded, newly created,
// or unsupported children must survive even when the listing is stale.
const removeListed = `set -eu
for item do (
    rel=${item#./}
    while [ "${rel#*/}" != "$rel" ]; do
        component=./${rel%%/*}
        [ ! -L "$component" ] && [ -d "$component" ] || exit 1
        id=$(stat -c '%d:%i' -- "$component")
        cd -P "$component" && [ "$(stat -c '%d:%i' -- .)" = "$id" ] || exit 1
        rel=${rel#*/}
    done
    file=./$rel
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then exit 0; fi
    if [ "$0" = dir ]; then
        [ ! -L "$file" ] && rmdir -- "$file"
    else
        rm -f -- "$file"
    fi
) || exit 1
done`

func (s *session) remove(ctx context.Context, entries []Entry, remote bool) error {
	if len(entries) == 0 {
		return nil
	}
	if !remote {
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.dest.removeEntry(e); err != nil {
				return err
			}
		}
		return nil
	}
	// Keep the planner's child-before-parent order across xargs batches.
	for len(entries) > 0 {
		dirs := entries[0].Kind == KindDir
		pending := entries
		var names strings.Builder
		for len(entries) > 0 && (entries[0].Kind == KindDir) == dirs {
			rel := entries[0].Rel
			if err := validRel(rel, false); err != nil {
				return err
			}
			names.WriteString("./" + rel)
			names.WriteByte(0)
			entries = entries[1:]
		}
		kind := "leaf"
		if dirs {
			kind = "dir"
		}
		script := s.pushBase() + "xargs -0 -r sh -c " + shq(removeListed) + " " + kind
		batch := pending[:len(pending)-len(entries)]
		if err := retryMoved(ctx, func() error {
			if err := s.pushSource.verifyRemovals(batch); err != nil {
				return err
			}
			return s.run(ctx, script, strings.NewReader(names.String()), nil)
		}); err != nil {
			return err
		}
	}
	return nil
}
