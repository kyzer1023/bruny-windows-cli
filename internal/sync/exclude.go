package sync

import (
	"fmt"
	"path"
	"strings"
)

// matcher applies --exclude patterns, the same way on both sides (SPEC
// §6.4): a pattern without "/" matches any path element's name with
// path.Match; a pattern with "/" matches the whole relative path, or any of
// its parent folders, relative to the folder being copied (so with "push
// box proj", "src/gen" means proj/src/gen). A leading "./" or "/" and a
// trailing "/" are ignored.
// With fold, matching ignores case (Windows). Excluding a folder excludes
// everything in it.
type matcher struct {
	pats []pattern
	fold bool
	// root is the copied entry's name, the first element of every rel,
	// or "" in contents mode.
	root string
}

type pattern struct {
	glob string
	full bool // has a "/": match the whole relative path
}

// newMatcher checks and compiles patterns. On Windows (win) a "\" in a
// pattern is a separator, as people type it there, not an escape.
func newMatcher(pats []string, root string, win, fold bool) (*matcher, error) {
	m := &matcher{fold: fold, root: root}
	for _, p := range pats {
		orig := p
		if win {
			p = strings.ReplaceAll(p, `\`, "/")
		}
		p = strings.TrimPrefix(p, "./")
		p = strings.Trim(p, "/")
		if p == "" {
			return nil, fmt.Errorf("--exclude %q matches nothing", orig)
		}
		if fold {
			p = strings.ToLower(p)
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("--exclude %q is not a valid pattern", orig)
		}
		m.pats = append(m.pats, pattern{glob: p, full: strings.Contains(p, "/")})
	}
	return m, nil
}

// excluded reports whether rel, or a folder it is in, matches a pattern.
func (m *matcher) excluded(rel string) bool {
	if m == nil || len(m.pats) == 0 {
		return false
	}
	sub := rel
	if m.root != "" {
		sub = strings.TrimPrefix(strings.TrimPrefix(rel, m.root), "/")
	}
	if m.fold {
		rel, sub = strings.ToLower(rel), strings.ToLower(sub)
	}
	for _, p := range m.pats {
		if !p.full {
			for _, c := range strings.Split(rel, "/") {
				if ok, _ := path.Match(p.glob, c); ok {
					return true
				}
			}
			continue
		}
		for i := 1; i <= len(sub); i++ {
			if i == len(sub) || sub[i] == '/' {
				if ok, _ := path.Match(p.glob, sub[:i]); ok {
					return true
				}
			}
		}
	}
	return false
}

// filter drops excluded entries.
func (m *matcher) filter(es []Entry) []Entry {
	if m == nil || len(m.pats) == 0 {
		return es
	}
	out := es[:0:0]
	for _, e := range es {
		if !m.excluded(e.Rel) {
			out = append(out, e)
		}
	}
	return out
}
