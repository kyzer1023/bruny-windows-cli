package sync

import (
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
)

type plan struct {
	before, copy, after, restore []Entry
	matched                      int
}

// localKeys folds each component according to its parent directory. A missing
// directory inherits its closest existing parent's case policy.
func localKeys(base string, local *Listing) (func(string) string, time.Duration, error) {
	sensitive, tick, err := volumePolicy(base)
	if err != nil {
		return nil, 0, err
	}
	if runtime.GOOS != "windows" {
		return func(s string) string { return s }, tick, nil
	}
	policy := map[string]bool{"": sensitive}
	key := func(rel string) string {
		components := strings.Split(rel, "/")
		sensitive := sensitive
		var b strings.Builder
		for i, c := range components {
			if i > 0 {
				b.WriteByte('/')
			}
			if !sensitive {
				c = foldKey(c)
			}
			b.WriteString(c)
			if v, ok := policy[b.String()]; ok {
				sensitive = v
			}
		}
		return b.String()
	}
	// WalkDir visits parents first.
	for _, e := range local.Entries {
		if e.Kind != KindDir {
			continue
		}
		sense, _, err := volumePolicy(localPath(base, e.Rel))
		if err != nil {
			return nil, 0, err
		}
		policy[key(e.Rel)] = sense
	}
	return key, tick, nil
}

func makePlan(src, dst *Listing, m *matcher, key func(string) string, tick time.Duration, push, del bool) (plan, error) {
	var p plan
	source := map[string]Entry{}
	target := map[string]Entry{}
	protected := map[string]bool{}
	keepParents := map[string]bool{}
	protect := func(rel string) {
		protected[key(rel)] = true
		for d := path.Dir(rel); d != "."; d = path.Dir(d) {
			keepParents[key(d)] = true
		}
	}
	var issues []string
	index := func(l *Listing, out map[string]Entry) {
		for _, e := range l.Entries {
			if m.excluded(e.Rel) || e.Kind == KindOther {
				protect(e.Rel)
				continue
			}
			k := key(e.Rel)
			if old, ok := out[k]; ok {
				issues = append(issues, fmt.Sprintf("%q and %q name the same path", old.Rel, e.Rel))
			}
			out[k] = e
		}
		for rel := range l.Parts {
			protect(rel)
		}
		for _, rel := range l.Excluded {
			protect(rel)
		}
	}
	index(src, source)
	index(dst, target)
	if len(issues) > 0 {
		return p, fmt.Errorf("case collisions; use --exclude to omit conflicting names:\n%s", strings.Join(issues, "\n"))
	}
	blocked := func(k string) bool {
		for ; k != "."; k = path.Dir(k) {
			if protected[k] {
				return true
			}
		}
		return false
	}
	for k, e := range source {
		if blocked(k) {
			continue
		}
		d, exists := target[k]
		if exists && d.Kind != e.Kind {
			if d.Kind == KindDir {
				// A nonempty directory can only be replaced after its
				// contents have explicitly been selected for deletion.
				if keepParents[k] {
					return p, fmt.Errorf("cannot replace %q: it contains protected entries", d.Rel)
				}
				if !del {
					return p, fmt.Errorf("cannot replace directory %q without --delete", d.Rel)
				}
			}
			// Files and links can replace one another atomically. Keep
			// the existing leaf until the new one has been staged.
			if e.Kind == KindDir || d.Kind == KindDir {
				p.before = append(p.before, d)
			}
		}
		if exists && push && runtime.GOOS == "windows" && e.Kind == KindFile && d.Kind == KindFile {
			// File copies replace the inode, so carry forward its remote mode.
			e.Mode = d.Mode
		}
		if exists && sameEntry(e, d, tick) {
			p.matched++
			continue
		}
		p.copy = append(p.copy, e)
	}
	if del {
		for k, d := range target {
			if _, ok := source[k]; ok || blocked(k) || keepParents[k] {
				continue
			}
			// Children of a directory being replaced must go first.
			replace := false
			for a := path.Dir(k); a != "."; a = path.Dir(a) {
				if e, ok := source[a]; ok && e.Kind != KindDir {
					replace = true
					break
				}
			}
			if replace {
				p.before = append(p.before, d)
			} else {
				p.after = append(p.after, d)
			}
		}
	}
	// Installing or removing a child changes its immediate parent's mtime
	// even if that directory matched at listing time.
	copied := map[string]bool{}
	for _, e := range p.copy {
		copied[key(e.Rel)] = true
	}
	for _, e := range p.copy {
		parent := key(path.Dir(e.Rel))
		if dir, ok := source[parent]; ok && dir.Kind == KindDir && !copied[parent] {
			p.copy = append(p.copy, dir)
			copied[parent] = true
		}
	}
	restored := map[string]bool{}
	for _, e := range p.after {
		parent := key(path.Dir(e.Rel))
		if dir, ok := source[parent]; ok && dir.Kind == KindDir && !restored[parent] && !blocked(parent) {
			p.restore = append(p.restore, dir)
			restored[parent] = true
		}
	}
	byName := func(a, b Entry) int { return strings.Compare(a.Rel, b.Rel) }
	slices.SortFunc(p.copy, byName)
	slices.SortFunc(p.before, byName)
	slices.Reverse(p.before)
	slices.SortFunc(p.after, byName)
	slices.Reverse(p.after)
	return p, nil
}

func sameEntry(a, b Entry, tick time.Duration) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case KindLink:
		return a.Target == b.Target
	case KindFile:
		if a.Size != b.Size {
			return false
		}
	}
	if runtime.GOOS != "windows" && a.Mode != b.Mode {
		return false
	}
	return a.MTime.Truncate(tick).Equal(b.MTime.Truncate(tick))
}
