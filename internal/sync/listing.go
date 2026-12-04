package sync

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
)

// Kind is an entry's type, as find's %y prints it.
type Kind byte

const (
	KindFile  Kind = 'f'
	KindDir   Kind = 'd'
	KindLink  Kind = 'l'
	KindOther Kind = 'o' // local only: a junction, mount point or device; never followed
)

func (k Kind) String() string {
	switch k {
	case KindFile:
		return "file"
	case KindDir:
		return "folder"
	case KindLink:
		return "symbolic link"
	}
	return "special file"
}

// Entry is one file, folder or symbolic link.
type Entry struct {
	Rel    string
	Kind   Kind
	Size   int64
	MTime  time.Time
	Mode   uint32 // permission bits (07777); local entries on Windows: 0644 or 0444
	Target string // symbolic link target, slash-separated
	// ReadOnly is set for local files with the read-only attribute.
	ReadOnly bool
}

// Listing is one side of a transfer.
type Listing struct {
	// Root is 'D' (the copied entry, or the base in contents mode, is a
	// folder), 'F' (a file or link) or 'N' (missing).
	Root    byte
	Entries []Entry
	// Excluded records pruned directory boundaries for deletion planning.
	Excluded []string
	// Parts are resumable "*.bruny-part" files, by rel, with their size.
	Parts map[string]int64
}

// partSuffix marks staging files; listings on both sides leave them out.
const partSuffix = ".bruny-part"

// magic starts every stream the machine sends back, so that anything a
// login shell prints first (a banner, a warning) is skipped.
const magic = "BRUNY-SYNC\x00"

// magicShell prints magic in POSIX shell.
const magicShell = `printf 'BRUNY-SYNC\000'`

// findFormat is the per-entry find -printf format (SPEC §4.4): type, size,
// mtime (fractional epoch seconds) and octal mode, then path and link
// target, NUL-delimited.
const findFormat = `'%y\t%s\t%T@\t%m\0%p\0%l\0'`

// listScript lists name under base (or base's contents when name is "").
// A missing base or entry is 'N'; a base that exists but is not a folder
// is an error.
func listScript(base RemotePath, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "p=%s\n", base.Shell())
	b.WriteString(`if [ -d "$p" ] && [ ! -L "$p" ]; then cd "$p" || exit 1` + "\n")
	find := `find . -mindepth 1 \( -type f -o -type d -o -type l \) -printf ` + findFormat
	if name == "" {
		b.WriteString(`printf 'BRUNY-SYNC\000D\000'` + "\n")
	} else {
		n := dotq(name)
		fmt.Fprintf(&b, "if [ -d %s ] && [ ! -L %s ]; then printf 'BRUNY-SYNC\\000D\\000'\n", n, n)
		fmt.Fprintf(&b, "elif [ -e %s ] || [ -L %s ]; then printf 'BRUNY-SYNC\\000F\\000'\n", n, n)
		b.WriteString("else printf 'BRUNY-SYNC\\000N\\000'; exit 0; fi\n")
		find = fmt.Sprintf(`find %s \( -type f -o -type d -o -type l \) -printf `, n) + findFormat
	}
	b.WriteString("exec " + find + "\n")
	b.WriteString(`elif [ -e "$p" ] || [ -L "$p" ]; then echo "$p is not a folder" >&2; exit 1` + "\n")
	b.WriteString(`else printf 'BRUNY-SYNC\000N\000'; fi` + "\n")
	return b.String()
}

// errNoMagic is returned when the machine's output lacks the sync header.
var errNoMagic = errors.New("the machine did not answer as expected (is it a Linux machine with GNU find, tar and coreutils?)")

// afterMagic returns what follows the first magic header in b.
func afterMagic(b []byte) ([]byte, error) {
	i := bytes.Index(b, []byte(magic))
	if i < 0 {
		return nil, errNoMagic
	}
	return b[i+len(magic):], nil
}

// ParseListing parses listScript's output. Every entry must be name or
// under name/ (any entry in contents mode). Names are checked only for
// structure here; Windows rules are applied where names are written.
func ParseListing(out []byte, name string) (*Listing, error) {
	b, err := afterMagic(out)
	if err != nil {
		return nil, err
	}
	if len(b) < 2 || b[1] != 0 {
		return nil, errors.New("the machine's file listing is cut short")
	}
	l := &Listing{Root: b[0], Parts: map[string]int64{}}
	switch l.Root {
	case 'D', 'F', 'N':
	default:
		return nil, fmt.Errorf("the machine's file listing has an unknown type %q", b[0])
	}
	b = b[2:]
	seen := map[string]Kind{}
	for len(b) > 0 {
		var f [3][]byte
		for i := range f {
			j := bytes.IndexByte(b, 0)
			if j < 0 {
				return nil, errors.New("the machine's file listing is cut short")
			}
			f[i], b = b[:j], b[j+1:]
		}
		e, err := parseRecord(f[0], f[1], f[2])
		if err != nil {
			return nil, err
		}
		if name != "" && e.Rel != name && !strings.HasPrefix(e.Rel, name+"/") {
			return nil, fmt.Errorf("the machine listed %q, which is outside %q", e.Rel, name)
		}
		if _, ok := seen[e.Rel]; ok {
			return nil, fmt.Errorf("the machine listed %q twice", e.Rel)
		}
		seen[e.Rel] = e.Kind
		if e.Kind == KindFile && strings.HasSuffix(e.Rel, partSuffix) {
			l.Parts[e.Rel] = e.Size
			continue
		}
		l.Entries = append(l.Entries, e)
	}
	if l.Root == 'N' && len(seen) > 0 {
		return nil, errors.New("the machine listed files for a missing path")
	}
	if l.Root != 'N' && name != "" {
		kind, ok := seen[name]
		if !ok || (l.Root == 'D') != (kind == KindDir) {
			return nil, fmt.Errorf("the machine's listing is inconsistent for %q", name)
		}
	}
	if l.Root == 'F' && (name == "" || len(seen) != 1) {
		return nil, errors.New("the machine sent an inconsistent single-file listing")
	}
	for rel := range seen {
		if parent := path.Dir(rel); parent != "." && seen[parent] != KindDir {
			return nil, fmt.Errorf("the machine listed %q without its parent directory", rel)
		}
	}
	return l, nil
}

func parseRecord(meta, p, target []byte) (Entry, error) {
	var e Entry
	fields := strings.Split(string(meta), "\t")
	if len(fields) != 4 || len(fields[0]) != 1 {
		return e, fmt.Errorf("the machine's file listing has a bad record %q", meta)
	}
	e.Kind = Kind(fields[0][0])
	switch e.Kind {
	case KindFile, KindDir, KindLink:
	default:
		return e, fmt.Errorf("the machine's file listing has an unknown type %q", fields[0])
	}
	size, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || size < 0 {
		return e, fmt.Errorf("the machine's file listing has a bad size %q", fields[1])
	}
	e.Size = size
	if e.MTime, err = parseEpoch(fields[2]); err != nil {
		return e, err
	}
	mode, err := strconv.ParseUint(fields[3], 8, 32)
	if err != nil || mode > 07777 {
		return e, fmt.Errorf("the machine's file listing has a bad mode %q", fields[3])
	}
	e.Mode = uint32(mode)
	rel, ok := strings.CutPrefix(string(p), "./")
	if !ok {
		return e, fmt.Errorf("the machine's file listing has a bad path %q", p)
	}
	if why := structuralRel(rel); why != "" || path.Clean(rel) != rel {
		return e, fmt.Errorf("the machine listed a bad path %q", p)
	}
	e.Rel = rel
	if e.Kind == KindLink {
		e.Target = string(target)
		if e.Target == "" {
			return e, fmt.Errorf("the machine listed a symbolic link %q with no target", rel)
		}
	}
	return e, nil
}

// parseEpoch parses find's %T@ ("1733300000.1234567890").
func parseEpoch(s string) (time.Time, error) {
	bad := fmt.Errorf("the machine's file listing has a bad time %q", s)
	neg := strings.HasPrefix(s, "-")
	whole, frac, _ := strings.Cut(strings.TrimPrefix(s, "-"), ".")
	for _, digits := range []string{whole, frac} {
		if strings.Trim(digits, "0123456789") != "" {
			return time.Time{}, bad
		}
	}
	sec, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || whole == "" {
		return time.Time{}, bad
	}
	var nsec int64
	if frac != "" {
		if len(frac) > 9 {
			frac = frac[:9]
		}
		frac += strings.Repeat("0", 9-len(frac))
		if nsec, err = strconv.ParseInt(frac, 10, 64); err != nil {
			return time.Time{}, bad
		}
	}
	if neg {
		sec, nsec = -sec, -nsec
	}
	return time.Unix(sec, nsec), nil
}
