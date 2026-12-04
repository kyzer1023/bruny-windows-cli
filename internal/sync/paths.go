// Package sync implements "bruny push" and "bruny pull" (SPEC §4.4, §6.4):
// a diff-based copy between a local folder and a machine, carried over the
// exec WebSocket with the machine's POSIX tools (GNU find, tar, gzip, dd and
// coreutils).
//
// Paths. Inside this package every relative path ("rel") is a slash path
// with no leading slash, no empty, "." or ".." component, relative to a
// transfer base. Local paths are converted at the boundary with
// filepath.FromSlash; remote paths are never touched by filepath. A
// transfer copies the entry NAME (and everything under it) from one base
// to the other, or, in contents mode (a trailing slash), everything under
// one base into the other.
package sync

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// RemotePath is a path on the machine. A relative path starts at the home
// folder; "~" and "~/x" mean the home folder and "x".
type RemotePath struct {
	Abs bool
	// Rel is the cleaned path without a leading slash; "" is the home
	// folder (or "/" when Abs).
	Rel string
}

// String is the path as people write it.
func (r RemotePath) String() string {
	switch {
	case r.Abs:
		return "/" + r.Rel
	case r.Rel == "":
		return "~"
	}
	return "~/" + r.Rel
}

// Shell is the path as POSIX shell code, quoted so that no character in it
// is interpreted.
func (r RemotePath) Shell() string {
	switch {
	case r.Abs:
		return shq("/" + r.Rel)
	case r.Rel == "":
		return `"$HOME"`
	}
	return `"$HOME"/` + shq(r.Rel)
}

// Join appends a relative slash path.
func (r RemotePath) Join(rel string) RemotePath {
	if rel == "" {
		return r
	}
	if r.Rel == "" {
		return RemotePath{Abs: r.Abs, Rel: rel}
	}
	return RemotePath{Abs: r.Abs, Rel: r.Rel + "/" + rel}
}

// ParseRemote parses a path on the machine. contents is true when it names
// a folder's contents rather than the folder (a trailing slash, the home
// folder, "/", or a last element of "." or "..").
func ParseRemote(s string) (p RemotePath, contents bool, err error) {
	if strings.IndexByte(s, 0) >= 0 {
		return p, false, errors.New("a path on the machine cannot contain a NUL character")
	}
	contents = strings.HasSuffix(s, "/")
	switch {
	case s == "~" || s == "":
		return RemotePath{}, true, nil
	case strings.HasPrefix(s, "~/"):
		s = strings.TrimLeft(s[2:], "/")
	}
	if strings.HasPrefix(s, "/") {
		p.Abs = true
		s = strings.TrimLeft(s, "/")
	}
	last := path.Base(s)
	p.Rel = path.Clean(s)
	if p.Abs {
		p.Rel = strings.TrimPrefix(path.Clean("/"+s), "/")
	}
	if p.Rel == "." {
		p.Rel = ""
	}
	if p.Rel == "" || last == "." || last == ".." {
		contents = true
	}
	return p, contents, nil
}

// Split turns a path into the base folder and the entry copied from or
// into it. In contents mode the base is the path itself and name is "".
func (r RemotePath) Split(contents bool) (base RemotePath, name string) {
	if contents || r.Rel == "" || path.Base(r.Rel) == ".." {
		return r, ""
	}
	dir, name := path.Split(r.Rel)
	return RemotePath{Abs: r.Abs, Rel: strings.TrimSuffix(dir, "/")}, name
}

// SplitLocal turns a local path into an absolute base folder and the entry
// copied from it ("" in contents mode: a trailing \ or /, ".", "..", or a
// volume root). Drive-absolute, drive-relative ("C:x"), UNC and \\?\ paths
// are accepted.
func SplitLocal(s string) (base, name string, err error) {
	if s == "" {
		return "", "", errors.New("give a path")
	}
	if strings.IndexByte(s, 0) >= 0 {
		return "", "", errors.New("a path cannot contain a NUL character")
	}
	contents := strings.HasSuffix(s, "/") || strings.HasSuffix(s, string(filepath.Separator))
	if b := filepath.Base(s); b == "." || b == ".." {
		contents = true
	}
	abs, err := filepath.Abs(s)
	if err != nil {
		return "", "", err
	}
	if contents || filepath.Dir(abs) == abs {
		return abs, "", nil
	}
	return filepath.Dir(abs), filepath.Base(abs), nil
}

// localPath joins a relative slash path to a local base.
func localPath(base, rel string) string {
	if rel == "" {
		return base
	}
	return filepath.Join(base, filepath.FromSlash(rel))
}

// shq quotes s for a POSIX shell: single quotes, each embedded quote
// closed, escaped and reopened. Nothing inside is interpreted.
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// dotq quotes a relative path as ./REL, so that a name starting with "-"
// is never read as an option.
func dotq(rel string) string { return shq("./" + rel) }

// structuralRel reports why rel is not a clean relative slash path, or "".
// It is the check applied to names the machine lists, which may be any
// bytes a Linux file name allows.
func structuralRel(rel string) string {
	switch {
	case rel == "":
		return "is empty"
	case strings.IndexByte(rel, 0) >= 0:
		return "contains a NUL character"
	case strings.HasPrefix(rel, "/"):
		return "is absolute"
	}
	for _, c := range strings.Split(rel, "/") {
		switch c {
		case "":
			return "has an empty path element"
		case ".", "..":
			return "has a \".\" or \"..\" element"
		}
	}
	return ""
}

// validRel checks a name received from the machine before it is written
// locally: a clean relative slash path that cannot climb out of the base.
// With win, it must also be a usable Windows name: no "\" (another
// separator), no ":" (drive letters and NTFS alternate data streams), and
// every element passes winNameProblem.
func validRel(rel string, win bool) error {
	if why := structuralRel(rel); why != "" {
		return fmt.Errorf("%q %s", rel, why)
	}
	if !win {
		return nil
	}
	if strings.ContainsAny(rel, `\:`) {
		return fmt.Errorf("%q contains \"\\\" or \":\"", rel)
	}
	for _, c := range strings.Split(rel, "/") {
		if why := winNameProblem(c); why != "" {
			return fmt.Errorf("%q %s", rel, why)
		}
	}
	return nil
}

var reservedNames = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true}
	for _, p := range []string{"COM", "LPT"} {
		for _, d := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"} {
			m[p+d] = true
		}
	}
	return m
}()

// winNameProblem says why name (one path element) cannot be a file name
// on Windows, or returns "".
func winNameProblem(name string) string {
	if !utf8.ValidString(name) {
		return "is not valid UTF-8"
	}
	for _, r := range name {
		if r < 0x20 {
			return "contains a control character"
		}
		if strings.ContainsRune(`<>:"|?*\`, r) {
			return fmt.Sprintf("contains %q", r)
		}
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return "ends with a dot or a space"
	}
	stem, _, _ := strings.Cut(name, ".")
	if reservedNames[strings.ToUpper(strings.TrimRight(stem, " "))] {
		return "is a reserved device name"
	}
	if len(utf16.Encode([]rune(name))) > 255 {
		return "is longer than 255 characters"
	}
	return ""
}

// foldKey maps s to a case-insensitive key with simple Unicode case
// folding: each rune becomes the smallest rune of its folding orbit.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 {
			b.WriteByte(s[0]) // keep invalid bytes as they are
			s = s[1:]
			continue
		}
		s = s[n:]
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		b.WriteRune(m)
	}
	return b.String()
}
