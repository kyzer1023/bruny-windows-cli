package sync

import (
	"path"
	"strings"
	"testing"
	"time"
)

func FuzzValidRel(f *testing.F) {
	for _, name := range []string{"good/file", "../x", "x//y", "a:b", `nested\file`, "NUL.txt", "LPT¹.dat", "a\x00b", "a\xff"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if validRel(name, true) != nil {
			return
		}
		if name == "" || path.IsAbs(name) || path.Clean(name) != name || strings.ContainsAny(name, `:\`) {
			t.Fatalf("accepted unsafe relative path %q", name)
		}
		for part := range strings.SplitSeq(name, "/") {
			if part == "." || part == ".." || winNameProblem(part) != "" {
				t.Fatalf("accepted unsafe component in %q", name)
			}
		}
	})
}

func FuzzParseListing(f *testing.F) {
	f.Add([]byte(magic + "D\x00f\t10\t1.5\t644\x00./file\x00\x00"))
	f.Add([]byte("bad"))
	f.Add([]byte(magic + "N\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParseListing(data, "")
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, e := range l.Entries {
			if seen[e.Rel] || structuralRel(e.Rel) != "" || e.Size < 0 {
				t.Fatalf("invalid entry %#v", e)
			}
			seen[e.Rel] = true
		}
	})
}

func TestPullNameValidation(t *testing.T) {
	invalid := []string{"CON.txt", "a:b", "kid/AUX", "trail. ", "LPT².log", "COM³", "b\xff", "bad\x1f", "back\\slash"}
	l := new(Listing)
	for _, n := range invalid {
		l.Entries = append(l.Entries, Entry{Rel: n})
	}
	err := validatePullNames(l, nil, "")
	if err == nil || strings.Count(err.Error(), "\n") != len(invalid) || !strings.Contains(err.Error(), "--exclude") {
		t.Fatalf("validation = %v", err)
	}
}

func TestPlanWindowsCollisions(t *testing.T) {
	src := &Listing{Entries: []Entry{{Rel: "Readme", Kind: KindFile}, {Rel: "README", Kind: KindFile}}}
	_, err := makePlan(src, new(Listing), nil, foldKey, time.Second, false, false)
	if err == nil || !strings.Contains(err.Error(), "Readme") || !strings.Contains(err.Error(), "README") {
		t.Fatal(err)
	}
	p, err := makePlan(src, new(Listing), nil, func(s string) string { return s }, time.Second, false, false)
	if err != nil || len(p.copy) != 2 {
		t.Fatalf("case sensitive directory: %v %v", p, err)
	}
}

func TestPlanPreservesExcludedAncestors(t *testing.T) {
	dst := &Listing{Entries: []Entry{{Rel: "old", Kind: KindDir}, {Rel: "old/drop", Kind: KindFile}}, Excluded: []string{"old/keep"}}
	p, err := makePlan(new(Listing), dst, nil, foldKey, time.Second, false, true)
	if err != nil || len(p.after) != 1 || p.after[0].Rel != "old/drop" {
		t.Fatalf("delete = %v, %v", p.after, err)
	}
}

func TestTimestampGranularity(t *testing.T) {
	a := Entry{Kind: KindFile, MTime: time.Unix(4, 800000000)}
	b := a
	b.MTime = time.Unix(5, 900000000)
	if sameEntry(a, b, time.Second) || !sameEntry(a, b, 2*time.Second) {
		t.Fatal("unexpected mtime comparison")
	}
}

func TestExcludeComponentsAndPaths(t *testing.T) {
	m, err := newMatcher([]string{"*.tmp", "src/GENERATED"}, "proj", true, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"proj/sub/F.TMP": true, "proj/src/generated/x": true, "proj/other/src/generated": false, "proj/real.txt": false} {
		if m.excluded(name) != want {
			t.Errorf("%q exclusion = %t", name, !want)
		}
	}
}
