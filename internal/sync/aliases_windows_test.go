package sync

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
	"golang.org/x/sys/windows"
)

func TestPullWindowsShortNames(t *testing.T) {
	const protectedFile = "Sample data.txt"
	const protectedDir = "Sample folder"
	const shortFile = "SAMPLE~1.TXT"
	const shortDir = "SAMPLE~1"
	base := t.TempDir()
	tests := []struct {
		name, want string
		entries    []Entry
		exclude    []string
		sensitive  bool
	}{
		{
			name:    "named file matches excluded long name",
			entries: []Entry{{Rel: strings.ToLower(shortFile), Kind: KindFile}},
			exclude: []string{protectedFile},
			want:    protectedFile,
		},
		{
			name:    "nested entry names an excluded directory by its short name",
			entries: []Entry{{Rel: shortDir, Kind: KindDir}, {Rel: shortDir + "/item", Kind: KindFile}},
			exclude: []string{protectedDir},
			want:    protectedDir,
		},
		{
			name:    "exact short spelling in case-sensitive directory",
			entries: []Entry{{Rel: shortFile, Kind: KindFile}}, sensitive: true,
			want: protectedFile,
		},
		{
			name:    "distinct spelling in case-sensitive directory",
			entries: []Entry{{Rel: strings.ToLower(shortFile), Kind: KindFile}}, sensitive: true,
		},
		{
			name:    "ordinary case-only match",
			entries: []Entry{{Rel: strings.ToLower(protectedFile), Kind: KindFile}},
		},
		{
			name:    "excluded incoming spelling",
			entries: []Entry{{Rel: shortFile, Kind: KindFile}},
			exclude: []string{shortFile},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := newMatcher(tc.exclude, tc.entries[0].Rel, true, true)
			if err != nil {
				t.Fatal(err)
			}
			_, err = scanPullAliases(base, &Listing{Entries: tc.entries}, m, func(dir string) (pullDiskDirectory, error) {
				if dir != base {
					t.Fatalf("unexpected enumeration of %q", dir)
				}
				return pullDiskDirectory{sensitive: tc.sensitive, names: []pullDiskName{
					{long: protectedFile, short: shortFile},
					{long: protectedDir, short: shortDir, directory: true},
				}}, nil
			}, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected short-name error naming %q, got %v", tc.want, err)
			}
		})
	}
}

func TestPullWindowsShortNamesScopedToOrdinaryFolders(t *testing.T) {
	base := t.TempDir()
	listing := &Listing{Entries: []Entry{
		{Rel: "parent", Kind: KindDir},
		{Rel: "parent/SAMPLE~1.TXT", Kind: KindFile},
		{Rel: "junction", Kind: KindDir},
		{Rel: "junction/child", Kind: KindFile},
		{Rel: "new", Kind: KindDir},
		{Rel: "new/child", Kind: KindFile},
	}}
	read := func(dir string) (pullDiskDirectory, error) {
		switch dir {
		case base:
			return pullDiskDirectory{names: []pullDiskName{
				{long: "Parent", directory: true},
				{long: "junction"},
				{long: "unrelated", directory: true},
			}}, nil
		case filepath.Join(base, "Parent"):
			return pullDiskDirectory{names: []pullDiskName{{long: "Sample data.txt", short: "SAMPLE~1.TXT"}}}, nil
		default:
			t.Fatalf("unexpected enumeration of %q", dir)
			return pullDiskDirectory{}, nil
		}
	}
	if _, err := scanPullAliases(base, listing, nil, read, nil); err == nil || !strings.Contains(err.Error(), "Parent/Sample data.txt") {
		t.Fatalf("expected nested short-name error, got %v", err)
	}
	m, err := newMatcher([]string{"parent/SAMPLE~1.TXT"}, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scanPullAliases(base, listing, m, read, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPullWindowsGeneratedShortNames(t *testing.T) {
	base := filepath.Join(t.TempDir(), "not yet created")
	listing := &Listing{Entries: []Entry{
		{Rel: "review", Kind: KindDir},
		{Rel: "review/Sample document.txt", Kind: KindFile},
		{Rel: "review/SAMPLE~1.TXT", Kind: KindFile},
		{Rel: "readme.txt", Kind: KindFile},
	}}
	mayGenerate := func() bool { return true }
	if err := checkPlannedPullAliases(base, listing, new(Listing), nil, readPullDiskNames, mayGenerate); err == nil || !strings.Contains(err.Error(), "may assign a conflicting short name") {
		t.Fatalf("expected potential short-name conflict in a future directory, got %v", err)
	}
	m, err := newMatcher([]string{"SAMPLE~1.TXT"}, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPlannedPullAliases(base, listing, new(Listing), m, readPullDiskNames, mayGenerate); err != nil {
		t.Fatalf("excluded potential alias should leave the other entries valid: %v", err)
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatalf("preflight must leave the destination absent, stat error %v", err)
	}

	stage := &Listing{Entries: []Entry{{Rel: "BRUNY-~1.BRU", Kind: KindFile}}}
	if err := checkPlannedPullAliases(base, stage, new(Listing), nil, readPullDiskNames, mayGenerate); err == nil || !strings.Contains(err.Error(), "staging file") {
		t.Fatalf("expected potential staging short-name conflict, got %v", err)
	}
}

func TestPullWindowsGeneratedShortNamesWithDirectoryRepairs(t *testing.T) {
	base := t.TempDir()
	const parent = "parent"
	const long = parent + "/Quarterly reports.txt"
	const literal = parent + "/QUARTE~1.TXT"
	remote := &Listing{Entries: []Entry{
		{Rel: parent, Kind: KindDir},
		{Rel: long, Kind: KindDir, MTime: time.Unix(1740000000, 0)},
		{Rel: literal, Kind: KindFile},
	}}
	for _, tc := range []struct {
		name string
		kind Kind
	}{
		{name: "metadata repair", kind: KindDir},
		{name: "file replaced by directory", kind: KindFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := &Listing{Entries: []Entry{{Rel: parent, Kind: KindDir}, {Rel: long, Kind: tc.kind}}}
			var reads []string
			read := func(dir string) (pullDiskDirectory, error) {
				reads = append(reads, dir)
				switch dir {
				case base:
					return pullDiskDirectory{names: []pullDiskName{{long: "Parent", directory: true}}}, nil
				case filepath.Join(base, "Parent"):
					return pullDiskDirectory{names: []pullDiskName{{long: filepath.Base(long), directory: tc.kind == KindDir}}}, nil
				default:
					t.Fatalf("unexpected enumeration of %q", dir)
					return pullDiskDirectory{}, nil
				}
			}
			err := checkPlannedPullAliases(base, remote, local, nil, read, func() bool { return true })
			if tc.kind == KindDir && err != nil {
				t.Fatal(err)
			}
			if tc.kind == KindFile && (err == nil || !strings.Contains(err.Error(), "may assign a conflicting short name")) {
				t.Fatalf("expected a generated alias conflict, got %v", err)
			}
			if len(reads) != 2 {
				t.Fatalf("expected one scan of each existing parent, read %q", reads)
			}
		})
	}
}

func TestPullWindowsShortNamesAllowUnambiguousSiblings(t *testing.T) {
	const longName = "Sample document.txt"
	const shortName = "SAMPLE~1.TXT"
	base := t.TempDir()
	tests := []struct {
		name, literal string
		stable        bool
		generation    bool
		caseSensitive bool
	}{
		{name: "different extension", literal: "SAMPLE~1.BIN", generation: true},
		{name: "existing literal keeps its name", literal: shortName, stable: true, generation: true},
		{name: "generation disabled", literal: shortName},
		{name: "case-sensitive spelling differs", literal: "sample~1.txt", generation: true, caseSensitive: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			listing := &Listing{Entries: []Entry{{Rel: longName, Kind: KindFile, Size: 1}, {Rel: tc.literal, Kind: KindFile, Size: 1}}}
			local := &Listing{Entries: []Entry{{Rel: longName, Kind: KindFile}}}
			names := []pullDiskName{{long: longName, short: "SAMPLE~2.TXT"}}
			if tc.stable {
				local.Entries = append(local.Entries, Entry{Rel: tc.literal, Kind: KindFile})
				names = append(names, pullDiskName{long: tc.literal})
			}
			read := func(string) (pullDiskDirectory, error) {
				return pullDiskDirectory{sensitive: tc.caseSensitive, names: names}, nil
			}
			if err := checkPlannedPullAliases(base, listing, local, nil, read, func() bool { return tc.generation }); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func checkPlannedPullAliases(base string, remote, local *Listing, m *matcher, read func(string) (pullDiskDirectory, error), mayGenerate func() bool) error {
	aliases, err := scanPullAliases(base, remote, m, read, mayGenerate)
	if err != nil {
		return err
	}
	p, err := makePlan(remote, local, m, foldKey, time.Second, false, false)
	if err != nil {
		return err
	}
	return aliases.checkPlan(p)
}

func TestPullWindowsNativeShortNameEnumeration(t *testing.T) {
	base := t.TempDir()
	const long = "Sample document.txt"
	writeLocalFixture(t, base, long, "document")
	writeLocalFixture(t, base, "plain.txt", "second document")
	disk, err := readPullDiskNames(base)
	if err != nil {
		t.Fatal(err)
	}
	if disk.release != nil {
		defer disk.release()
	}
	found := make(map[string]bool)
	for _, name := range disk.names {
		found[name.long] = true
	}
	if len(disk.names) != 2 || !found[long] || !found["plain.txt"] {
		t.Fatalf("incorrect native enumeration: %+v", disk.names)
	}

	// Some volumes disable generation for new entries. A pre-existing
	// alias still matters. Check the system's known folder read-only.
	t.Run("real alternate name", func(t *testing.T) {
		full := filepath.Join(base, long)
		short := nativeShortBase(t, full)
		if strings.EqualFold(short, long) {
			full = os.Getenv("ProgramFiles")
			if full == "" {
				t.Skip("no generated short name or Program Files folder")
			}
			short = nativeShortBase(t, full)
		}
		base, long := filepath.Dir(full), filepath.Base(full)
		if strings.EqualFold(short, long) {
			t.Skip("neither the fixture nor Program Files has an alternate name")
		}
		excludes, err := newMatcher([]string{long}, short, true, true)
		if err != nil {
			t.Fatal(err)
		}
		_, err = readPullAliases(base, base, &Listing{Entries: []Entry{{Rel: short, Kind: KindFile}}}, excludes)
		if err == nil || !strings.Contains(err.Error(), long) {
			t.Fatalf("expected real alias %q to be rejected for %q, got %v", short, long, err)
		}
	})
}

func TestPullWindowsShortNameRunPreflight(t *testing.T) {
	base := t.TempDir()
	const longName = "Folder notes.txt"
	const content = "original"
	writeLocalFixture(t, base, longName, content)
	short := nativeShortBase(t, filepath.Join(base, longName))
	if strings.EqualFold(short, longName) {
		t.Skip("the temporary volume does not generate short names")
	}

	const token = "pull-short-name-test"
	server := fakebruny.New(token)
	defer server.Close()
	vm := server.AddVM("pull-short-name", "default-4g")
	dialer := &wsproto.Dialer{BaseURL: server.URL, APIKey: token, HTTP: server.Client()}
	remoteListing := fmt.Sprintf("%sF\x00f\t3\t0\t644\x00./%s\x00\x00", magic, short)
	server.WS.Exec = func(string, []byte) fakebruny.ExecResult {
		return fakebruny.ExecResult{Stdout: []byte(remoteListing)}
	}

	var out bytes.Buffer
	opts := Options{Exclude: []string{longName}, Delete: true, DryRun: true, Out: &out}
	err := Run(t.Context(), dialer, vm, false, short, base, opts)
	if err == nil || !strings.Contains(err.Error(), longName) {
		t.Fatalf("named pull accepted Windows alias %q for %q: %v", short, longName, err)
	}
	if out.Len() != 0 {
		t.Fatalf("pull reported a plan before rejecting the short name: %q", &out)
	}
	if got, err := os.ReadFile(filepath.Join(base, longName)); err != nil || string(got) != content {
		t.Fatalf("existing entry changed: %q, %v", got, err)
	}
}

func TestPullWindowsShortNameRunChecksPlannedChanges(t *testing.T) {
	const unchanged = "Quarterly report.txt"
	const literal = "OTHER~1.TXT"
	stamp := time.Unix(1740000000, 0)
	for _, tc := range []struct {
		name    string
		changed bool
		dryRun  bool
	}{
		{name: "unchanged report"},
		{name: "report replacement", changed: true},
		{name: "report replacement dry run", changed: true, dryRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			writeLocalFixture(t, base, unchanged, "old")
			if err := os.Chtimes(filepath.Join(base, unchanged), stamp, stamp); err != nil {
				t.Fatal(err)
			}
			size := 3
			if tc.changed {
				if !mayCreateShortNames(base) {
					t.Skip("the temporary volume has short-name generation disabled")
				}
				size = 4
			}
			dialer, vm := destinationTestMachine(t, func(script string, input []byte) fakebruny.ExecResult {
				if strings.Contains(script, "exec find") {
					listing := fmt.Sprintf("%sD\x00f\t%d\t%d\t644\x00./%s\x00\x00f\t3\t%d\t644\x00./%s\x00\x00",
						magic, size, stamp.Unix(), unchanged, stamp.Unix(), literal)
					return fakebruny.ExecResult{Stdout: []byte(listing)}
				}
				if tc.changed || string(input) != "./"+literal+"\x00" {
					return fakebruny.ExecResult{Exit: 1}
				}
				item := pullTarItem{header: tar.Header{Name: "./" + literal, Typeflag: tar.TypeReg, Size: 3}, data: "new"}
				return fakebruny.ExecResult{Stdout: pullFixtureGzip(pullTarBytes(item))}
			})
			var out bytes.Buffer
			err := Run(t.Context(), dialer, vm, false, "~/source/", base, Options{DryRun: tc.dryRun, Out: &out})
			if tc.changed {
				if err == nil || !strings.Contains(err.Error(), "may assign a conflicting short name") {
					t.Fatalf("expected a generated alias conflict, got %v", err)
				}
				if out.Len() != 0 {
					t.Fatalf("pull reported a plan before rejecting the short name: %q", &out)
				}
				if _, err := os.Lstat(filepath.Join(base, literal)); !os.IsNotExist(err) {
					t.Fatalf("literal should be absent, stat error %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				pullTestFile(t, base, literal, "new")
			}
			pullTestFile(t, base, unchanged, "old")
		})
	}
}

func nativeShortBase(t *testing.T, full string) string {
	t.Helper()
	p, err := localMetadataPath(full)
	if err != nil {
		t.Fatal(err)
	}
	var result [windows.MAX_PATH + 1]uint16
	n, err := windows.GetShortPathName(p, &result[0], uint32(len(result)))
	if err != nil || n >= uint32(len(result)) {
		t.Skipf("cannot read a native short path for %q: %v", full, err)
	}
	return filepath.Base(windows.UTF16ToString(result[:n]))
}
