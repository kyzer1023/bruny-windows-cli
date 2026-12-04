package sync

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/wsproto"
)

type pullTarItem struct {
	header tar.Header
	data   string
}

func pullTarBytes(items ...pullTarItem) []byte {
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, item := range items {
		if err := tw.WriteHeader(&item.header); err != nil {
			panic(err)
		}
		if _, err := io.WriteString(tw, item.data); err != nil {
			panic(err)
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func pullFixtureGzip(data []byte) []byte {
	var out bytes.Buffer
	out.WriteString("login banner\n" + magic)
	gz := gzip.NewWriter(&out)
	_, _ = gz.Write(data)
	_ = gz.Close()
	return out.Bytes()
}

func pullFixtureDigest(out io.Writer, content string) error {
	_, err := fmt.Fprintf(out, "%s%x *-\n", magic, sha256.Sum256([]byte(content)))
	return err
}

func pullTestFile(t *testing.T, root, name, want string) {
	t.Helper()
	got, err := os.ReadFile(localPath(root, name))
	if err != nil || string(got) != want {
		t.Fatalf("%s: got %q, %v; want %q", name, got, err, want)
	}
}

func TestPullArchiveReplayAndMalformedStreams(t *testing.T) {
	one := Entry{Rel: "one", Kind: KindFile, Mode: 0644, Size: 3, MTime: time.Unix(1728000001, 123400)}
	file := pullTarItem{header: tar.Header{Name: "./one", Typeflag: tar.TypeReg, Size: 3}, data: "new"}
	good := pullFixtureGzip(pullTarBytes(file))
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-8] ^= 1
	for _, test := range []struct {
		name string
		data []byte
		want string
	}{
		{"retry after full archive", good, ""},
		{"gzip checksum", corrupt, "checksum"},
		{"unrequested file", pullFixtureGzip(pullTarBytes(file, pullTarItem{header: tar.Header{Name: "other", Typeflag: tar.TypeReg}})), "was not asked for"},
		{"duplicate file", pullFixtureGzip(pullTarBytes(file, file)), "twice"},
		{"hard link", pullFixtureGzip(pullTarBytes(pullTarItem{header: tar.Header{Name: "one", Typeflag: tar.TypeLink, Linkname: "../outside"}})), "unexpected archive metadata"},
		{"missing entry", pullFixtureGzip(pullTarBytes()), "did not send"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(localPath(dir, "one"), []byte("old"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(localPath(dir, "one"+partSuffix), []byte("unrelated"), 0644); err != nil {
				t.Fatal(err)
			}
			calls := 0
			s := &session{local: dir, opts: Options{BigThreshold: 50}, run: func(_ context.Context, script string, in io.Reader, out io.Writer) error {
				calls++
				names, err := io.ReadAll(in)
				if err != nil || string(names) != "./one\x00" || !strings.Contains(script, "--hard-dereference") {
					return errors.New("unexpected archive request")
				}
				if _, err = out.Write(test.data); err != nil {
					return err
				}
				if test.want == "" && calls == 1 {
					return &wsproto.CloseError{Code: wsproto.CodeMachineMoved}
				}
				return nil
			}}
			err := s.pull(context.Background(), []Entry{one}, nil)
			if test.want == "" {
				if err != nil || calls != 2 {
					t.Fatalf("pull after %d requests: %v", calls, err)
				}
				pullTestFile(t, dir, "one", "new")
				info, err := os.Stat(localPath(dir, "one"))
				if err != nil || !info.ModTime().Equal(one.MTime) {
					t.Fatalf("file mtime not preserved: %v, %v", info, err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("pull error = %v, want %q", err, test.want)
				}
				pullTestFile(t, dir, "one", "old")
			}
			pullTestFile(t, dir, "one"+partSuffix, "unrelated")
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 2 {
				t.Fatalf("unexpected files after archive: %v, %v", files, err)
			}
		})
	}
}

func TestPullBigResumesVerifiedRanges(t *testing.T) {
	dir := t.TempDir()
	e := Entry{Rel: "big", Kind: KindFile, Mode: 0644, Size: 8, MTime: time.Now()}
	part := e.Rel + partSuffix
	if err := os.WriteFile(localPath(dir, part), []byte("ab"), 0600); err != nil {
		t.Fatal(err)
	}
	fail := true
	moved := false
	s := &session{local: dir, opts: Options{BigThreshold: 3, ChunkSize: 3}}
	s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
		switch {
		case strings.Contains(script, "head -c 2 --"):
			return pullFixtureDigest(out, "ab")
		case strings.Contains(script, "head -c 5 --"):
			return pullFixtureDigest(out, "abcde")
		case strings.Contains(script, "exec sha256sum"):
			return pullFixtureDigest(out, "abcdefgh")
		case strings.Contains(script, "tail -c +3 ") && fail:
			_, err := out.Write(pullFixtureGzip([]byte("cde")))
			if err != nil {
				return err
			}
			if !moved {
				moved = true
				return &wsproto.CloseError{Code: wsproto.CodeMachineMoved}
			}
			return nil
		case strings.Contains(script, "tail -c +6 "):
			data := pullFixtureGzip([]byte("fgh"))
			if fail {
				data[len(data)-8] ^= 1
			}
			_, err := out.Write(data)
			return err
		default:
			return errors.New("wrong offset: " + script)
		}
	}
	err := s.pull(context.Background(), []Entry{e}, map[string]int64{part: 2})
	if err == nil || !strings.Contains(err.Error(), "checksum") || !moved {
		t.Fatalf("bad chunk and reconnect: %v, moved = %v", err, moved)
	}
	pullTestFile(t, dir, part, "abcde")
	fail = false
	if err := s.pull(context.Background(), []Entry{e}, map[string]int64{part: 5}); err != nil {
		t.Fatal(err)
	}
	pullTestFile(t, dir, "big", "abcdefgh")
	if _, err := os.Lstat(localPath(dir, part)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("part still exists: %v", err)
	}
}

func TestPullBigRejectsHardLinkedPart(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(localPath(outside, "original"), []byte("ab"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(localPath(outside, "original"), localPath(dir, "big"+partSuffix)); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	s := &session{local: dir, opts: Options{BigThreshold: 3, ChunkSize: 3}}
	err := s.pull(context.Background(), []Entry{{Rel: "big", Kind: KindFile, Size: 8}}, map[string]int64{"big" + partSuffix: 2})
	if err == nil || !strings.Contains(err.Error(), "unsafe staging file") {
		t.Fatalf("hard-linked stage: %v", err)
	}
	pullTestFile(t, outside, "original", "ab")
}

func TestPullBigLeavesCollidingNameUntouched(t *testing.T) {
	for _, name := range []string{"big", strings.Repeat("x", 250)} {
		dir := t.TempDir()
		e := Entry{Rel: name, Kind: KindFile, Mode: 0644, Size: 4, MTime: time.Now()}
		var parts map[string]int64
		if name == "big" {
			if err := os.Mkdir(localPath(dir, name+partSuffix), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(localPath(dir, name+partSuffix+"/existing"), []byte("keep"), 0644); err != nil {
				t.Fatal(err)
			}
			parts = map[string]int64{name + partSuffix: 4}
		}
		s := &session{local: dir, opts: Options{BigThreshold: 3, ChunkSize: 4}}
		s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
			if strings.Contains(script, "exec sha256sum") {
				return pullFixtureDigest(out, "data")
			}
			if !strings.Contains(script, "tail -c +1 ") {
				return errors.New("unexpected range: " + script)
			}
			_, err := out.Write(pullFixtureGzip([]byte("data")))
			return err
		}
		if err := s.pull(context.Background(), []Entry{e}, parts); err != nil {
			t.Fatal(err)
		}
		pullTestFile(t, dir, name, "data")
		if name == "big" {
			pullTestFile(t, dir, name+partSuffix+"/existing", "keep")
		}
	}
}

func TestPullBigVerifiesUnlistedSiblingAndFinalContent(t *testing.T) {
	for _, test := range []struct {
		name, prior, final, offset, rangeData string
		fail                                  bool
	}{
		{"resume named file", "ab", "abcd", "+3", "cd", false},
		{"stale part", "xy", "abcd", "+1", "abcd", false},
		{"source changed", "ab", "xyz1", "+3", "cd", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			const name = "file"
			part := name + partSuffix
			for rel, data := range map[string]string{name: "old", part: test.prior} {
				if err := os.WriteFile(localPath(dir, rel), []byte(data), 0644); err != nil {
					t.Fatal(err)
				}
			}
			s := &session{local: dir, opts: Options{BigThreshold: 1, ChunkSize: 4}}
			s.run = func(_ context.Context, script string, _ io.Reader, out io.Writer) error {
				switch {
				case strings.Contains(script, "head -c 2 --"):
					return pullFixtureDigest(out, "ab")
				case strings.Contains(script, "exec sha256sum"):
					return pullFixtureDigest(out, test.final)
				case strings.Contains(script, "tail -c "+test.offset+" "):
					_, err := out.Write(pullFixtureGzip([]byte(test.rangeData)))
					return err
				default:
					return errors.New("unexpected request: " + script)
				}
			}
			err := s.pull(context.Background(), []Entry{{Rel: name, Kind: KindFile, Size: 4, MTime: time.Now(), Mode: 0644}}, nil)
			switch {
			case test.fail:
				if err == nil || !strings.Contains(err.Error(), "changed during the pull") {
					t.Fatalf("pull error = %v, want source change", err)
				}
				pullTestFile(t, dir, name, "old")
			case err != nil:
				t.Fatal(err)
			default:
				pullTestFile(t, dir, name, "abcd")
				if test.prior == "xy" {
					pullTestFile(t, dir, part, "xy")
				} else if _, err := os.Lstat(localPath(dir, part)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("part still exists: %v", err)
				}
			}
		})
	}
}

func TestPullRejectsLinkParent(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, localPath(dir, "escape")); err != nil {
		t.Skipf("directory links unavailable: %v", err)
	}
	s := &session{local: dir}
	err := s.pull(context.Background(), []Entry{{Rel: "escape/new", Kind: KindFile, Size: 1}}, nil)
	if err == nil || !strings.Contains(err.Error(), "ordinary folder") {
		t.Fatalf("link parent: %v", err)
	}
	if _, err := os.Lstat(localPath(outside, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target outside the pull root: %v", err)
	}
	s.local = localPath(dir, "escape/missing")
	err = s.pull(context.Background(), []Entry{{Rel: "new", Kind: KindFile, Size: 1}}, nil)
	if err == nil || !strings.Contains(err.Error(), "ordinary folder") {
		t.Fatalf("link ancestor of the base: %v", err)
	}
	if _, err := os.Lstat(localPath(outside, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target outside the pull root: %v", err)
	}
}

func FuzzUnpackTar(f *testing.F) {
	for _, name := range []string{"./file", "../file", "/file", "file:stream", "./dir\\file", "./dir/../../file"} {
		f.Add(pullTarBytes(pullTarItem{header: tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 4}, data: "data"}))
	}
	f.Add(pullTarBytes(pullTarItem{header: tar.Header{Name: "file", Typeflag: tar.TypeLink, Linkname: "../outside"}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		want := Entry{Rel: "file", Kind: KindFile, Size: 4}
		n := 0
		err := unpackTar(bytes.NewReader(data), map[string]Entry{want.Rel: want}, func(e Entry, r io.Reader) error {
			n++
			if e != want || n != 1 {
				t.Fatalf("unrequested archive entry: %+v", e)
			}
			_, err := io.CopyN(io.Discard, r, want.Size)
			return err
		})
		if err == nil && n != 1 {
			t.Fatalf("accepted an archive with %d requested files", n)
		}
	})
}
