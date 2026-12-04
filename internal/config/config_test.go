package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

func mapEnv(m map[string]string) Env { return func(k string) string { return m[k] } }

func TestPath(t *testing.T) {
	p, err := Path(mapEnv(map[string]string{"USERPROFILE": `C:\Users\Jane Doe`}))
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(`C:\Users\Jane Doe`, ".bruny", "config.json")
	if p != want {
		t.Fatalf("Path = %q, want %q", p, want)
	}
	p, _ = Path(mapEnv(map[string]string{"USERPROFILE": "x", "BRUNY_CONFIG": `D:\cfg\bruny.json`}))
	if p != `D:\cfg\bruny.json` {
		t.Fatalf("BRUNY_CONFIG not honoured: %q", p)
	}
}

func TestResolvePrecedence(t *testing.T) {
	c := &Config{APIKey: "abx_file", URL: "https://file.example/"}
	e := Resolve(mapEnv(nil), c)
	if e.APIKey != "abx_file" || e.URL != "https://file.example" || e.KeyFromEnv {
		t.Fatalf("file values: %+v", e)
	}
	e = Resolve(mapEnv(map[string]string{"BRUNY_API_KEY": " abx_env ", "BRUNY_URL": "https://env.example"}), c)
	if e.APIKey != "abx_env" || e.URL != "https://env.example" || !e.KeyFromEnv {
		t.Fatalf("env values: %+v", e)
	}
	e = Resolve(mapEnv(map[string]string{"ATTABOX_API_KEY": "abx_old"}), &Config{})
	if e.APIKey != "abx_old" || e.URL != DefaultURL {
		t.Fatalf("legacy values: %+v", e)
	}
}

func TestSaveLoadRoundTripKeepsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".bruny", "config.json")
	if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	// BOM + unknown key, as a hand edit in Notepad might leave it.
	if err := os.WriteFile(p, []byte("\xef\xbb\xbf{\"api_key\":\"abx_1\",\"future\":{\"x\":1}}"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.APIKey != "abx_1" {
		t.Fatalf("APIKey = %q", c.APIKey)
	}
	c.URL = "https://x.example"
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, want := range []string{`"future"`, `"api_key": "abx_1"`, `"url": "https://x.example"`} {
		if !strings.Contains(s, want) {
			t.Errorf("saved config lacks %s:\n%s", want, s)
		}
	}
	if runtime.GOOS == "windows" {
		sec, err := winsec.Inspect(p)
		if err != nil {
			t.Fatal(err)
		}
		if !sec.Protected || len(sec.ACEs) != 3 {
			t.Fatalf("config.json is not private: %+v", sec)
		}
	} else {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v", fi.Mode())
		}
	}
}

func TestLoadMissingAndInvalid(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(filepath.Join(dir, "nope.json"))
	if err != nil || c.APIKey != "" {
		t.Fatalf("missing file: %+v %v", c, err)
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("{"), 0o644)
	if _, err := Load(bad); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestSaveCreatesPrivateDir(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "home", ".bruny", "config.json")
	if err := Save(p, &Config{APIKey: "abx_2"}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		sec, err := winsec.Inspect(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		if !sec.Protected {
			t.Fatal(".bruny directory DACL is not protected")
		}
	}
}

// Regression (review): "API_KEY" used to fill APIKey case-insensitively and
// also survive as an unknown key, so logout could not remove the secret.
func TestCaseVariantKeysDoNotSurviveLogout(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".bruny", "config.json")
	if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	if err := winsec.WriteFileAtomic(p, []byte(`{"API_KEY":"abx_upper","Url":"https://x","keep":1}`), true); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.APIKey != "" || c.URL != "" {
		t.Fatalf("case variants were honoured: %+v", c)
	}
	c.APIKey = ""
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "abx_upper") || !strings.Contains(string(b), `"keep"`) {
		t.Fatalf("saved config:\n%s", b)
	}
	c2, _ := Load(p)
	if c2.APIKey != "" {
		t.Fatal("the key came back after logout")
	}
}

// Regression (re-review #2): "apiKey" (and other separator/case spellings)
// is a dropped credential alias, so a rewrite removes it; unrelated
// unknown keys survive.
func TestAPIKeySpellingsAreDroppedAliases(t *testing.T) {
	for _, k := range []string{"apiKey", "ApiKey", "APIKEY", "api-key", "Api_Key"} {
		c, err := parse("cfg", []byte(`{"`+k+`":"abx_alias","keep":1}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.APIKey != "" || !c.HasStaleKeys() {
			t.Errorf("%s: APIKey=%q stale=%v", k, c.APIKey, c.HasStaleKeys())
		}
		b, _ := c.MarshalJSON()
		if bytes.Contains(b, []byte("abx_alias")) || !bytes.Contains(b, []byte(`"keep"`)) {
			t.Errorf("%s: rewritten as %s", k, b)
		}
	}
	// Keys that merely contain the letters are not aliases.
	c, _ := parse("cfg", []byte(`{"api_key_hint":"x","apikeys":"y"}`))
	if c.HasStaleKeys() || len(c.extra) != 2 {
		t.Fatalf("over-matched: stale=%v extra=%v", c.HasStaleKeys(), c.extra)
	}
}

// Regression (re-review #5): a config over 1 MiB is an error, never read
// as a truncated and so empty (signed-out) file.
func TestOversizedConfigIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".bruny", "config.json")
	if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	big := append([]byte(`{"api_key":"abx_big","pad":"`), bytes.Repeat([]byte("x"), winsec.MaxPrivateFileBytes)...)
	big = append(big, `"}`...)
	if err := winsec.WriteFileAtomic(p, big, true); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if !errors.Is(err, winsec.ErrTooLarge) {
		t.Fatalf("Load = %+v, %v; want ErrTooLarge", c, err)
	}
}

// Regression (final review #2): Save never writes a file Load would
// refuse. A compact config under 1 MiB that grows past it when re-indented
// fails with ErrTooLarge and leaves the existing file untouched.
func TestSaveRefusesOversizedOutputAndKeepsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".bruny", "config.json")
	if err := winsec.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	// [0,0,...] is 2 bytes per element compact and about 7 indented.
	arr := append([]byte("["), bytes.Repeat([]byte("0,"), 200000)...)
	arr[len(arr)-1] = ']'
	orig := append(append([]byte(`{"api_key":"abx_keep","big":`), arr...), '}')
	if len(orig) >= winsec.MaxPrivateFileBytes {
		t.Fatalf("fixture is %d bytes; it must load", len(orig))
	}
	if err := winsec.WriteFileAtomic(p, orig, true); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.APIKey != "abx_keep" {
		t.Fatalf("Load: %+v, %v", c, err)
	}
	if err := Save(p, c); !errors.Is(err, winsec.ErrTooLarge) {
		t.Fatalf("Save: %v, want ErrTooLarge", err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, orig) {
		t.Fatal("the existing file was changed")
	}
	if c2, err := Load(p); err != nil || c2.APIKey != "abx_keep" {
		t.Fatalf("reload: %+v, %v", c2, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".config.json.tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
