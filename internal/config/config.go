// Package config reads and writes the bruny configuration file
// (%USERPROFILE%\.bruny\config.json by default) and resolves the effective
// API key and URL from the environment.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyzer1023/bruny-windows-cli/internal/winsec"
)

// DefaultURL is the dashboard and API origin.
const DefaultURL = "https://app.bruny.dev"

// Env reads environment variables. os.Getenv satisfies it.
type Env func(string) string

// Config is the content of config.json. Unknown keys are kept on rewrite so
// that a file shared with another bruny build does not lose fields.
type Config struct {
	APIKey  string `json:"api_key,omitempty"`
	URL     string `json:"url,omitempty"`
	Account string `json:"account,omitempty"`

	extra          map[string]json.RawMessage
	droppedAliases bool
}

var known = map[string]bool{"api_key": true, "url": true, "account": true}

// Path returns the config file location: BRUNY_CONFIG (a file path) if set,
// else ~/.bruny/config.json.
func Path(env Env) (string, error) {
	if p := firstEnv(env, "BRUNY_CONFIG", "ATTABOX_CONFIG"); p != "" {
		return p, nil
	}
	home := env("USERPROFILE")
	if home == "" {
		home = env("HOME")
	}
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("finding your home folder: %w", err)
		}
		home = h
	}
	return filepath.Join(home, ".bruny", "config.json"), nil
}

// Load reads the config file. A missing file is an empty config.
//
// The folder is opened and verified first and held open (so it cannot be
// swapped), and the file is checked and read through one handle that does
// not follow links. A file or folder that others can change is refused,
// because a swapped file could pair an environment API key with another
// server's address.
func Load(path string) (*Config, error) {
	d, err := winsec.OpenSafeDir(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		// No config file in an unsafe folder is harmless: there is nothing
		// to trust. Anything there is refused.
		if _, lerr := os.Lstat(path); errors.Is(lerr, os.ErrNotExist) {
			return &Config{}, nil
		}
		return nil, err
	}
	defer d.Close()
	b, err := d.ReadPrivateFile(filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	return parse(path, b)
}

func parse(path string, b []byte) (*Config, error) {
	c := &Config{}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // tolerate a BOM from Notepad
	if len(bytes.TrimSpace(b)) == 0 {
		return c, nil
	}
	// Decode by exact key. encoding/json matches struct tags
	// case-insensitively, which would let "API_KEY" both fill APIKey and
	// survive as an unknown key, so logout could not remove it.
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	for k, v := range all {
		var dst *string
		switch k {
		case "api_key":
			dst = &c.APIKey
		case "url":
			dst = &c.URL
		case "account":
			dst = &c.Account
		default:
			if isKnownFold(k) {
				// Another spelling of a known key ("API_KEY", "apiKey"): ignore it, and
				// remember that the file holds one so that the next save
				// (logout included) scrubs it.
				c.droppedAliases = true
				continue
			}
			if c.extra == nil {
				c.extra = map[string]json.RawMessage{}
			}
			c.extra[k] = v
			continue
		}
		if string(v) == "null" {
			continue
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return nil, fmt.Errorf("%s: %q must be a string", path, k)
		}
	}
	return c, nil
}

// HasStaleKeys reports whether the file held case variants of known keys
// (such as "API_KEY") that were ignored; saving removes them.
func (c *Config) HasStaleKeys() bool { return c.droppedAliases }

// isKnownFold reports whether k is another spelling of a known key: any
// case, with or without "_" or "-" separators ("API_KEY", "apiKey",
// "Api-Key" all mean api_key). Such a key is never used, but it is dropped
// so that the next save removes a credential stored under it.
func isKnownFold(k string) bool {
	return known[canonicalKey(k)]
}

func canonicalKey(k string) string {
	k = strings.ToLower(k)
	k = strings.NewReplacer("_", "", "-", "").Replace(k)
	switch k {
	case "apikey":
		return "api_key"
	}
	return k
}

// MarshalJSON writes the known fields plus any unknown ones that were read.
func (c *Config) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	for k, v := range c.extra {
		m[k] = v
	}
	if c.APIKey != "" {
		m["api_key"] = c.APIKey
	}
	if c.URL != "" {
		m["url"] = c.URL
	}
	if c.Account != "" {
		m["account"] = c.Account
	}
	return json.MarshalIndent(m, "", "  ")
}

// Save writes the config atomically. The file and a newly created parent
// directory get the owner-only security descriptor (winsec). The folder is
// verified and held open while writing, and an existing destination that is
// a link, a folder, or controlled by others is refused.
func Save(path string, c *Config) error {
	dir := filepath.Dir(path)
	if err := winsec.MkdirPrivate(dir); err != nil {
		return err
	}
	d, err := winsec.OpenSafeDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	name := filepath.Base(path)
	if err := d.CheckExisting(name); err != nil {
		return err
	}
	b, err := c.MarshalJSON()
	if err != nil {
		return err
	}
	b = append(b, '\n')
	// Never write a file Load would refuse; the existing file is kept.
	if len(b) > winsec.MaxPrivateFileBytes {
		return fmt.Errorf("saving %s: %w", path, winsec.ErrTooLarge)
	}
	if err := d.WriteFileAtomic(name, b); err != nil {
		return err
	}
	c.droppedAliases = false
	return nil
}

// Effective is the key and URL a command should use.
type Effective struct {
	APIKey     string
	URL        string
	KeyFromEnv bool
}

// Resolve combines the environment and the saved config. BRUNY_API_KEY and
// BRUNY_URL win over the file; ATTABOX_* are legacy fallbacks.
func Resolve(env Env, c *Config) Effective {
	e := Effective{}
	if k := firstEnv(env, "BRUNY_API_KEY", "ATTABOX_API_KEY"); k != "" {
		e.APIKey, e.KeyFromEnv = strings.TrimSpace(k), true
	} else {
		e.APIKey = c.APIKey
	}
	e.URL = NormalizeURL(firstNonEmpty(firstEnv(env, "BRUNY_URL", "ATTABOX_URL"), c.URL, DefaultURL))
	return e
}

// NormalizeURL trims spaces and trailing slashes.
func NormalizeURL(u string) string {
	return strings.TrimRight(strings.TrimSpace(u), "/")
}

func firstEnv(env Env, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(env(n)); v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
