package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

type releaseSource struct {
	base   *url.URL
	client *http.Client
}

var githubReleasePath = regexp.MustCompile(`^/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/releases/(latest/download|download/[-A-Za-z0-9._!$&'()+,=@]+)$`)

func newSource(base string) (releaseSource, error) {
	u, err := url.Parse(base)
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return releaseSource{}, errors.New("invalid update URL")
	}
	if err := validateURL(u); err != nil {
		return releaseSource{}, err
	}
	scheme, host, port := u.Scheme, releaseHostname(u), releasePort(u)
	// Check the configured path before JoinPath can remove traversal or extra slashes.
	basePath := strings.TrimSuffix(u.EscapedPath(), "/")
	githubReleases := scheme == "https" && host == "github.com" && port == "443" && !strings.HasSuffix(u.Host, ":") &&
		githubReleasePath.MatchString(basePath) && path.Clean(basePath) == basePath
	return releaseSource{
		base: u,
		client: &http.Client{
			Timeout: 2 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("too many update redirects")
				}
				if err := validateURL(req.URL); err != nil {
					return err
				}
				nextScheme, nextHost, nextPort := req.URL.Scheme, releaseHostname(req.URL), releasePort(req.URL)
				sameOrigin := nextScheme == scheme && nextHost == host && nextPort == port
				githubAsset := githubReleases && nextScheme == "https" && nextPort == "443" &&
					(nextHost == "objects.githubusercontent.com" || nextHost == "release-assets.githubusercontent.com")
				if !sameOrigin && !githubAsset {
					return errors.New("update redirect would leave the configured release origin")
				}
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Referer")
				return nil
			},
		},
	}, nil
}

func releaseHostname(u *url.URL) string {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String()
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, host)
}

func releasePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return strings.TrimLeft(port, "0")
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func validateURL(u *url.URL) error {
	if u.User != nil {
		return errors.New("update URLs cannot contain credentials")
	}
	host := u.Hostname()
	if host != "" && u.Scheme == "https" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if u.Scheme == "http" && (strings.EqualFold(host, "localhost") || err == nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("update URLs must use HTTPS or loopback HTTP")
}

func (s releaseSource) read(ctx context.Context, asset string, limit int64) ([]byte, error) {
	var out bytes.Buffer
	err := s.download(ctx, asset, &out, limit)
	return out.Bytes(), err
}

func (s releaseSource) download(ctx context.Context, asset string, dest io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base.JoinPath(asset).String(), nil)
	if err != nil {
		return err
	}
	res, err := s.client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		return fmt.Errorf("download %s: %w", asset, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", asset, res.StatusCode)
	}
	if res.ContentLength > limit {
		return fmt.Errorf("download %s exceeds %d bytes", asset, limit)
	}
	n, err := io.Copy(dest, io.LimitReader(res.Body, limit+1))
	if err != nil {
		return fmt.Errorf("download %s: %w", asset, err)
	}
	if n > limit {
		return fmt.Errorf("download %s exceeds %d bytes", asset, limit)
	}
	return nil
}

var assetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// releaseChecksum validates the whole manifest before selecting the Windows
// executable. Some upstream releases omit the .exe suffix on the download.
func releaseChecksum(manifest, asset string) (string, [sha256.Size]byte, error) {
	sums := make(map[string][sha256.Size]byte)
	seen := make(map[string]bool)
	manifest = strings.TrimSuffix(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n")
	for i, line := range strings.Split(manifest, "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || len(hash) != sha256.Size*2 || !assetName.MatchString(name) {
			return "", [sha256.Size]byte{}, fmt.Errorf("invalid checksum entry on SHA256SUMS line %d", i+1)
		}
		var sum [sha256.Size]byte
		if _, err := hex.Decode(sum[:], []byte(hash)); err != nil {
			return "", sum, fmt.Errorf("invalid checksum on SHA256SUMS line %d", i+1)
		}
		key := strings.ToLower(name)
		if seen[key] {
			return "", sum, fmt.Errorf("duplicate checksum entry in SHA256SUMS for %s", name)
		}
		seen[key] = true
		sums[name] = sum
	}
	for _, name := range []string{asset + ".exe", asset} {
		if sum, ok := sums[name]; ok {
			return name, sum, nil
		}
	}
	return "", [sha256.Size]byte{}, fmt.Errorf("SHA256SUMS has no checksum for %s.exe", asset)
}
