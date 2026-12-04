// Package api is a client for the Bruny REST API (https://docs.bruny.dev/).
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Error is an API error: the {"error":{"code","message"}} envelope plus the
// HTTP status. Responses without the envelope (for example 405, which has an
// empty body) get Code "http_<status>".
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Status != 0 {
		return fmt.Sprintf("the server answered %d %s", e.Status, http.StatusText(e.Status))
	}
	return e.Code
}

// IsCode reports whether err is an *Error with the given code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client talks to {BaseURL}/v1.
type Client struct {
	BaseURL   string
	APIKey    string
	UserAgent string
	HTTP      *http.Client

	// Retries is how many times a retryable request (GET, or a request that
	// carries an Idempotency-Key) is retried on 502/503/504 or a network
	// error. RetryBase is the first backoff delay.
	Retries   int
	RetryBase time.Duration
	// MaxRetryAfter caps a server-supplied Retry-After.
	MaxRetryAfter time.Duration
}

// New returns a client with sensible defaults.
func New(baseURL, apiKey, userAgent string) *Client {
	return &Client{
		BaseURL:       strings.TrimRight(baseURL, "/"),
		APIKey:        apiKey,
		UserAgent:     userAgent,
		HTTP:          &http.Client{},
		Retries:       3,
		RetryBase:     500 * time.Millisecond,
		MaxRetryAfter: 30 * time.Second,
	}
}

// request is one call. timeout bounds a single attempt; long polls pass a
// larger one.
type request struct {
	method         string
	path           string
	query          url.Values
	body           any
	headers        map[string]string
	timeout        time.Duration
	responseStatus *int // optional destination for the final HTTP status
}

func (c *Client) do(ctx context.Context, r request, out any) error {
	var payload []byte
	if r.body != nil {
		b, err := json.Marshal(r.body)
		if err != nil {
			return err
		}
		payload = b
	}
	base, err := ParseBaseURL(c.BaseURL)
	if err != nil {
		return err
	}
	if !BearerAllowed(base) {
		return &Error{Code: "insecure_url", Message: fmt.Sprintf("the Bruny address %s must start with https://", base.Host)}
	}
	u := base.String() + "/v1" + r.path
	if len(r.query) > 0 {
		u += "?" + r.query.Encode()
	}
	retryable := r.method == http.MethodGet || r.headers["Idempotency-Key"] != ""
	timeout := r.timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	for attempt := 0; ; attempt++ {
		retryAfter, err := c.once(ctx, r, u, payload, timeout, out)
		if err == nil {
			return nil
		}
		if !retryable || attempt >= c.Retries || !isTransient(err) || ctx.Err() != nil {
			return err
		}
		delay := c.RetryBase << attempt
		if retryAfter > 0 {
			delay = min(retryAfter, c.MaxRetryAfter)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

type netError struct{ err error }

func (e *netError) Error() string {
	return "could not reach the Bruny API: " + e.err.Error()
}
func (e *netError) Unwrap() error { return e.err }

// ErrUnsafeRedirect is returned when the server redirects to another
// origin or from https to http; the API key must never follow it.
var ErrUnsafeRedirect = errors.New("the server redirected to a different address; not following it with your API key")

// guardRedirects returns a shallow copy of hc whose redirects must keep
// the origin of the request being sent: the same scheme and host:port, and
// an address the key may go to (BearerAllowed). The origin is passed in as
// strings captured before the request is sent, so nothing a CheckRedirect
// callback mutates (including via[0].URL) can change it. The guard runs
// before hc's own CheckRedirect, if any, and again after it returns nil,
// since the callback may rewrite req.URL. Client.once applies it to every
// request, so replacing Client.HTTP cannot switch it off.
func guardRedirects(hc *http.Client, scheme, host string) *http.Client {
	return GuardRedirects(hc, scheme, host)
}

// GuardRedirects is guardRedirects for other packages (the WebSocket
// dialer): a copy of hc that refuses any redirect leaving scheme://host or
// going somewhere BearerAllowed rejects.
func GuardRedirects(hc *http.Client, scheme, host string) *http.Client {
	if hc == nil {
		hc = &http.Client{}
	}
	cp := *hc
	next := hc.CheckRedirect
	ok := func(req *http.Request) bool {
		return req != nil && req.URL != nil && req.URL.User == nil && req.URL.Scheme == scheme && req.URL.Host == host && BearerAllowed(req.URL)
	}
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if !ok(req) {
			return ErrUnsafeRedirect
		}
		if next == nil {
			return nil
		}
		if err := next(req, via); err != nil {
			return err
		}
		if !ok(req) {
			return ErrUnsafeRedirect
		}
		return nil
	}
	return &cp
}

func isTransient(err error) bool {
	if errors.Is(err, ErrUnsafeRedirect) {
		return false
	}
	var ne *netError
	if errors.As(err, &ne) {
		return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	}
	var ae *Error
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
	}
	return false
}

func (c *Client) once(ctx context.Context, r request, u string, payload []byte, timeout time.Duration, out any) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, body)
	if err != nil {
		return 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	// The redirect guard is applied here, per request, on a copy of
	// c.HTTP, with this request's origin captured now: a caller that
	// replaced Client.HTTP (or whose CheckRedirect mutates URLs) still
	// never follows a redirect to another origin or to http.
	resp, err := guardRedirects(c.HTTP, req.URL.Scheme, req.URL.Host).Do(req)
	if err != nil {
		return 0, &netError{err}
	}
	defer resp.Body.Close()
	if r.responseStatus != nil {
		*r.responseStatus = resp.StatusCode
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return 0, &netError{err}
	}
	// Only a final 2xx is success. A 3xx that was not followed (for example
	// one without a Location header) is an error, not an empty success.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseRetryAfter(resp.Header.Get("Retry-After")), decodeError(resp.StatusCode, data)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(data)) == 0 {
		return 0, nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return 0, fmt.Errorf("the server sent a response that could not be read: %w", err)
	}
	return 0, nil
}

// DecodeError turns a non-2xx response body into an *Error, using the
// {"error":{"code","message"}} envelope when present. The WebSocket client
// uses it for failed upgrade requests.
func DecodeError(status int, data []byte) *Error { return decodeError(status, data) }

func decodeError(status int, data []byte) *Error {
	var env struct {
		Error *Error `json:"error"`
	}
	if json.Unmarshal(data, &env) == nil && env.Error != nil && (env.Error.Code != "" || env.Error.Message != "") {
		env.Error.Status = status
		return env.Error
	}
	return &Error{Status: status, Code: "http_" + strconv.Itoa(status)}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// ParseBaseURL parses the Bruny server address before an endpoint path is appended.
func ParseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, &Error{Code: "invalid_url", Message: "the Bruny address must include a host and cannot contain credentials, a query, or a fragment"}
	}
	return u, nil
}

// BearerAllowed reports whether an API key may be sent to u: https, or http
// to a loopback address (local development servers).
func BearerAllowed(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// NewIdempotencyKey returns a random UUIDv4, as the dashboard uses.
func NewIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
