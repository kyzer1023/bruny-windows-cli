package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func TestForkRoutesAndRetryKey(t *testing.T) {
	for _, resource := range []string{"vms", "snapshots"} {
		t.Run(resource, func(t *testing.T) {
			var attempts atomic.Int32
			idemKey := api.NewIdempotencyKey()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.EscapedPath() != "/v1/"+resource+"/source%2Fid/fork" {
					t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
				}
				if got := r.Header.Get("Idempotency-Key"); got != idemKey {
					t.Errorf("Idempotency-Key = %q, want %q", got, idemKey)
				}
				var req api.ForkRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.AgentLogins || req.Name != "copy" || req.Count != 2 {
					t.Errorf("request body = %+v, decode error = %v", req, err)
				}
				if attempts.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				fmt.Fprint(w, `{"asked":2,"items":[{"vm":{"id":"vm-1","name":"copy-1"},"operation":{"id":"op-1","status":"queued"}},{"vm":{"id":"vm-2","name":"copy-2"},"operation":{"id":"op-2","status":"queued"}}]}`)
			}))
			defer server.Close()
			c := api.New(server.URL, key, "bruny-cli/test")
			c.Retries, c.RetryBase = 1, time.Millisecond
			fork := c.ForkVM
			if resource == "snapshots" {
				fork = c.ForkSnapshot
			}
			res, err := fork(t.Context(), "source/id", api.ForkRequest{AgentLogins: true, Count: 2, Name: "copy"}, idemKey)
			if err != nil {
				t.Fatal(err)
			}
			if attempts.Load() != 2 || res.Asked != 2 || len(res.Items) != 2 {
				t.Fatalf("attempts = %d, result = %+v", attempts.Load(), res)
			}
			for i, item := range res.Items {
				if item.VM == nil || item.VM.Name != fmt.Sprintf("copy-%d", i+1) || item.Operation == nil || item.Operation.ID != fmt.Sprintf("op-%d", i+1) {
					t.Fatalf("fork %d = %+v", i, item)
				}
			}
		})
	}
}

func TestForkAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":"snapshots_off","message":"Snapshots are disabled for this account."}}`)
	}))
	defer server.Close()
	c := api.New(server.URL, key, "bruny-cli/test")
	_, err := c.ForkVM(context.Background(), "source", api.ForkRequest{Count: 1}, api.NewIdempotencyKey())
	if !api.IsCode(err, "snapshots_off") {
		t.Fatalf("expected snapshots_off, got %v", err)
	}
}
