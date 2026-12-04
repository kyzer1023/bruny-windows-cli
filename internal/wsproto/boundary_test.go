package wsproto

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
	"github.com/kyzer1023/bruny-windows-cli/internal/fakebruny"
)

func TestUpgradePreservesEscapedPath(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.EscapedPath(), "/team%2Ftools/v1/vms/my%20box/exec"; got != want {
			t.Errorf("upgrade path = %q, want %q", got, want)
		}
		http.NotFound(w, r)
	}))
	defer s.Close()

	d := Dialer{BaseURL: s.URL + "/team%2Ftools"}
	_, err := d.Exec(t.Context(), "my box", ExecOptions{Command: "true"})
	if !api.IsCode(err, "http_404") {
		t.Fatalf("exec error = %v, want http_404", err)
	}
}

func TestCancelAfterRemoteCloseWhileOutputIsBlocked(t *testing.T) {
	fb, d, id := setup(t)
	closed := make(chan struct{})
	fb.WS.Handlers = map[string]func(*fakebruny.WSSession){Shell: func(s *fakebruny.WSSession) {
		_, _ = s.Recv()
		_ = s.SendBinary([]byte("last output"))
		s.Close(CodeSessionEnded, "")
		close(closed)
	}}
	term := &blockedTerm{fakeTerm: newFakeTerm(80, 24), writing: make(chan struct{}), release: make(chan struct{})}
	defer close(term.release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.Terminal(ctx, id, term, TermOptions{Endpoint: Shell})
		done <- err
	}()
	select {
	case <-term.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal never received the final output")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not complete the close handshake")
	}
	// The peer has received the close acknowledgement. Give the client
	// time to start draining the output before cancelling the session.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Terminal error = %v, want context.Canceled", err)
		}
	case <-time.After(CancelBudget + 200*time.Millisecond):
		t.Fatal("terminal did not return within the cancellation budget")
	}
}
