package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kyzer1023/bruny-windows-cli/internal/api"
)

func runForkRestore(t *testing.T, ctx context.Context, handler http.HandlerFunc, stdin io.Reader, tty bool, args ...string) result {
	t.Helper()
	s := httptest.NewServer(handler)
	defer s.Close()
	var stdout, stderr bytes.Buffer
	vars := map[string]string{"BRUNY_CONFIG": filepath.Join(t.TempDir(), "config.json"), "BRUNY_URL": s.URL, "BRUNY_API_KEY": testKey}
	cio := &IO{
		Stdin:           stdin,
		Stdout:          &stdout,
		Stderr:          &stderr,
		Getenv:          func(k string) string { return vars[k] },
		StdinIsTerminal: func() bool { return tty },
		HTTPClient:      s.Client(),
		Waiter:          &api.Waiter{Wait: 1, MinInterval: time.Millisecond, Timeout: 5 * time.Second},
	}
	code := Main(ctx, args, cio)
	return result{code, stdout.String(), stderr.String()}
}

func TestForkSourceSelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ref       string
		flag      string
		wantPath  string
		wantError string
		wantVMs   bool
		wantSnaps bool
		denySnaps bool
	}{
		{name: "machine", ref: "vm-only", wantPath: "/v1/vms/vm-only/fork", wantVMs: true, wantSnaps: true},
		{name: "snapshot", ref: "snap-only", wantPath: "/v1/snapshots/snap-only/fork", wantVMs: true, wantSnaps: true},
		{name: "dual match", ref: "box", wantError: "matches both a machine and a snapshot", wantVMs: true, wantSnaps: true},
		{name: "force machine", ref: "box", flag: "--machine", wantPath: "/v1/vms/vm-both/fork", wantVMs: true},
		{name: "force snapshot", ref: "box", flag: "--snapshot", wantPath: "/v1/snapshots/snap-both/fork", wantSnaps: true},
		{name: "force missing machine", ref: "snap-only", flag: "--machine", wantError: "there is no machine", wantVMs: true},
		{name: "force missing snapshot", ref: "vm-only", flag: "--snapshot", wantError: "there is no snapshot", wantSnaps: true},
		{name: "neither match", ref: "neither", wantError: "no machine or snapshot", wantVMs: true, wantSnaps: true},
		{name: "ambiguous snapshot", ref: "snap-", wantError: "more than one snapshot", wantVMs: true, wantSnaps: true},
		{name: "ambiguous machine", ref: "vm-", wantError: "more than one machine", wantVMs: true},
		{name: "snapshot lookup fails", ref: "box", wantError: "Snapshots unavailable.", wantVMs: true, wantSnaps: true, denySnaps: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var vms, snapshots, forks atomic.Int32
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/vms":
					vms.Add(1)
					fmt.Fprint(w, `{"items":[{"id":"vm-only","name":"only-machine"},{"id":"vm-both","name":"box"}]}`)
				case "GET /v1/snapshots":
					snapshots.Add(1)
					if tc.denySnaps {
						w.WriteHeader(http.StatusForbidden)
						fmt.Fprint(w, `{"error":{"code":"snapshots_off","message":"Snapshots unavailable."}}`)
						return
					}
					fmt.Fprint(w, `{"items":[{"id":"snap-only","name":"only-snapshot"},{"id":"snap-both","name":"box"}]}`)
				case "POST " + tc.wantPath:
					forks.Add(1)
					fmt.Fprint(w, `{"asked":1,"items":[{"vm":{"id":"new-id","name":"new-box","status":"creating"},"operation":{"id":"op","status":"queued"}}]}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}
			args := []string{"fork", tc.ref, "--no-wait"}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			r := runForkRestore(t, t.Context(), handler, nil, false, args...)
			if tc.wantError == "" {
				r.want(t, ExitOK, "Creating new-box")
			} else {
				r.want(t, ExitError, tc.wantError)
			}
			if (vms.Load() == 1) != tc.wantVMs || (snapshots.Load() == 1) != tc.wantSnaps || (forks.Load() == 1) != (tc.wantPath != "") {
				t.Fatalf("machine lookups = %d, snapshot lookups = %d, fork requests = %d", vms.Load(), snapshots.Load(), forks.Load())
			}
		})
	}
}

func TestForkCountAndNoWaitJSON(t *testing.T) {
	for count := 1; count <= 10; count++ {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/vms":
					fmt.Fprint(w, `{"items":[{"id":"source-id","name":"box"}]}`)
				case "POST /v1/vms/source-id/fork":
					var req api.ForkRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.AgentLogins || req.Count != count || req.Name != "copy" {
						t.Errorf("request body = %+v, decode error = %v", req, err)
					}
					if r.Header.Get("Idempotency-Key") == "" {
						t.Error("missing Idempotency-Key")
					}
					res := api.ForkResult{Asked: count}
					for i := 1; i <= count; i++ {
						name := "copy"
						if count > 1 {
							name += "-" + strconv.Itoa(i)
						}
						res.Items = append(res.Items, api.ForkedVM{
							VM:        &api.VM{ID: strconv.Itoa(i), Name: name, Status: "creating"},
							Operation: &api.Operation{ID: "pending", Status: "queued"},
						})
					}
					if err := json.NewEncoder(w).Encode(res); err != nil {
						t.Errorf("encoding fork response: %v", err)
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}
			r := runForkRestore(t, t.Context(), handler, nil, false, "fork", "box", "--machine", "--name", "copy", "--count", strconv.Itoa(count), "--no-wait", "--json")
			r.want(t, ExitOK)
			if count == 1 {
				var vm api.VM
				if err := json.Unmarshal([]byte(r.stdout), &vm); err != nil || vm.Name != "copy" || vm.Status != "creating" {
					t.Fatalf("single fork output: %s (decode error: %v)", r.stdout, err)
				}
				return
			}
			var vms []api.VM
			if err := json.Unmarshal([]byte(r.stdout), &vms); err != nil || len(vms) != count {
				t.Fatalf("multiple fork output: %s (decode error: %v)", r.stdout, err)
			}
			for i, vm := range vms {
				if vm.Name != "copy-"+strconv.Itoa(i+1) || vm.Status != "creating" {
					t.Errorf("fork %d = %+v", i, vm)
				}
			}
		})
	}
}

func TestForkSnapshotAgentLogins(t *testing.T) {
	h := newHarness(t)
	h.signIn()
	vmID := h.fb.AddVM("source", "default-4g")
	snapID := h.fb.AddOrgSnapshot("backup", vmID)
	path := "/v1/snapshots/" + snapID + "/fork"
	h.run("fork", "backup", "--snapshot", "--name", "copy", "--no-wait").want(t, ExitOK)
	want := map[string]any{"agent_logins": true, "count": float64(1), "name": "copy"}
	if got := lastBody(t, h.fb, http.MethodPost, path); !maps.Equal(got, want) {
		t.Fatalf("snapshot fork body = %v, want %v", got, want)
	}
	h.run("fork", "backup", "--snapshot", "--no-agent-logins", "--no-wait").want(t, ExitOK)
	want = map[string]any{"agent_logins": false, "count": float64(1)}
	if got := lastBody(t, h.fb, http.MethodPost, path); !maps.Equal(got, want) {
		t.Fatalf("unnamed snapshot fork body = %v, want %v", got, want)
	}
}

func TestForkRejectsInvalidOptionsBeforeRequests(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"box", "--count", "0"}, "--count takes 1 to 10"},
		{[]string{"box", "--count", "11"}, "--count takes 1 to 10"},
		{[]string{"box", "--count", "oops"}, "invalid value"},
		{[]string{"box", "--machine", "--snapshot"}, "use only one"},
		{[]string{"box", "--name", "A_bad_name"}, "valid machine name"},
		{[]string{"box", "--name", strings.Repeat("a", 61), "--count", "10"}, "too long for 10 numbered"},
		{nil, "specify one machine or snapshot"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			r := runForkRestore(t, t.Context(), func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				http.NotFound(w, r)
			}, nil, false, append([]string{"fork"}, tc.args...)...)
			r.want(t, ExitUsage, tc.want)
		})
	}
}

func TestForkWaitsForEachOperation(t *testing.T) {
	var first, second atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/snapshots":
			fmt.Fprint(w, `{"items":[{"id":"snap-uuid","name":"baseline"}]}`)
		case "POST /v1/snapshots/snap-uuid/fork":
			fmt.Fprint(w, `{"asked":2,"items":[{"vm":{"id":"vm-1","name":"copy-1","status":"creating"},"operation":{"id":"op-1","status":"queued"}},{"vm":{"id":"vm-2","name":"copy-2","status":"creating"},"operation":{"id":"op-2","status":"queued"}}]}`)
		case "GET /v1/operations/op-1":
			if first.Add(1) == 1 {
				fmt.Fprint(w, `{"id":"op-1","status":"running"}`)
			} else {
				fmt.Fprint(w, `{"id":"op-1","status":"succeeded"}`)
			}
		case "GET /v1/operations/op-2":
			second.Add(1)
			fmt.Fprint(w, `{"id":"op-2","status":"succeeded"}`)
		case "GET /v1/vms/vm-1":
			fmt.Fprint(w, `{"id":"vm-1","name":"copy-1","status":"running","desired_state":"running"}`)
		case "GET /v1/vms/vm-2":
			fmt.Fprint(w, `{"id":"vm-2","name":"copy-2","status":"running","desired_state":"running"}`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}
	r := runForkRestore(t, t.Context(), handler, nil, false, "fork", "snap-u", "--snapshot", "--count", "2")
	r.want(t, ExitOK, "copy-1 is running", "copy-2 is running")
	if first.Load() != 2 || second.Load() != 1 {
		t.Fatalf("operation poll counts = %d, %d", first.Load(), second.Load())
	}
}

func TestForkReportsMixedOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		machine    string
		machineID  string
		operation  string
		immediate  bool
		wantTarget string
		wantError  string
	}{
		{
			name:       "failed operation",
			machine:    `{"id":"vm-1","name":"copy-1","status":"creating"}`,
			machineID:  "vm-1",
			operation:  `{"id":"op-1","status":"failed","error":{"message":"Host failed.\n\u001b[2J"}}`,
			wantTarget: "copy-1",
			wantError:  "Host failed.\n\x1b[2J",
		},
		{
			name: "failed status without ID", machine: `{"id":"vm-1","name":"copy-1"}`, machineID: "vm-1",
			operation: `{"status":"failed"}`, immediate: true, wantTarget: "copy-1", wantError: `the operation ended with status "failed"`,
		},
		{
			name: "error without ID or status", machine: `{"id":"vm-1","name":"copy-1"}`, machineID: "vm-1",
			operation: `{"error":{"message":"Host unavailable."}}`, immediate: true, wantTarget: "copy-1", wantError: "Host unavailable.",
		},
		{
			name:       "missing machine",
			machine:    `null`,
			operation:  `{"id":"op-1","status":"succeeded"}`,
			wantTarget: "fork #1",
			wantError:  "the server did not identify a forked machine",
		},
		{
			name:       "invalid machine ID",
			machine:    `{"id":"..","name":"copy-1","status":"creating"}`,
			machineID:  "..",
			operation:  `{"id":"op-1","status":"succeeded"}`,
			wantTarget: "copy-1",
			wantError:  "the server did not identify a forked machine",
		},
	} {
		for _, mode := range []string{"text", "json"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var first, second atomic.Int32
				firstOp := `{"id":"op-1","status":"queued"}`
				wantFirstPolls := int32(2)
				if tc.immediate {
					firstOp, wantFirstPolls = tc.operation, 0
				}
				handler := func(w http.ResponseWriter, r *http.Request) {
					switch r.Method + " " + r.URL.Path {
					case "GET /v1/vms":
						fmt.Fprint(w, `{"items":[{"id":"source-id","name":"box"}]}`)
					case "POST /v1/vms/source-id/fork":
						fmt.Fprintf(w, `{"asked":2,"items":[{"vm":%s,"operation":%s},{"vm":{"id":"vm-2","name":"copy-2","status":"creating"},"operation":{"id":"op-2","status":"queued"}}]}`, tc.machine, firstOp)
					case "GET /v1/operations/op-1":
						if first.Add(1) == 1 {
							fmt.Fprint(w, `{"id":"op-1","status":"running"}`)
						} else {
							fmt.Fprint(w, tc.operation)
						}
					case "GET /v1/operations/op-2":
						second.Add(1)
						fmt.Fprint(w, `{"id":"op-2","status":"succeeded"}`)
					case "GET /v1/vms/vm-2":
						fmt.Fprint(w, `{"id":"vm-2","name":"copy-2","status":"running"}`)
					default:
						t.Errorf("unexpected request: %s %s", r.Method, r.URL)
						http.NotFound(w, r)
					}
				}
				args := []string{"fork", "box", "--machine", "--count", "2"}
				if mode == "json" {
					args = append(args, "--json")
				}
				r := runForkRestore(t, t.Context(), handler, nil, false, args...)
				r.want(t, ExitError)
				if first.Load() != wantFirstPolls || second.Load() != 1 {
					t.Fatalf("operation poll counts = %d, %d", first.Load(), second.Load())
				}
				if mode == "text" {
					message := strings.SplitN(tc.wantError, "\n", 2)[0]
					if r.stdout != "copy-2 is running.\n" || !strings.Contains(r.stderr, tc.wantTarget+" failed: "+message) {
						t.Fatalf("stdout = %q, stderr = %q", r.stdout, r.stderr)
					}
					if strings.Contains(r.stderr, "\x1b") || strings.Count(r.stderr, "\n") != 1 {
						t.Fatalf("failure text contains terminal control characters: %q", r.stderr)
					}
					return
				}
				var vms []struct {
					api.VM
					Error *string `json:"error"`
				}
				if err := json.Unmarshal([]byte(r.stdout), &vms); err != nil || len(vms) != 2 {
					t.Fatalf("fork output = %s (decode error: %v)", r.stdout, err)
				}
				if vms[0].ID != tc.machineID || vms[0].Error == nil || *vms[0].Error != tc.wantError {
					t.Errorf("failed fork outcome = %s", r.stdout)
				}
				if vms[1].ID != "vm-2" || vms[1].Name != "copy-2" || vms[1].Status != "running" || vms[1].Error != nil {
					t.Errorf("successful fork outcome = %s", r.stdout)
				}
			})
		}
	}
}

func TestForkNoWaitReportsImmediateFailure(t *testing.T) {
	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/vms":
					fmt.Fprint(w, `{"items":[{"id":"source-id","name":"box"}]}`)
				case "POST /v1/vms/source-id/fork":
					fmt.Fprint(w, `{"asked":2,"items":[
						{"vm":{"id":"vm-1","name":"copy-1"},"operation":{"status":"failed","error":"Host unavailable."}},
						{"vm":{"id":"vm-2","name":"copy-2","status":"creating"},"operation":{"id":"op-2","status":"queued"}}
					]}`)
				default:
					t.Errorf("unexpected request with --no-wait: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}
			args := []string{"fork", "box", "--machine", "--count", "2", "--no-wait"}
			if mode == "json" {
				args = append(args, "--json")
			}
			r := runForkRestore(t, t.Context(), handler, nil, false, args...)
			r.want(t, ExitError)
			if mode == "text" {
				if !strings.Contains(r.stderr, "copy-1 failed: Host unavailable.") ||
					!strings.Contains(r.stdout, "Creating copy-2.") || strings.Contains(r.stdout, "Creating copy-1.") {
					t.Fatalf("unexpected fork output: %+v", r)
				}
				return
			}
			var items []struct{ Name, Status, Error string }
			if err := json.Unmarshal([]byte(r.stdout), &items); err != nil || len(items) != 2 ||
				items[0].Name != "copy-1" || items[0].Error != "Host unavailable." ||
				items[1].Name != "copy-2" || items[1].Status != "creating" || items[1].Error != "" {
				t.Fatalf("unexpected fork JSON: %s (decode error: %v)", r.stdout, err)
			}
		})
	}
}

func TestForkStopsWaitingWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms":
			fmt.Fprint(w, `{"items":[{"id":"source-id","name":"box"}]}`)
		case "POST /v1/vms/source-id/fork":
			fmt.Fprint(w, `{"asked":2,"items":[{"vm":{"id":"vm-1","name":"copy-1"},"operation":{"id":"op-1","status":"queued"}},{"vm":{"id":"vm-2","name":"copy-2"},"operation":{"id":"op-2","status":"queued"}}]}`)
		case "GET /v1/operations/op-1":
			cancel()
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}
	r := runForkRestore(t, ctx, handler, nil, false, "fork", "box", "--machine", "--count", "2")
	r.want(t, ExitInterrupt)
}

func TestForkReportsPartialBatch(t *testing.T) {
	h := newHarness(t)
	h.fb.ForkCapacity = 1
	h.fb.AddVM("box", "default-4g")
	h.signIn()
	r := h.run("fork", "box", "--count", "2", "--name", "copy", "--json")
	r.want(t, ExitOK)
	if !strings.Contains(r.stderr, "Only 1 of the 2 requested machines") {
		t.Fatalf("expected partial batch warning, stderr = %q", r.stderr)
	}
	var vms []api.VM
	if err := json.Unmarshal([]byte(r.stdout), &vms); err != nil || len(vms) != 1 || vms[0].Name != "copy-1" || vms[0].Status != "running" {
		t.Fatalf("partial fork output: %s (decode error: %v)", r.stdout, err)
	}
}

func TestForkReportsOperationFailure(t *testing.T) {
	h := newHarness(t)
	h.fb.FailNextOp = "Host could not finish the fork."
	h.fb.AddVM("box", "default-4g")
	h.signIn()
	r := h.run("fork", "box", "--json")
	r.want(t, ExitError, "Host could not finish the fork.")
	if r.stdout != "" {
		t.Fatalf("failed fork produced JSON output: %s", r.stdout)
	}
}
