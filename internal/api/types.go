package api

import (
	"encoding/json"
	"time"
)

// Me is GET /v1/me.
type Me struct {
	Account  Account   `json:"account"`
	Accounts []Account `json:"accounts,omitempty"`
	User     User      `json:"user"`
}

// Account is a personal account or an organization.
type Account struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // "personal" or "organization"
	Status  string `json:"status,omitempty"`
	Role    string `json:"role,omitempty"`
	Waiting bool   `json:"waiting,omitempty"`
}

// DisplayName is "Personal" for a personal account, else its name.
func (a Account) DisplayName() string {
	if a.Kind == "personal" {
		return "Personal"
	}
	return a.Name
}

// User is the signed-in person.
type User struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role,omitempty"`
}

// VM is a machine. Status and DesiredState use the values in SPEC §2.4.
type VM struct {
	ID                        string     `json:"id"`
	AccountID                 string     `json:"account_id,omitempty"`
	Name                      string     `json:"name"`
	Region                    string     `json:"region"`
	Plan                      string     `json:"plan"`
	Image                     string     `json:"image"`
	DesiredState              string     `json:"desired_state"`
	Status                    string     `json:"status"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 *time.Time `json:"updated_at,omitempty"`
	DeletedAt                 *time.Time `json:"deleted_at,omitempty"`
	Starter                   string     `json:"starter,omitempty"`
	StarterStatus             *string    `json:"starter_status,omitempty"`
	Locked                    bool       `json:"locked"`
	Headless                  bool       `json:"headless"`
	IdlePauseMinutes          *int       `json:"idle_pause_minutes"`
	AutoWake                  *bool      `json:"auto_wake"`
	EffectiveIdlePauseMinutes *int       `json:"effective_idle_pause_minutes,omitempty"`
	EffectiveAutoWake         *bool      `json:"effective_auto_wake,omitempty"`
	LastActiveAt              *time.Time `json:"last_active_at,omitempty"`
	PausedReason              *string    `json:"paused_reason,omitempty"`
}

// Transitioning reports whether the machine is on its way to another state.
func (v *VM) Transitioning() bool {
	return v.Status != v.DesiredState && v.Status != "error"
}

// StateWord maps an API state to the word people see: "stopped" is "paused".
func StateWord(s string) string {
	if s == "stopped" {
		return "paused"
	}
	return s
}

// DisplayStatus is the STATUS column: "paused", "creating → running", or
// "paused (idle)".
func (v *VM) DisplayStatus() string {
	s := StateWord(v.Status)
	if v.Transitioning() && v.DesiredState != "" {
		return s + " → " + StateWord(v.DesiredState)
	}
	if v.Status == "stopped" && v.DesiredState == "stopped" && v.PausedReason != nil {
		switch *v.PausedReason {
		case "idle", "credit", "deactivated":
			return s + " (" + *v.PausedReason + ")"
		}
	}
	return s
}

// Operation is an asynchronous job (create, pause, resume, delete, …).
type Operation struct {
	ID     string          `json:"id"`
	Kind   string          `json:"kind,omitempty"`
	Status string          `json:"status"`
	Error  json.RawMessage `json:"error,omitempty"`
}

// Pending reports whether the operation has not finished yet.
func (o *Operation) Pending() bool {
	return o.Status == "queued" || o.Status == "running" || o.Status == ""
}

// Failed reports whether a finished operation did not succeed.
func (o *Operation) Failed() bool {
	if o.Pending() {
		return false
	}
	switch o.Status {
	case "failed", "error", "cancelled", "canceled":
		return true
	}
	return hasError(o.Error)
}

// ErrorMessage is the operation's error text, if any.
func (o *Operation) ErrorMessage() string {
	if !hasError(o.Error) {
		return ""
	}
	var s string
	if json.Unmarshal(o.Error, &s) == nil {
		return s
	}
	var e struct {
		Message string `json:"message"`
		Code    string `json:"code"`
	}
	if json.Unmarshal(o.Error, &e) == nil {
		if e.Message != "" {
			return e.Message
		}
		return e.Code
	}
	return string(o.Error)
}

func hasError(raw json.RawMessage) bool {
	s := string(raw)
	return len(raw) > 0 && s != "null" && s != `""` && s != "{}" && s != "false"
}

// VMResult is the body of create, action, wake and delete responses.
type VMResult struct {
	VM        *VM        `json:"vm,omitempty"`
	Operation *Operation `json:"operation,omitempty"`
}

// Region, Plan and Image are the public catalogue.
type Region struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
}

type Plan struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	VCPUs    *int   `json:"vcpus"`
	MemoryMB int    `json:"memory_mb"`
	DiskGB   int    `json:"disk_gb"`
	// PriceCentsHour is null in the public catalogue.
	PriceCentsHour *float64 `json:"price_cents_hour"`
	Available      bool     `json:"available"`
	Headless       bool     `json:"headless"`
	Trial          bool     `json:"trial"`
}

type Image struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Settings is GET /v1/settings.
type Settings struct {
	AutoWake                  *bool `json:"auto_wake"`
	IdlePauseMinutes          *int  `json:"idle_pause_minutes"`
	EffectiveIdlePauseMinutes *int  `json:"effective_idle_pause_minutes,omitempty"`
	Enabled                   *bool `json:"enabled,omitempty"`
	CanEdit                   bool  `json:"can_edit"`
	IdleChoices               []int `json:"idle_choices,omitempty"`
}

// DeviceCode is POST /v1/device/codes.
type DeviceCode struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at,omitempty"`
	URL       string `json:"url,omitempty"`
}

// CreateVMRequest is the body of POST /v1/vms.
type CreateVMRequest struct {
	Name        string `json:"name,omitempty"`
	Region      string `json:"region"`
	Plan        string `json:"plan"`
	Image       string `json:"image"`
	AgentLogins bool   `json:"agent_logins"`
	Starter     string `json:"starter,omitempty"`
}
