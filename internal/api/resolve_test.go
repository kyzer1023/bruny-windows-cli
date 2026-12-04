package api

import (
	"encoding/json"
	"testing"
)

func TestResolveVM(t *testing.T) {
	vms := []VM{
		{ID: "7f2d4a00-0000-4000-8000-00000000000a", Name: "alpha", DesiredState: "running"},
		{ID: "7f2d9999-0000-4000-8000-000000000000", Name: "beta", DesiredState: "running"},
		{ID: "11111111-0000-4000-8000-000000000000", Name: "7f2d", DesiredState: "running"},
		{ID: "22222222-0000-4000-8000-000000000000", Name: "gone", DesiredState: "deleted"},
	}
	cases := []struct {
		ref, want, code string
	}{
		{"alpha", "alpha", ""},
		{"7f2d4a00", "alpha", ""},
		{"7F2D4A00-0000-4000-8000-00000000000A", "alpha", ""},
		{"7f2d", "7f2d", ""}, // an exact name wins over an id prefix
		{"7f2d4", "alpha", ""},
		{"7f", "", "ambiguous_ref"},
		{"gone", "", "not_found"},
		{"zzz", "", "not_found"},
		{"", "", "not_found"},
	}
	for _, c := range cases {
		v, err := ResolveVM(vms, c.ref)
		if c.code != "" {
			if !IsCode(err, c.code) {
				t.Errorf("%q: err = %v, want %s", c.ref, err, c.code)
			}
			continue
		}
		if err != nil || v.Name != c.want {
			t.Errorf("%q: got %v %v, want %s", c.ref, v, err, c.want)
		}
	}
}

func TestResolvePlan(t *testing.T) {
	// The live catalogue of 2026-12-04, in server order.
	var plans []Plan
	_ = json.Unmarshal([]byte(`[
	 {"id":"tiny-headless","name":"Tiny","available":false},
	 {"id":"tiny","name":"Tiny","available":false},
	 {"id":"tiny-2g","name":"Tiny","available":true,"headless":true},
	 {"id":"tiny-headless-2g","name":"Tiny","available":false},
	 {"id":"default-4g","name":"Small","available":true},
	 {"id":"default","name":"Default","available":false},
	 {"id":"default-6gb","name":"Default","available":false},
	 {"id":"medium-8g","name":"Medium","available":true},
	 {"id":"medium","name":"Medium","available":false},
	 {"id":"medium-12gb","name":"Medium","available":false},
	 {"id":"large-16","name":"Large","available":true}]`), &plans)
	cases := map[string]string{
		"": "default-4g", "small": "default-4g", "SMALL": "default-4g", "tiny": "tiny-2g",
		"medium": "medium-8g", "large": "large-16", "medium-8g": "medium-8g",
	}
	for in, want := range cases {
		got, err := ResolvePlan(plans, in)
		if err != nil || got != want {
			t.Errorf("ResolvePlan(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"huge", "default-6gb", "medium-12gb"} {
		if _, err := ResolvePlan(plans, bad); !IsCode(err, "invalid_plan") {
			t.Errorf("ResolvePlan(%q) err = %v", bad, err)
		}
	}
	// "Default" stands in for small only when no plan is named Small.
	legacy := []Plan{{ID: "default", Name: "Default", Available: true}}
	if got, _ := ResolvePlan(legacy, "small"); got != "default" {
		t.Errorf("legacy small = %q", got)
	}
}

func TestResolveRegionAndImage(t *testing.T) {
	regions := []Region{{ID: "kul1", Available: true}, {ID: "sgp1", Available: false}}
	if r, _ := ResolveRegion(regions, ""); r != "kul1" {
		t.Errorf("default region = %q", r)
	}
	if _, err := ResolveRegion(regions, "sgp1"); !IsCode(err, "invalid_region") {
		t.Errorf("unavailable region: %v", err)
	}
	images := []Image{{ID: "debian-13-desktop"}}
	if im, _ := ResolveImage(images, ""); im != "debian-13-desktop" {
		t.Errorf("default image = %q", im)
	}
	if _, err := ResolveImage(images, "ubuntu"); !IsCode(err, "invalid_image") {
		t.Errorf("bad image: %v", err)
	}
}

func TestDisplayStatus(t *testing.T) {
	s := func(v string) *string { return &v }
	cases := []struct {
		vm   VM
		want string
	}{
		{VM{Status: "running", DesiredState: "running"}, "running"},
		{VM{Status: "stopped", DesiredState: "stopped", PausedReason: s("user")}, "paused"},
		{VM{Status: "stopped", DesiredState: "stopped", PausedReason: s("idle")}, "paused (idle)"},
		{VM{Status: "creating", DesiredState: "running"}, "creating → running"},
		{VM{Status: "running", DesiredState: "stopped"}, "running → paused"},
		{VM{Status: "error", DesiredState: "running"}, "error"},
	}
	for _, c := range cases {
		if got := c.vm.DisplayStatus(); got != c.want {
			t.Errorf("%s/%s: %q, want %q", c.vm.Status, c.vm.DesiredState, got, c.want)
		}
	}
}

func TestOperationStates(t *testing.T) {
	for _, c := range []struct {
		op              Operation
		pending, failed bool
		msg             string
	}{
		{Operation{Status: "queued"}, true, false, ""},
		{Operation{Status: "running"}, true, false, ""},
		{Operation{Status: "succeeded"}, false, false, ""},
		{Operation{Status: "done", Error: json.RawMessage(`null`)}, false, false, ""},
		{Operation{Status: "failed", Error: json.RawMessage(`"boom"`)}, false, true, "boom"},
		{Operation{Status: "done", Error: json.RawMessage(`{"code":"x","message":"bad"}`)}, false, true, "bad"},
		{Operation{Status: "cancelled"}, false, true, ""},
	} {
		if c.op.Pending() != c.pending || c.op.Failed() != c.failed || c.op.ErrorMessage() != c.msg {
			t.Errorf("%+v: pending=%v failed=%v msg=%q", c.op, c.op.Pending(), c.op.Failed(), c.op.ErrorMessage())
		}
	}
}
