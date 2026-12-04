package api

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// NameRE is the machine-name rule the dashboard enforces.
var NameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ResolveVM finds the machine a user means by ref: an exact name, an exact
// id, or a unique prefix of an id (SPEC §1). Deleted machines are ignored.
// The REST API only accepts full ids, so this runs on the client.
func ResolveVM(vms []VM, ref string) (*VM, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, &Error{Code: "not_found", Message: "name a machine"}
	}
	live := make([]*VM, 0, len(vms))
	for i := range vms {
		if vms[i].DesiredState == "deleted" || vms[i].DeletedAt != nil {
			continue
		}
		live = append(live, &vms[i])
	}
	for _, v := range live {
		if v.Name == ref {
			return v, nil
		}
	}
	lref := strings.ToLower(ref)
	for _, v := range live {
		if strings.ToLower(v.ID) == lref {
			return v, nil
		}
	}
	var matches []*VM
	for _, v := range live {
		if strings.HasPrefix(strings.ToLower(v.ID), lref) {
			matches = append(matches, v)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return nil, &Error{Status: 404, Code: "not_found", Message: fmt.Sprintf("there is no machine called %q. \"bruny list\" shows them", ref)}
	default:
		names := make([]string, len(matches))
		for i, m := range matches {
			names[i] = m.Name
		}
		sort.Strings(names)
		return nil, &Error{Status: 409, Code: "ambiguous_ref", Message: fmt.Sprintf("%q matches more than one machine (%s); use more of the id or the name", ref, strings.Join(names, ", "))}
	}
}

// SizeClasses are the --size words.
var SizeClasses = []string{"tiny", "small", "medium", "large"}

// ResolvePlan maps --size to a plan id (SPEC §2.4, G-3). size is a class
// word or an exact plan id; an empty size means "small".
func ResolvePlan(plans []Plan, size string) (string, error) {
	size = strings.ToLower(strings.TrimSpace(size))
	if size == "" {
		size = "small"
	}
	match := func(class string) string {
		for _, p := range plans {
			if p.Available && strings.ToLower(p.Name) == class {
				return p.ID
			}
		}
		return ""
	}
	// Class words win over plan ids: the live catalogue has unavailable
	// legacy plans whose ids are "tiny" and "medium".
	if slices.Contains(SizeClasses, size) {
		if id := match(size); id != "" {
			return id, nil
		}
		if size == "small" {
			if id := match("default"); id != "" {
				return id, nil
			}
		}
	}
	for _, p := range plans {
		if p.ID == size {
			if !p.Available {
				return "", &Error{Code: "invalid_plan", Message: fmt.Sprintf("the %s type is not available right now. Choose one of: %s", p.ID, availablePlanList(plans))}
			}
			return p.ID, nil
		}
	}
	return "", &Error{Code: "invalid_plan", Message: fmt.Sprintf("there is no %q size available. Choose %s, or a type: %s", size, strings.Join(SizeClasses, ", "), availablePlanList(plans))}
}

func availablePlanList(plans []Plan) string {
	var ids []string
	for _, p := range plans {
		if p.Available {
			ids = append(ids, p.ID)
		}
	}
	if len(ids) == 0 {
		return "(none)"
	}
	return strings.Join(ids, ", ")
}

// PlanClass returns the plan's size word for display ("Small"), falling back
// to the id.
func PlanClass(plans []Plan, id string) string {
	for _, p := range plans {
		if p.ID == id && p.Name != "" {
			return p.Name
		}
	}
	return id
}

// ResolveRegion returns want if it is available, or the first available
// region when want is empty.
func ResolveRegion(regions []Region, want string) (string, error) {
	var avail []string
	for _, r := range regions {
		if r.Available {
			avail = append(avail, r.ID)
		}
		if want != "" && r.ID == want {
			if r.Available {
				return r.ID, nil
			}
		}
	}
	if want == "" && len(avail) > 0 {
		return avail[0], nil
	}
	if len(avail) == 0 {
		return "", &Error{Code: "invalid_region", Message: "no region is available right now"}
	}
	return "", &Error{Code: "invalid_region", Message: fmt.Sprintf("region %q is not available. Choose one of: %s", want, strings.Join(avail, ", "))}
}

// ResolveImage returns want if it exists, or the first image when empty.
func ResolveImage(images []Image, want string) (string, error) {
	var ids []string
	for _, im := range images {
		if want != "" && im.ID == want {
			return im.ID, nil
		}
		ids = append(ids, im.ID)
	}
	if want == "" && len(ids) > 0 {
		return ids[0], nil
	}
	if len(ids) == 0 {
		return "", &Error{Code: "invalid_image", Message: "no image is available right now"}
	}
	return "", &Error{Code: "invalid_image", Message: fmt.Sprintf("there is no image %q. Choose one of: %s", want, strings.Join(ids, ", "))}
}
