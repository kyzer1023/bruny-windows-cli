package update

import (
	"regexp"
	"strings"
)

// The numeric identifiers in a prerelease, unlike build metadata, have no leading zeroes.
const (
	number = `0|[1-9][0-9]*`
	preID  = `(?:` + number + `|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)`
)

var semver = regexp.MustCompile(`^v?(` + number + `)\.(` + number + `)\.(` + number + `)(?:-(` + preID + `(?:\.` + preID + `)*))?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)

func isRelease(version string) bool {
	parts := semver.FindStringSubmatch(version)
	return parts != nil && parts[4] != "dev" && !strings.HasPrefix(parts[4], "dev.")
}

// releaseLess compares two valid release versions by SemVer precedence.
func releaseLess(a, b string) bool {
	x, y := semver.FindStringSubmatch(a), semver.FindStringSubmatch(b)
	for i := 1; i <= 3; i++ {
		if c := compareNumber(x[i], y[i]); c != 0 {
			return c < 0
		}
	}
	if x[4] == "" || y[4] == "" {
		return x[4] != "" && y[4] == ""
	}
	p, q := strings.Split(x[4], "."), strings.Split(y[4], ".")
	for i := 0; i < min(len(p), len(q)); i++ {
		if p[i] != q[i] {
			return compareIdentifier(p[i], q[i]) < 0
		}
	}
	return len(p) < len(q)
}

func compareIdentifier(a, b string) int {
	aNumeric := strings.Trim(a, "0123456789") == ""
	bNumeric := strings.Trim(b, "0123456789") == ""
	switch {
	case aNumeric && bNumeric:
		return compareNumber(a, b)
	case aNumeric:
		return -1
	case bNumeric:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func compareNumber(a, b string) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
