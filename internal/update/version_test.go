package update

import "testing"

func TestIsRelease(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"v0.6.3", true},
		{"1.2.3", true},
		{"v1.2.3-rc.1+build.001", true},
		{"dev", false},
		{"0.0.0-dev", false},
		{"v0.0.0-dev", false},
		{"fa4bc61", false},
		{"1.2", false},
		{"1.02.3", false},
		{"1.2.3-01", false},
		{"1.2.3-rc..1", false},
		{"1.2.3+", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := isRelease(tc.version); got != tc.want {
				t.Errorf("isRelease(%q) = %t, want %t", tc.version, got, tc.want)
			}
		})
	}
}

func TestReleasePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		a, b   string
		bNewer bool
	}{
		{"numeric minor", "v0.9.9", "v0.10.0", true},
		{"numeric patch", "v0.6.9", "v0.6.10", true},
		{"large major", "999999999999999999999.0.0", "1000000000000000000000.0.0", true},
		{"prerelease before stable", "v1.2.3-rc.1", "1.2.3", true},
		{"numeric prerelease", "v1.2.3-rc.9", "v1.2.3-rc.10", true},
		{"numeric identifier before text", "v1.2.3-999", "v1.2.3-alpha", true},
		{"shorter prerelease", "v1.2.3-alpha", "v1.2.3-alpha.1", true},
		{"alphabetic prerelease", "v1.2.3-alpha", "v1.2.3-beta", true},
		{"equal with optional v", "v1.2.3", "1.2.3", false},
		{"build metadata ignored", "v1.2.3+aaa", "v1.2.3+zzz", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if less, reverse := releaseLess(tc.a, tc.b), releaseLess(tc.b, tc.a); less != tc.bNewer || reverse {
				t.Errorf("releaseLess(%q, %q) = %t, want %t; reversed comparison = %t, want false", tc.a, tc.b, less, tc.bNewer, reverse)
			}
		})
	}
}
