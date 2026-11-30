package version

import "testing"

func TestChannelPredicates(t *testing.T) {
	cases := []struct {
		value                           string
		stable, beta, canary, local, ch bool
	}{
		{"v1.2.3", true, false, false, false, true},
		{"v0.0.0", true, false, false, false, true},
		{"v1.2.3-beta.0", false, true, false, false, true},
		{"v1.2.3-beta.12", false, true, false, false, true},
		{"v1.2.3-canary.57.abcdef1", false, false, true, false, true},
		{"dev-20261008T212116Z-99e13f0", false, false, false, true, false},
		{"v1.2.3-beta.01", false, false, false, false, false},
		{"v1.2.3-beta", false, false, false, false, false},
		{"v1.2.3-canary.57.abc", false, false, false, false, false},
		{"v1.2.3-canary.057.abcdef1", false, false, false, false, false},
		{"v1.2.3-rc.1", false, false, false, false, false},
		{"v01.2.3", false, false, false, false, false},
		{"", false, false, false, false, false},
	}
	for _, c := range cases {
		if IsStableRelease(c.value) != c.stable || IsBetaRelease(c.value) != c.beta ||
			IsCanaryRelease(c.value) != c.canary || IsLocalBuild(c.value) != c.local ||
			IsChannelRelease(c.value) != c.ch {
			t.Errorf("%q classified wrongly", c.value)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"v1.10.0", "v1.9.9", 1, true},
		{"v1.2.3", "v1.2.3", 0, true},
		{"v1.2.3-canary.9.abcdef1", "v1.2.3-beta.0", -1, true},
		{"v1.2.3-beta.9", "v1.2.3", -1, true},
		{"v1.2.3", "v1.2.3-canary.99.abcdef1", 1, true},
		{"v1.2.3-canary.10.abcdef1", "v1.2.3-canary.9.abcdef1", 1, true},
		{"v1.2.3-beta.2", "v1.2.3-beta.10", -1, true},
		{"v1.3.0-canary.1.abcdef1", "v1.2.9", 1, true},
		{"dev-20261103T060000Z-abcdef1", "dev-20261102T060000Z-abcdef1", 1, true},
		{"dev-20261102T060000Z-abcdef1", "dev-20261103T060000Z-abcdef1", -1, true},
		{"dev-20261103T060000Z-abcdef1", "v1.0.0", 0, false},
		{"v1.0.0", "dev-20261103T060000Z-abcdef1", 0, false},
		{"v2.0.0", "dev", 0, false},
		{"dev", "dev", 0, false},
	}
	for _, c := range cases {
		cmp, ok := CompareVersions(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("CompareVersions(%q, %q) = %d, %t; want %d, %t", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}
