package semver

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.1", -1},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0-beta.2", "2.0.0-beta.10", -1},
		{"2.0.0-rc.1", "2.0.0", -1},
		{"1.2.3", "1.2.3", 0},
		{"1.2.3+build", "1.2.3", 0},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
