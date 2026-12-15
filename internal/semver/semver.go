// Package semver implements the small subset of semantic-version ordering
// npm-update-audit needs to pair an old version with the new version that replaced it.
package semver

import (
	"strconv"
	"strings"
)

type version struct {
	nums [3]int
	pre  []string
	ok   bool
}

func parse(v string) version {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var out version
	core := v
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core = v[:i]
		out.pre = strings.Split(v[i+1:], ".")
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return out
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out
		}
		out.nums[i] = n
	}
	out.ok = true
	return out
}

// Compare returns -1, 0 or 1. Unparseable versions sort before valid ones and
// fall back to string comparison among themselves.
func Compare(a, b string) int {
	va, vb := parse(a), parse(b)
	switch {
	case !va.ok && !vb.ok:
		return strings.Compare(a, b)
	case !va.ok:
		return -1
	case !vb.ok:
		return 1
	}
	for i := 0; i < 3; i++ {
		if va.nums[i] != vb.nums[i] {
			if va.nums[i] < vb.nums[i] {
				return -1
			}
			return 1
		}
	}
	// A version without a prerelease ranks higher than one with.
	switch {
	case len(va.pre) == 0 && len(vb.pre) == 0:
		return 0
	case len(va.pre) == 0:
		return 1
	case len(vb.pre) == 0:
		return -1
	}
	for i := 0; i < len(va.pre) && i < len(vb.pre); i++ {
		if c := comparePre(va.pre[i], vb.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(va.pre) < len(vb.pre):
		return -1
	case len(va.pre) > len(vb.pre):
		return 1
	}
	return 0
}

func comparePre(a, b string) int {
	na, ea := strconv.Atoi(a)
	nb, eb := strconv.Atoi(b)
	switch {
	case ea == nil && eb == nil:
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		}
		return 0
	case ea == nil:
		return -1
	case eb == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// IsPrerelease reports whether v carries a prerelease tag.
func IsPrerelease(v string) bool {
	p := parse(v)
	return p.ok && len(p.pre) > 0
}

// Valid reports whether v parses as major.minor.patch.
func Valid(v string) bool { return parse(v).ok }
