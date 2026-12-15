// Package lockfile reads npm package-lock.json (lockfileVersion 2 and 3) and
// computes which registry packages a change added, removed or moved to a new
// version.
package lockfile

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/rayanban-bit/npm-update-audit/internal/semver"
)

// Entry is one installed copy of a registry package.
type Entry struct {
	Name      string
	Version   string
	Integrity string
	Path      string // install path inside node_modules, e.g. node_modules/a/node_modules/b
}

// Lockfile is the parsed set of registry packages a lockfile installs.
type Lockfile struct {
	Version int
	Entries []Entry
	Skipped []string // non-registry entries (git, file, link), by path
}

type rawPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Resolved  string `json:"resolved"`
	Integrity string `json:"integrity"`
	Link      bool   `json:"link"`
}

type rawLock struct {
	LockfileVersion int                   `json:"lockfileVersion"`
	Packages        map[string]rawPackage `json:"packages"`
}

// Parse reads a package-lock.json or npm-shrinkwrap.json document.
func Parse(data []byte) (*Lockfile, error) {
	var raw rawLock
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("not a valid package-lock.json: %w", err)
	}
	if raw.LockfileVersion < 2 || raw.Packages == nil {
		return nil, fmt.Errorf("lockfileVersion %d is not supported; npm-update-audit reads lockfileVersion 2 and 3 (npm 7 and later). Run `npm install --lockfile-version 3` to upgrade", raw.LockfileVersion)
	}
	lf := &Lockfile{Version: raw.LockfileVersion}
	for path, p := range raw.Packages {
		if path == "" {
			continue // the root project itself
		}
		name := p.Name
		if name == "" {
			name = nameFromPath(path)
		}
		if name == "" {
			continue
		}
		if p.Link || p.Version == "" || !isRegistry(p) {
			lf.Skipped = append(lf.Skipped, path)
			continue
		}
		lf.Entries = append(lf.Entries, Entry{Name: name, Version: p.Version, Integrity: p.Integrity, Path: path})
	}
	sort.Slice(lf.Entries, func(i, j int) bool { return lf.Entries[i].Path < lf.Entries[j].Path })
	sort.Strings(lf.Skipped)
	return lf, nil
}

// nameFromPath turns node_modules/a/node_modules/@s/b into @s/b. Paths that do
// not live under node_modules (workspace members) return "".
func nameFromPath(path string) string {
	i := strings.LastIndex(path, "node_modules/")
	if i < 0 {
		return ""
	}
	return path[i+len("node_modules/"):]
}

func isRegistry(p rawPackage) bool {
	if p.Resolved == "" {
		// npm omits resolved for some bundled or deduped entries; trust the
		// version when it is a plain semver.
		return semver.Valid(p.Version)
	}
	r := p.Resolved
	if strings.HasPrefix(r, "git") || strings.HasPrefix(r, "file:") || strings.HasPrefix(r, "link:") {
		return false
	}
	return (strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://")) && strings.HasSuffix(r, ".tgz") && semver.Valid(p.Version)
}

// Change is one package whose installed versions differ between two lockfiles.
type Change struct {
	Name       string
	OldVersion string // empty when the package is newly added
	NewVersion string
	Integrity  string // the integrity the new lockfile pinned
}

// Kind returns "added" or "updated".
func (c Change) Kind() string {
	if c.OldVersion == "" {
		return "added"
	}
	return "updated"
}

// Diff holds the result of comparing two lockfiles.
type Diff struct {
	Changes []Change
	Removed []Entry // versions that disappeared without a replacement
}

// Compare pairs every version that appears in next but not in prev with the
// version it most likely replaced: the highest older version of the same
// package that prev installed, or else the highest version prev installed.
func Compare(prev, next *Lockfile) Diff {
	oldVers := versionsByName(prev)
	newVers := versionsByName(next)
	integrity := map[string]string{}
	for _, e := range next.Entries {
		integrity[e.Name+"@"+e.Version] = e.Integrity
	}

	var d Diff
	names := make([]string, 0, len(newVers))
	for n := range newVers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		olds := oldVers[name]
		for _, v := range newVers[name] {
			if contains(olds, v) {
				continue
			}
			d.Changes = append(d.Changes, Change{
				Name:       name,
				OldVersion: predecessor(olds, v),
				NewVersion: v,
				Integrity:  integrity[name+"@"+v],
			})
		}
	}
	for _, e := range prev.Entries {
		if !contains(newVers[e.Name], e.Version) && len(newVers[e.Name]) == 0 {
			d.Removed = append(d.Removed, e)
		}
	}
	d.Removed = dedupe(d.Removed)
	return d
}

func versionsByName(lf *Lockfile) map[string][]string {
	m := map[string][]string{}
	for _, e := range lf.Entries {
		if !contains(m[e.Name], e.Version) {
			m[e.Name] = append(m[e.Name], e.Version)
		}
	}
	for n := range m {
		sort.Slice(m[n], func(i, j int) bool { return semver.Compare(m[n][i], m[n][j]) < 0 })
	}
	return m
}

func predecessor(olds []string, v string) string {
	if len(olds) == 0 {
		return ""
	}
	best := ""
	for _, o := range olds {
		if semver.Compare(o, v) < 0 {
			best = o // olds is sorted ascending, so the last one wins
		}
	}
	if best == "" {
		best = olds[len(olds)-1] // a downgrade: compare against the highest old
	}
	return best
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func dedupe(es []Entry) []Entry {
	seen := map[string]bool{}
	var out []Entry
	for _, e := range es {
		k := e.Name + "@" + e.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}
