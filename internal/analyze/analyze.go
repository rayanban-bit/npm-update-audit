// Package analyze compares two versions of one npm package and turns the
// differences into findings with a level.
package analyze

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rayanban-bit/npm-update-audit/internal/capability"
	"github.com/rayanban-bit/npm-update-audit/internal/lockfile"
	"github.com/rayanban-bit/npm-update-audit/internal/registry"
	"github.com/rayanban-bit/npm-update-audit/internal/tarball"
)

// Level orders how much attention a finding needs.
type Level int

// Levels, lowest first.
const (
	OK Level = iota
	Info
	Warn
	Fail
)

func (l Level) String() string {
	return [...]string{"OK", "INFO", "WARN", "FAIL"}[l]
}

// MarshalText makes levels readable in JSON.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// ParseLevel reads fail, warn, info or never.
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(s) {
	case "fail":
		return Fail, true
	case "warn":
		return Warn, true
	case "info":
		return Info, true
	case "never", "none":
		return Fail + 1, true
	}
	return OK, false
}

// Finding is one fact about a change.
type Finding struct {
	Level    Level                 `json:"level"`
	Code     string                `json:"code"`
	Message  string                `json:"message"`
	Evidence []capability.Evidence `json:"evidence,omitempty"`
}

// Result is everything npm-update-audit says about one package change.
type Result struct {
	Name         string    `json:"name"`
	OldVersion   string    `json:"old_version,omitempty"`
	NewVersion   string    `json:"new_version"`
	Kind         string    `json:"kind"` // updated, added
	Level        Level     `json:"level"`
	Published    time.Time `json:"published,omitempty"`
	OldPublisher string    `json:"old_publisher,omitempty"`
	NewPublisher string    `json:"new_publisher,omitempty"`
	Findings     []Finding `json:"findings"`
	Error        string    `json:"error,omitempty"`
}

func (r *Result) add(f Finding) {
	r.Findings = append(r.Findings, f)
	if f.Level > r.Level {
		r.Level = f.Level
	}
}

// Options tune the thresholds.
type Options struct {
	MinAge time.Duration // releases younger than this get a warning
	Now    time.Time
}

// Side is one version as npm-update-audit sees it.
type Side struct {
	Manifest  *registry.Manifest
	Package   *tarball.Package
	Published time.Time
	Missing   bool // the registry no longer serves this version
}

// lifecycle scripts npm runs on install, in order.
var lifecycle = []string{"preinstall", "install", "postinstall"}

// Compare produces the findings for old -> new. old may be nil for a newly
// added dependency.
func Compare(name, oldV, newV string, old, cur *Side, opt Options) *Result {
	r := &Result{Name: name, OldVersion: oldV, NewVersion: newV, Kind: "updated"}
	if old == nil {
		r.Kind = "added"
	}
	if cur == nil || cur.Missing || cur.Manifest == nil {
		r.add(Finding{Level: Fail, Code: "version-missing", Message: fmt.Sprintf("%s@%s is not on the registry any more; npm removes versions it finds malicious, and authors can unpublish recent ones, so find out which before installing", name, newV)})
		return r
	}
	r.Published = cur.Published
	r.NewPublisher = cur.Manifest.NpmUser.Name
	if old != nil && old.Manifest != nil {
		r.OldPublisher = old.Manifest.NpmUser.Name
	}

	compareScripts(r, old, cur)
	compareCapabilities(r, old, cur)
	compareContext(r, old, cur, opt)
	if cur.Package != nil && cur.Package.Truncated {
		r.add(Finding{Level: Info, Code: "truncated", Message: "package is larger than npm-update-audit's scan limits; some files were not scanned"})
	}
	sort.SliceStable(r.Findings, func(i, j int) bool { return r.Findings[i].Level > r.Findings[j].Level })
	return r
}

func scripts(s *Side) map[string]string {
	out := map[string]string{}
	if s == nil || s.Manifest == nil {
		return out
	}
	for _, k := range lifecycle {
		if v := strings.TrimSpace(s.Manifest.Scripts[k]); v != "" {
			out[k] = v
		}
	}
	// npm runs `node-gyp rebuild` for packages with a binding.gyp and no
	// install script of their own.
	if out["install"] == "" && out["preinstall"] == "" && s.Package != nil {
		if _, ok := s.Package.Files["binding.gyp"]; ok {
			out["install"] = implicitGyp
		}
	}
	return out
}

const implicitGyp = "node-gyp rebuild (implicit, from binding.gyp)"

// nativeBuild lists the standard tools that build or download a package's
// compiled addon on install. Switching between them is routine.
var nativeBuild = map[string]bool{
	"node-gyp": true, "node-gyp-build": true, "node-pre-gyp": true, "prebuild-install": true,
	"node-gyp-build-optional-packages": true, "cmake-js": true, "napi": true,
}

// onlyNativeBuild reports whether a command runs nothing but standard
// native-build tools, with no local files.
func onlyNativeBuild(cmd string) bool {
	set := commandSet(cmd)
	if len(set) == 0 {
		return false
	}
	for k := range set {
		switch {
		case strings.HasPrefix(k, "prog:"):
			if !nativeBuild[strings.TrimPrefix(k, "prog:")] {
				return false
			}
		case strings.ContainsAny(k, "/\\") || strings.HasSuffix(k, "js"):
			return false
		}
	}
	return len(scriptRefs(cmd)) == 0
}

func compareScripts(r *Result, old, cur *Side) {
	newS := scripts(cur)
	if old == nil {
		for _, k := range lifecycle {
			if v, ok := newS[k]; ok {
				r.add(Finding{Level: Warn, Code: "new-dependency-install-script", Message: fmt.Sprintf("new dependency runs a %s script on install: %q", k, short(v))})
				scanScriptFiles(r, cur, v, Warn)
			}
		}
		return
	}
	oldS := scripts(old)
	for _, k := range lifecycle {
		o, hadOld := oldS[k]
		n, hasNew := newS[k]
		switch {
		case hasNew && !hadOld:
			r.add(Finding{Level: Fail, Code: "install-script-added", Message: fmt.Sprintf("%s script added: %q", k, short(n))})
			scanScriptFiles(r, cur, n, Fail)
		case hasNew && o != n && !sameCommands(o, n) && onlyNativeBuild(o) && onlyNativeBuild(n):
			r.add(Finding{Level: Warn, Code: "install-script-build-tool-changed", Message: fmt.Sprintf("%s script switched native build tools: %q → %q", k, short(o), short(n))})
		case hasNew && o != n && !sameCommands(o, n):
			r.add(Finding{Level: Fail, Code: "install-script-changed", Message: fmt.Sprintf("%s script changed: %q → %q", k, short(o), short(n))})
			scanScriptFiles(r, cur, n, Fail)
		case hasNew:
			if o != n {
				r.add(Finding{Level: Info, Code: "install-script-reworded", Message: fmt.Sprintf("%s script reworded but runs the same programs and files: %q → %q", k, short(o), short(n))})
			}
			// Same command; did the file it runs change?
			for _, ref := range scriptRefs(n) {
				nf, ok1 := cur.Package.Resolve(ref)
				if !ok1 {
					continue
				}
				of, ok2 := old.Package.Resolve(ref)
				switch {
				case !ok2:
					r.add(Finding{Level: Fail, Code: "install-script-file-added", Message: fmt.Sprintf("%s runs %s, which did not exist in %s", k, nf.Path, r.OldVersion)})
				case of.Hash != nf.Hash:
					r.add(Finding{Level: Info, Code: "install-script-file-changed", Message: fmt.Sprintf("%s runs %s, whose content changed", k, nf.Path)})
				}
			}
		case hadOld && !hasNew:
			r.add(Finding{Level: Info, Code: "install-script-removed", Message: fmt.Sprintf("%s script removed", k)})
		}
	}
}

// sameCommands reports whether two script commands run the same programs and
// local files, ignoring shell glue such as "|| exit 0" or "|| true".
func sameCommands(a, b string) bool {
	sa, sb := commandSet(a), commandSet(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb[k] {
			return false
		}
	}
	return true
}

var (
	splitRe    = regexp.MustCompile(`\|\||&&|;|\|`)
	harmlessRe = regexp.MustCompile(`^(?:exit(?:\s+\d+)?|true|:|echo\b.*)$`)
)

func commandSet(cmd string) map[string]bool {
	if cmd == implicitGyp {
		cmd = "node-gyp rebuild"
	}
	set := map[string]bool{}
	for _, part := range splitRe.Split(cmd, -1) {
		part = strings.TrimSpace(strings.Trim(strings.TrimSpace(part), "()"))
		if part == "" || harmlessRe.MatchString(part) {
			continue
		}
		fields := strings.Fields(part)
		// skip leading env assignments like FOO=1
		for len(fields) > 0 && strings.Contains(fields[0], "=") && !strings.HasPrefix(fields[0], "-") {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		set["prog:"+fields[0]] = true
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				set["arg:"+strings.TrimPrefix(f, "./")] = true
			}
		}
	}
	return set
}

var refRe = regexp.MustCompile(`(?:^|[\s;&|(])((?:\./|\.\./)?[\w@.\-/]+\.(?:c|m)?js|\./[\w@.\-/]+)`)

// scriptRefs pulls the local files a script command runs.
func scriptRefs(cmd string) []string {
	var out []string
	for _, m := range refRe.FindAllStringSubmatch(cmd, -1) {
		ref := m[1]
		if strings.Contains(ref, "node_modules") {
			continue
		}
		out = append(out, ref)
	}
	return out
}

// scanScriptFiles reports what the files an install script runs can do.
func scanScriptFiles(r *Result, s *Side, cmd string, lvl Level) {
	if s.Package == nil {
		return
	}
	prof := capability.Profile{}
	for _, ref := range scriptRefs(cmd) {
		if f, ok := s.Package.Resolve(ref); ok && f.Data != nil {
			capability.ScanFile(prof, f.Path, f.Data)
		}
	}
	for _, c := range capability.All {
		if h := prof[c]; h != nil {
			l := Warn
			if c == capability.Credentials || c == capability.Obfuscation || c == capability.Network || c == capability.Exec {
				l = lvl
			}
			r.add(Finding{Level: l, Code: "install-script-" + string(c), Message: fmt.Sprintf("the install script %s (%s)", capability.Describe(c), matches(h.Count)), Evidence: h.Evidence})
		}
	}
}

func profile(s *Side) capability.Profile {
	if s == nil || s.Package == nil {
		return capability.Profile{}
	}
	files := map[string][]byte{}
	for p, f := range s.Package.Files {
		if capability.IsTestPath(p) {
			continue
		}
		files[p] = f.Data
	}
	return capability.Scan(files)
}

func compareCapabilities(r *Result, old, cur *Side) {
	if old == nil {
		// A new dependency has no earlier version to compare with; list its
		// sharpest capabilities as information only.
		p := profile(cur)
		for _, c := range []capability.Class{capability.Credentials, capability.Obfuscation} {
			if h := p[c]; h != nil {
				r.add(Finding{Level: Warn, Code: "new-dependency-" + string(c), Message: fmt.Sprintf("new dependency %s (%s)", capability.Describe(c), matches(h.Count)), Evidence: h.Evidence})
			}
		}
		return
	}
	op, np := profile(old), profile(cur)
	for _, c := range capability.All {
		nh := np[c]
		if nh == nil || op[c] != nil {
			continue
		}
		lvl := Warn
		if c == capability.Credentials || c == capability.Obfuscation {
			lvl = Fail
		}
		r.add(Finding{
			Level:    lvl,
			Code:     "new-capability-" + string(c),
			Message:  fmt.Sprintf("now %s; %s had none (%s in %s)", capability.Describe(c), r.OldVersion, matches(nh.Count), fileList(nh.Files)),
			Evidence: nh.Evidence,
		})
	}
}

func compareContext(r *Result, old, cur *Side, opt Options) {
	if !cur.Published.IsZero() && opt.MinAge > 0 {
		if age := opt.Now.Sub(cur.Published); age < opt.MinAge {
			r.add(Finding{Level: Warn, Code: "young-release", Message: fmt.Sprintf("published %s ago", humanDuration(age))})
		}
	}
	if old == nil || old.Manifest == nil {
		return
	}
	if o, n := old.Manifest.NpmUser.Name, cur.Manifest.NpmUser.Name; o != "" && n != "" && o != n {
		r.add(Finding{Level: Info, Code: "publisher-changed", Message: fmt.Sprintf("published by %s; %s was published by %s", n, r.OldVersion, o)})
	}
	if old.Manifest.HasProvenance() && !cur.Manifest.HasProvenance() {
		r.add(Finding{Level: Warn, Code: "provenance-dropped", Message: fmt.Sprintf("%s had a provenance attestation; this version has none", r.OldVersion)})
	}
}

func fileList(fs []string) string {
	if len(fs) <= 2 {
		return strings.Join(fs, ", ")
	}
	return fmt.Sprintf("%s, %s and %d more", fs[0], fs[1], len(fs)-2)
}

func short(s string) string {
	if len(s) > 100 {
		return s[:100] + "…"
	}
	return s
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// Fetcher loads one side of a comparison from the registry.
type Fetcher struct {
	Client *registry.Client
}

// Load fetches metadata and tarball for name@version. lockIntegrity is what
// the lockfile pinned, if known.
func (f *Fetcher) Load(ctx context.Context, name, version, lockIntegrity string) (*Side, error) {
	doc, m, err := f.Client.Version(ctx, name, version)
	if err != nil {
		if isNotFound(err) {
			return &Side{Missing: true}, nil
		}
		return nil, err
	}
	s := &Side{Manifest: m}
	if t, ok := doc.Published(version); ok {
		s.Published = t
	}
	if lockIntegrity != "" && m.Dist.Integrity != "" && !sameSRI(lockIntegrity, m.Dist.Integrity) {
		return nil, &IntegrityError{Name: name, Version: version, Lock: lockIntegrity, Registry: m.Dist.Integrity}
	}
	data, err := f.Client.Tarball(ctx, m, lockIntegrity)
	if err != nil {
		return nil, err
	}
	pkg, err := tarball.Read(data)
	if err != nil {
		return nil, fmt.Errorf("%s@%s: %w", name, version, err)
	}
	s.Package = pkg
	return s, nil
}

// IntegrityError means the lockfile pins different bytes than the registry
// now serves for the same version.
type IntegrityError struct{ Name, Version, Lock, Registry string }

func (e *IntegrityError) Error() string {
	return fmt.Sprintf("%s@%s: the lockfile pins integrity %s but the registry serves %s", e.Name, e.Version, short(e.Lock), short(e.Registry))
}

func isNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), registry.ErrNotFound.Error())
}

// sameSRI reports whether two SRI strings share a sha512 value.
func sameSRI(a, b string) bool {
	pick := func(s string) string {
		for _, p := range strings.Fields(s) {
			if strings.HasPrefix(p, "sha512-") {
				return p
			}
		}
		return ""
	}
	pa, pb := pick(a), pick(b)
	if pa == "" || pb == "" {
		return true // nothing comparable; the tarball checksum check still runs
	}
	return pa == pb
}

// Run analyses every change with bounded concurrency, keeping input order.
func Run(ctx context.Context, f *Fetcher, changes []lockfile.Change, opt Options, workers int, progress func(done, total int)) []*Result {
	if workers < 1 {
		workers = 1
	}
	results := make([]*Result, len(changes))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	finished := 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = one(ctx, f, changes[i], opt)
				mu.Lock()
				finished++
				if progress != nil {
					progress(finished, len(changes))
				}
				mu.Unlock()
			}
		}()
	}
	for i := range changes {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

func one(ctx context.Context, f *Fetcher, c lockfile.Change, opt Options) *Result {
	errResult := func(err error) *Result {
		r := &Result{Name: c.Name, OldVersion: c.OldVersion, NewVersion: c.NewVersion, Kind: c.Kind(), Error: err.Error()}
		r.add(Finding{Level: Warn, Code: "not-checked", Message: "could not be checked: " + err.Error()})
		return r
	}
	cur, err := f.Load(ctx, c.Name, c.NewVersion, c.Integrity)
	var ie *IntegrityError
	if errors.As(err, &ie) {
		r := &Result{Name: c.Name, OldVersion: c.OldVersion, NewVersion: c.NewVersion, Kind: c.Kind()}
		r.add(Finding{Level: Fail, Code: "integrity-mismatch", Message: "the lockfile pins different package contents than the registry serves for this version"})
		return r
	}
	if err != nil {
		return errResult(err)
	}
	var old *Side
	if c.OldVersion != "" {
		old, err = f.Load(ctx, c.Name, c.OldVersion, "")
		if err != nil {
			return errResult(err)
		}
		if old.Missing {
			old = nil // compare as if new, but say why
			r := Compare(c.Name, c.OldVersion, c.NewVersion, nil, cur, opt)
			r.Kind = "updated"
			r.add(Finding{Level: Info, Code: "old-version-missing", Message: fmt.Sprintf("%s is no longer on the registry, so there is nothing to compare against", c.OldVersion)})
			return r
		}
	}
	return Compare(c.Name, c.OldVersion, c.NewVersion, old, cur, opt)
}

func matches(n int) string {
	if n == 1 {
		return "1 match"
	}
	return fmt.Sprintf("%d matches", n)
}
