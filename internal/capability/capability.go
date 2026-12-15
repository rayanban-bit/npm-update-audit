// Package capability finds what a package's code is able to do, as plain
// counts of recognisable patterns. It reports facts ("this file references
// ~/.npmrc"), never verdicts ("this file is malicious"). npm-update-audit compares the
// classes found in two versions of the same package, so patterns a package
// already had cancel out.
package capability

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Class is a kind of capability.
type Class string

// The classes npm-update-audit tracks.
const (
	Exec        Class = "exec"    // starts other programs
	Network     Class = "network" // opens connections or makes requests
	DynamicCode Class = "dynamic-code"
	Credentials Class = "credentials" // touches tokens, keys or credential files
	Hooks       Class = "global-hooks"
	Obfuscation Class = "obfuscation"
	Native      Class = "native-binary"
)

// All lists the classes in report order.
var All = []Class{Credentials, Obfuscation, Exec, Network, DynamicCode, Hooks, Native}

// Describe is a short human description of a class.
func Describe(c Class) string {
	switch c {
	case Exec:
		return "runs other programs (child_process, Bun.spawn)"
	case Network:
		return "makes network requests (http, https, net, fetch, WebSocket)"
	case DynamicCode:
		return "runs code built at runtime (eval, new Function, vm)"
	case Credentials:
		return "references credentials (.npmrc, SSH keys, cloud keys, tokens, whole process.env)"
	case Hooks:
		return "overrides global browser or runtime functions (fetch, XMLHttpRequest, wallets)"
	case Obfuscation:
		return "contains obfuscated code (javascript-obfuscator style names or dense hex escapes)"
	case Native:
		return "ships compiled native code (.node)"
	}
	return string(c)
}

type rule struct {
	class Class
	re    *regexp.Regexp
	// near, when set, must also match within nearWindow bytes of the hit.
	// It keeps a credential file name that is only listed (in a deny list,
	// an ignore list or docs) from counting as code that reads it.
	near *regexp.Regexp
}

const nearWindow = 160

// fileAccess is what reading a credential file from someone's home directory
// looks like: a home directory lookup or a file read near the file name.
var fileAccess = regexp.MustCompile(`homedir|(?i:\bhome\b)|USERPROFILE|APPDATA|~[/\\]|readFile|createReadStream|existsSync|readdir|\bcat\s|\bcp\s`)

func mod(names string) string {
	return `(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"](?:node:)?(?:` + names + `)['"]`
}

var rules = []rule{
	{Exec, regexp.MustCompile(mod(`child_process`)), nil},
	{Exec, regexp.MustCompile(`\bBun\.spawn(?:Sync)?\s*\(|\bDeno\.Command\s*\(|process\.binding\(\s*['"]spawn_sync['"]`), nil},

	{Network, regexp.MustCompile(mod(`https?|http2|net|tls|dgram|dns`)), nil},
	{Network, regexp.MustCompile(`\bfetch\s*\(\s*['"\x60]https?://`), nil},
	{Network, regexp.MustCompile(`\bnew\s+(?:XMLHttpRequest|WebSocket)\s*\(|navigator\.sendBeacon\s*\(`), nil},

	{DynamicCode, regexp.MustCompile(`(?:^|[^.\w$])eval\s*\(`), nil},
	{DynamicCode, regexp.MustCompile(`\bnew\s+Function\s*\(`), nil},
	{DynamicCode, regexp.MustCompile(mod(`vm`)), nil},

	{Credentials, regexp.MustCompile(`\.npmrc\b|\.git-credentials\b|\.netrc\b`), fileAccess},
	{Credentials, regexp.MustCompile(`\.ssh[/\\]|\bid_(?:rsa|ed25519|ecdsa)\b`), fileAccess},
	{Credentials, regexp.MustCompile(`\.aws[/\\]credentials|\.docker[/\\]config\.json|\.kube[/\\]config|gcloud[/\\](?:credentials|application_default)`), fileAccess},
	{Credentials, regexp.MustCompile(`\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS)\b`), nil},
	{Credentials, regexp.MustCompile(`JSON\.stringify\s*\(\s*process\.env\s*[,)]`), nil},
	{Credentials, regexp.MustCompile(`\btrufflehog\b|\bwallet\.dat\b|\bkeychain-db\b|Local\s?State['"]?.*Login\s?Data`), nil},

	{Hooks, regexp.MustCompile(`\b(?:window|globalThis|self)\.fetch\s*=[^=]`), nil},
	{Hooks, regexp.MustCompile(`XMLHttpRequest\.prototype\.(?:open|send)\s*=[^=]`), nil},
	{Hooks, regexp.MustCompile(`\bwindow\.ethereum\b|\bwindow\.solana\b`), nil},
}

var (
	obfName   = regexp.MustCompile(`\b_0x[0-9a-f]{4,6}\b`)
	hexEscape = regexp.MustCompile(`\\x[0-9a-fA-F]{2}`)
)

// Evidence points at one match.
type Evidence struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// Hit is everything found for one class.
type Hit struct {
	Class    Class      `json:"class"`
	Count    int        `json:"count"`
	Files    []string   `json:"files"`
	Evidence []Evidence `json:"evidence"`
}

// Profile is the capability summary of one package version.
type Profile map[Class]*Hit

// MaxEvidence is how many example locations a hit keeps.
const MaxEvidence = 3

// Scannable reports whether a file is code npm-update-audit looks inside.
func Scannable(p string) bool {
	lp := strings.ToLower(p)
	if strings.HasSuffix(lp, ".json") || strings.HasSuffix(lp, ".d.ts") || strings.HasSuffix(lp, ".map") {
		return false
	}
	if strings.HasSuffix(lp, ".node") || strings.HasSuffix(lp, ".wasm") {
		return false
	}
	return true
}

// Scan profiles a set of files keyed by path. Files with nil data are only
// checked by name (for native binaries).
func Scan(files map[string][]byte) Profile {
	prof := Profile{}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if strings.HasSuffix(strings.ToLower(p), ".node") {
			prof.add(Native, p, Evidence{File: p})
			continue
		}
		data := files[p]
		if data == nil || !Scannable(p) || looksBinary(data) {
			continue
		}
		ScanFile(prof, p, data)
	}
	return prof
}

// ScanFile adds one file's matches to prof.
func ScanFile(prof Profile, p string, data []byte) {
	for _, r := range rules {
		for _, loc := range r.re.FindAllIndex(data, 200) {
			if r.near != nil && !r.near.Match(data[max(0, loc[0]-nearWindow):min(len(data), loc[1]+nearWindow)]) {
				continue
			}
			prof.add(r.class, p, evidence(p, data, loc[0], loc[1]))
		}
	}
	if n := len(obfName.FindAllIndex(data, 101)); n >= 100 {
		loc := obfName.FindIndex(data)
		prof.add(Obfuscation, p, evidence(p, data, loc[0], loc[1]))
	} else if locs := hexEscape.FindAllIndex(data, 501); len(locs) >= 500 && density(data, len(locs)) {
		prof.add(Obfuscation, p, evidence(p, data, locs[0][0], locs[0][1]))
	}
}

// density: hex escapes make up a meaningful share of the file, not a few
// lookup tables in a large one.
func density(data []byte, n int) bool {
	return n*4*20 >= len(data)
}

func (prof Profile) add(c Class, file string, ev Evidence) {
	h := prof[c]
	if h == nil {
		h = &Hit{Class: c}
		prof[c] = h
	}
	h.Count++
	if len(h.Files) == 0 || h.Files[len(h.Files)-1] != file {
		if !containsStr(h.Files, file) {
			h.Files = append(h.Files, file)
		}
	}
	if len(h.Evidence) < MaxEvidence {
		h.Evidence = append(h.Evidence, ev)
	}
}

func evidence(file string, data []byte, start, end int) Evidence {
	line := bytes.Count(data[:start], []byte("\n")) + 1
	ls := bytes.LastIndexByte(data[:start], '\n') + 1
	le := bytes.IndexByte(data[end:], '\n')
	if le < 0 {
		le = len(data)
	} else {
		le += end
	}
	// Center a short window on the match so minified one-line files stay readable.
	from, to := start-30, end+40
	if from < ls {
		from = ls
	}
	if to > le {
		to = le
	}
	s := strings.Join(strings.Fields(string(data[from:to])), " ")
	if from > ls {
		s = "…" + s
	}
	if to < le {
		s += "…"
	}
	return Evidence{File: file, Line: line, Snippet: sanitize(s)}
}

// sanitize drops control characters so evidence cannot rewrite a terminal or
// break out of a markdown code span.
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '`':
			b.WriteRune('\'')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xe0000 && r <= 0xe007f):
			b.WriteRune('�')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len([]rune(out)) > 120 {
		out = string([]rune(out)[:120]) + "…"
	}
	return out
}

func looksBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// IsTestPath reports paths that are tests or examples; their matches are kept
// but labelled, since they do not run when the package is used.
func IsTestPath(p string) bool {
	parts := strings.Split(strings.ToLower(p), "/")
	for _, s := range parts[:len(parts)-1] {
		switch s {
		case "test", "tests", "__tests__", "spec", "example", "examples", "fixtures", "benchmark", "bench":
			return true
		}
	}
	base := path.Base(strings.ToLower(p))
	return strings.Contains(base, ".test.") || strings.Contains(base, ".spec.")
}
