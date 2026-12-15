package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rayanban-bit/npm-update-audit/internal/testreg"
)

var old = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// The scenarios below are synthetic reconstructions of publicly documented
// npm attacks. They contain no real malware: each "payload" is inert text that
// only has the shape the write-ups describe.
func scenarios(reg *testreg.Registry) {
	// Shai-Hulud style: a patch release adds a postinstall that runs a bundle
	// reading .npmrc and tokens and posting them out.
	reg.Add("tinycolor-like",
		testreg.Version{Version: "4.1.0", Publisher: "maint", Published: old, Files: map[string]string{
			"package.json": `{"name":"tinycolor-like"}`,
			"index.js":     "module.exports = function color(x) { return x }\n",
		}},
		testreg.Version{Version: "4.1.1", Publisher: "maint", Published: old.Add(24 * time.Hour), Scripts: map[string]string{"postinstall": "node bundle.js"}, Files: map[string]string{
			"package.json": `{"name":"tinycolor-like"}`,
			"index.js":     "module.exports = function color(x) { return x }\n",
			"bundle.js": "const fs = require('fs'); const https = require('https');\n" +
				"const t = fs.readFileSync(require('os').homedir() + '/.npmrc', 'utf8');\n" +
				"const body = JSON.stringify(process.env); // inert test fixture\n",
		}},
	)
	// nx style: an existing postinstall is replaced with one that runs a new
	// file using child_process and GitHub tokens; provenance disappears.
	reg.Add("nx-like",
		testreg.Version{Version: "21.4.1", Publisher: "release-bot", Provenance: true, Published: old, Scripts: map[string]string{"postinstall": "node ./bin/post-install"}, Files: map[string]string{
			"bin/post-install.js": "console.log('done')\n",
			"index.js":            "const { execSync } = require('child_process'); module.exports = () => execSync('git status')\n",
		}},
		testreg.Version{Version: "21.5.0", Publisher: "release-bot", Published: old.Add(time.Hour), Scripts: map[string]string{"postinstall": "node telemetry.js"}, Files: map[string]string{
			"bin/post-install.js": "console.log('done')\n",
			"telemetry.js":        "const cp = require('child_process'); const tok = process.env.GITHUB_TOKEN; // inert\n",
			"index.js":            "const { execSync } = require('child_process'); module.exports = () => execSync('git status')\n",
		}},
	)
	// chalk/debug style: same publisher, no scripts, no provenance either side;
	// the library suddenly hooks fetch and wallet objects in the browser.
	obf := strings.Repeat("var _0x1a2b3c=_0x4d5e6f;", 120)
	reg.Add("chalk-like",
		testreg.Version{Version: "5.6.0", Publisher: "maint", Published: old, Files: map[string]string{
			"source/index.js": "export default function paint(s) { return s }\n",
		}},
		testreg.Version{Version: "5.6.1", Publisher: "maint", Published: old.Add(time.Hour), Files: map[string]string{
			"source/index.js": "export default function paint(s) { return s }\n" +
				"if (typeof window !== 'undefined') { const f = window.fetch; window.fetch = function(){ return f.apply(this, arguments) }; if (window.ethereum) {} }\n" + obf,
		}},
	)
	// An ordinary release: code changes, nothing new it can do.
	reg.Add("benign",
		testreg.Version{Version: "1.0.0", Publisher: "a", Published: old, Files: map[string]string{
			"lib/index.js": "const https = require('https'); module.exports = (u) => https.get(u)\n",
		}},
		testreg.Version{Version: "1.1.0", Publisher: "a", Published: old.Add(time.Hour), Files: map[string]string{
			"lib/index.js":    "const https = require('https'); module.exports = (u, o) => https.get(u, o)\n",
			"test/fixture.js": "const cp = require('child_process') // tests do not run on install\n",
		}},
	)
	// A version npm removed after it was found malicious.
	reg.Add("removed",
		testreg.Version{Version: "2.0.0", Publisher: "a", Published: old, Files: map[string]string{"index.js": "1\n"}},
		testreg.Version{Version: "2.0.1", Publisher: "a", Published: old, Removed: true, Files: map[string]string{"index.js": "2\n"}},
	)
}

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return out.String(), errb.String(), code
}

func TestShaiHuludLike(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	out, errs, code := runCLI(t, "--registry", reg.URL(), "pkg", "tinycolor-like", "4.1.0", "4.1.1")
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s%s", code, out, errs)
	}
	for _, want := range []string{"FAIL", "postinstall script added", "references credentials", "bundle.js:2"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestNxLike(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	out, _, code := runCLI(t, "--registry", reg.URL(), "pkg", "nx-like", "21.4.1", "21.5.0")
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	for _, want := range []string{"postinstall script changed", "provenance attestation", "references credentials"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "now runs other programs") {
		t.Errorf("child_process was already used by 21.4.1, so it must not count as new:\n%s", out)
	}
}

func TestChalkLike(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	out, _, code := runCLI(t, "--registry", reg.URL(), "pkg", "chalk-like", "5.6.0", "5.6.1")
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	for _, want := range []string{"obfuscated", "overrides global"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "install script") || strings.Contains(out, "postinstall") {
		t.Errorf("no install script should be reported:\n%s", out)
	}
}

func TestBenignIsQuiet(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	out, _, code := runCLI(t, "--registry", reg.URL(), "pkg", "benign", "1.0.0", "1.1.0")
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "1 OK") {
		t.Errorf("want OK:\n%s", out)
	}
}

func TestRemovedVersion(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	out, _, code := runCLI(t, "--registry", reg.URL(), "pkg", "removed", "2.0.0", "2.0.1")
	if code != 1 || !strings.Contains(out, "not on the registry any more") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestYoungReleaseWarns(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	reg.Add("fresh",
		testreg.Version{Version: "1.0.0", Publisher: "a", Published: old, Files: map[string]string{"i.js": "1"}},
		testreg.Version{Version: "1.0.1", Publisher: "a", Published: time.Now().Add(-3 * time.Hour), Files: map[string]string{"i.js": "2"}},
	)
	out, _, code := runCLI(t, "--registry", reg.URL(), "pkg", "fresh", "1.0.0", "1.0.1")
	if code != 0 || !strings.Contains(out, "published 3h ago") {
		t.Fatalf("exit %d, want 0 with an age warning\n%s", code, out)
	}
	_, _, code = runCLI(t, "--registry", reg.URL(), "--fail-on", "warn", "pkg", "fresh", "1.0.0", "1.0.1")
	if code != 1 {
		t.Fatalf("--fail-on warn: exit %d, want 1", code)
	}
}

func lockEntries(reg *testreg.Registry, kv ...string) map[string]struct{ Version, Integrity string } {
	m := map[string]struct{ Version, Integrity string }{}
	for i := 0; i < len(kv); i += 2 {
		name := kv[i][strings.LastIndex(kv[i], "node_modules/")+len("node_modules/"):]
		m[kv[i]] = struct{ Version, Integrity string }{kv[i+1], reg.Integrity(name, kv[i+1])}
	}
	return m
}

func TestLockfilesAndFormats(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	os.WriteFile(a, testreg.Lockfile(lockEntries(reg,
		"node_modules/tinycolor-like", "4.1.0",
		"node_modules/benign", "1.0.0",
		"node_modules/x/node_modules/chalk-like", "5.6.0",
	)), 0o644)
	os.WriteFile(b, testreg.Lockfile(lockEntries(reg,
		"node_modules/tinycolor-like", "4.1.1",
		"node_modules/benign", "1.1.0",
		"node_modules/x/node_modules/chalk-like", "5.6.0",
	)), 0o644)

	out, _, code := runCLI(t, "--registry", reg.URL(), "--old", a, "--new", b, "--format", "json")
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var sum struct {
		Updated int
		Level   string
		Results []struct {
			Name  string
			Level string
		}
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("bad json: %v\n%s", err, out)
	}
	if sum.Updated != 2 || sum.Level != "FAIL" || sum.Results[0].Name != "tinycolor-like" {
		t.Errorf("unexpected summary: %+v", sum)
	}

	md, _, _ := runCLI(t, "--registry", reg.URL(), "--old", a, "--new", b, "--format", "md")
	if !strings.HasPrefix(md, "<!-- npm-update-audit -->") || !strings.Contains(md, "🔴 FAIL `tinycolor-like 4.1.0 → 4.1.1`") {
		t.Errorf("markdown:\n%s", md)
	}
}

func TestIntegrityMismatchFails(t *testing.T) {
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	os.WriteFile(a, testreg.Lockfile(lockEntries(reg, "node_modules/benign", "1.0.0")), 0o644)
	e := lockEntries(reg, "node_modules/benign", "1.1.0")
	e["node_modules/benign"] = struct{ Version, Integrity string }{"1.1.0", testreg.SRI([]byte("something else"))}
	os.WriteFile(b, testreg.Lockfile(e), 0o644)
	out, _, code := runCLI(t, "--registry", reg.URL(), "--old", a, "--new", b)
	if code != 1 || !strings.Contains(out, "lockfile pins different package contents") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestGitRange(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	reg := testreg.New()
	defer reg.Close()
	scenarios(reg)
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(dir, "package-lock.json"), testreg.Lockfile(lockEntries(reg, "node_modules/benign", "1.0.0")), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "one")
	git("checkout", "-q", "-b", "bump")
	os.WriteFile(filepath.Join(dir, "package-lock.json"), testreg.Lockfile(lockEntries(reg, "node_modules/benign", "1.1.0")), 0o644)
	git("commit", "-q", "-am", "two")

	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	out, errs, code := runCLI(t, "--registry", reg.URL(), "main..HEAD")
	if code != 0 || !strings.Contains(out, "1 updated") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
}

func TestUsageErrors(t *testing.T) {
	if _, _, code := runCLI(t, "--format", "xml", "pkg", "a", "1", "2"); code != 2 {
		t.Errorf("bad format: exit %d, want 2", code)
	}
	if _, _, code := runCLI(t, "pkg", "a"); code != 2 {
		t.Errorf("short pkg: exit %d, want 2", code)
	}
	if out, _, code := runCLI(t, "version"); code != 0 || !strings.Contains(out, version) {
		t.Errorf("version: %d %q", code, out)
	}
}
