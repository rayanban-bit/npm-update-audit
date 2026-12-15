package capability

import "testing"

func classes(src string) map[Class]bool {
	p := Scan(map[string][]byte{"x.js": []byte(src)})
	out := map[Class]bool{}
	for c := range p {
		out[c] = true
	}
	return out
}

func TestDetects(t *testing.T) {
	cases := map[string]Class{
		`const cp = require("child_process")`:            Exec,
		`import { spawn } from 'node:child_process'`:     Exec,
		`const h = require('https')`:                     Network,
		`await fetch("https://webhook.site/x")`:          Network,
		`new WebSocket(u)`:                               Network,
		`eval(code)`:                                     DynamicCode,
		`const f = new Function("a", body)`:              DynamicCode,
		`fs.readFileSync(home + "/.npmrc")`:              Credentials,
		`path.join(home, ".ssh/id_rsa")`:                 Credentials,
		`const t = process.env.NPM_TOKEN`:                Credentials,
		`send(JSON.stringify(process.env))`:              Credentials,
		`window.fetch = wrapped`:                         Hooks,
		`XMLHttpRequest.prototype.open = function () {}`: Hooks,
	}
	for src, want := range cases {
		if !classes(src)[want] {
			t.Errorf("%q: want %s, got %v", src, want, classes(src))
		}
	}
}

func TestCredentialFilesNeedAccess(t *testing.T) {
	for _, src := range []string{
		`fs.readFileSync(path.join(os.homedir(), ".npmrc"), "utf8")`,
		`const p = process.env.HOME + "/.ssh/id_rsa"`,
		"cat ~/.aws/credentials",
	} {
		if c := classes(src); !c[Credentials] {
			t.Errorf("%q: want credentials, got %v", src, c)
		}
	}
}

func TestIgnoresLookalikes(t *testing.T) {
	for _, src := range []string{
		`const m = /a/.exec(s)`,
		`obj.eval(x)`,
		`model.evaluate(x)`,
		`if (window.fetch === undefined) {}`,
		`const net = "network"`,
		`fetch(url)`, // a fetch of a variable is too common to count
		// A deny list of sensitive files (vitest 5.0.5) is not code that reads them.
		"const VITE_DEFAULT_FS_DENY = [\n\t\".env\",\n\t\"*.{crt,pem,key}\",\n\t\".npmrc\",\n\t\".yarnrc.yml\"\n];",
		`ignore: [".ssh/", ".aws/credentials"]`,
		// The debug package reads its own DEBUG_* settings this way (firebase 13.2.0).
		`w.inspectOpts=Object.keys(process.env).filter((_=>/^debug_/i.test(_)))`,
	} {
		if c := classes(src); len(c) != 0 {
			t.Errorf("%q: want nothing, got %v", src, c)
		}
	}
}

func TestEvidenceIsSanitised(t *testing.T) {
	p := Scan(map[string][]byte{"x.js": []byte("a‮`; eval(x) \x1b[2J")})
	ev := p[DynamicCode].Evidence[0]
	for _, r := range ev.Snippet {
		if r == '`' || r == 0x1b || r == 0x202e {
			t.Fatalf("unsafe rune %U in %q", r, ev.Snippet)
		}
	}
	if ev.Line != 1 {
		t.Errorf("line %d", ev.Line)
	}
}

func TestTestPaths(t *testing.T) {
	if !IsTestPath("test/a.js") || !IsTestPath("src/__tests__/b.js") || !IsTestPath("lib/x.spec.js") || IsTestPath("lib/testing.js") {
		t.Fatal("IsTestPath")
	}
}
