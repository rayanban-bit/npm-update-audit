package lockfile

import "testing"

const prevJSON = `{"lockfileVersion":3,"packages":{
 "":{"name":"app"},
 "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-a"},
 "node_modules/b/node_modules/a":{"version":"2.0.0","resolved":"https://registry.npmjs.org/a/-/a-2.0.0.tgz"},
 "node_modules/@s/c":{"version":"3.0.0","resolved":"https://registry.npmjs.org/@s/c/-/c-3.0.0.tgz"},
 "node_modules/gone":{"version":"1.0.0","resolved":"https://registry.npmjs.org/gone/-/gone-1.0.0.tgz"},
 "node_modules/local":{"resolved":"packages/local","link":true},
 "node_modules/gitdep":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/y.git#abc"}
}}`

const nextJSON = `{"lockfileVersion":3,"packages":{
 "":{"name":"app"},
 "node_modules/a":{"version":"1.1.0","resolved":"https://registry.npmjs.org/a/-/a-1.1.0.tgz","integrity":"sha512-new"},
 "node_modules/b/node_modules/a":{"version":"2.0.0","resolved":"https://registry.npmjs.org/a/-/a-2.0.0.tgz"},
 "node_modules/@s/c":{"version":"3.0.1","resolved":"https://registry.npmjs.org/@s/c/-/c-3.0.1.tgz"},
 "node_modules/alias":{"name":"real-pkg","version":"5.0.0","resolved":"https://registry.npmjs.org/real-pkg/-/real-pkg-5.0.0.tgz"}
}}`

func TestCompare(t *testing.T) {
	p, err := Parse([]byte(prevJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Skipped) != 2 {
		t.Errorf("skipped %v", p.Skipped)
	}
	n, _ := Parse([]byte(nextJSON))
	d := Compare(p, n)
	got := map[string]Change{}
	for _, c := range d.Changes {
		got[c.Name] = c
	}
	if c := got["a"]; c.OldVersion != "1.0.0" || c.NewVersion != "1.1.0" || c.Integrity != "sha512-new" {
		t.Errorf("a: %+v", c)
	}
	if c := got["@s/c"]; c.OldVersion != "3.0.0" {
		t.Errorf("@s/c: %+v", c)
	}
	if c := got["real-pkg"]; c.Kind() != "added" {
		t.Errorf("alias: %+v", c)
	}
	if len(d.Changes) != 3 {
		t.Errorf("changes %+v", d.Changes)
	}
	if len(d.Removed) != 1 || d.Removed[0].Name != "gone" {
		t.Errorf("removed %+v", d.Removed)
	}
}

func TestRejectsV1(t *testing.T) {
	if _, err := Parse([]byte(`{"lockfileVersion":1,"dependencies":{}}`)); err == nil {
		t.Fatal("want error")
	}
}
