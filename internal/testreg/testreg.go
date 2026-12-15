// Package testreg is a fake npm registry for tests. It serves packuments and
// tarballs built in memory, so tests never touch the network.
package testreg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Version describes one published version.
type Version struct {
	Version    string
	Scripts    map[string]string
	Publisher  string
	Provenance bool
	Published  time.Time
	Files      map[string]string // path inside the package -> content
	Removed    bool              // registry answers 404 for it (npm unpublished it)
	Integrity  string            // override the advertised integrity
}

// Registry is a running fake registry.
type Registry struct {
	Server *httptest.Server
	mu     sync.Mutex
	pkgs   map[string][]Version
	blobs  map[string][]byte
}

// New starts a fake registry.
func New() *Registry {
	r := &Registry{pkgs: map[string][]Version{}, blobs: map[string][]byte{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.serve))
	return r
}

// Close stops it.
func (r *Registry) Close() { r.Server.Close() }

// URL is the registry base URL.
func (r *Registry) URL() string { return r.Server.URL }

// Add publishes versions of a package.
func (r *Registry) Add(name string, vs ...Version) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pkgs[name] = append(r.pkgs[name], vs...)
	for _, v := range vs {
		r.blobs[tarPath(name, v.Version)] = Tarball(v.Files)
	}
}

// Integrity returns the SRI string of a version's tarball.
func (r *Registry) Integrity(name, version string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return SRI(r.blobs[tarPath(name, version)])
}

func tarPath(name, version string) string {
	base := name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		base = name[i+1:]
	}
	return "/" + name + "/-/" + base + "-" + version + ".tgz"
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, _ := url.PathUnescape(req.URL.EscapedPath())
	if strings.HasSuffix(p, ".tgz") {
		b, ok := r.blobs[p]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
		return
	}
	name := strings.TrimPrefix(p, "/")
	vs, ok := r.pkgs[name]
	if !ok {
		http.NotFound(w, req)
		return
	}
	doc := map[string]any{"name": name}
	versions := map[string]any{}
	times := map[string]string{}
	for _, v := range vs {
		if v.Removed {
			continue
		}
		blob := r.blobs[tarPath(name, v.Version)]
		integ := SRI(blob)
		if v.Integrity != "" {
			integ = v.Integrity
		}
		dist := map[string]any{"tarball": r.Server.URL + tarPath(name, v.Version), "integrity": integ}
		if v.Provenance {
			dist["attestations"] = map[string]any{"url": "https://example.invalid/att", "provenance": map[string]any{"predicateType": "https://slsa.dev/provenance/v1"}}
		}
		m := map[string]any{"name": name, "version": v.Version, "dist": dist, "_npmUser": map[string]string{"name": v.Publisher}}
		if v.Scripts != nil {
			m["scripts"] = v.Scripts
		}
		versions[v.Version] = m
		if !v.Published.IsZero() {
			times[v.Version] = v.Published.UTC().Format(time.RFC3339)
		}
	}
	doc["versions"] = versions
	doc["time"] = times
	json.NewEncoder(w).Encode(doc)
}

// Tarball builds an npm-style .tgz with files under package/.
func Tarball(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for p, c := range files {
		tw.WriteHeader(&tar.Header{Name: "package/" + p, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// SRI returns the sha512 integrity string npm uses.
func SRI(b []byte) string {
	h := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(h[:])
}

// Lockfile renders a minimal lockfileVersion 3 document.
func Lockfile(entries map[string]struct{ Version, Integrity string }) []byte {
	pkgs := map[string]any{"": map[string]any{"name": "app", "version": "1.0.0"}}
	for path, e := range entries {
		name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		pkgs[path] = map[string]any{
			"version":   e.Version,
			"resolved":  "https://registry.npmjs.org/" + name + "/-/x-" + e.Version + ".tgz",
			"integrity": e.Integrity,
		}
	}
	b, _ := json.MarshalIndent(map[string]any{"name": "app", "lockfileVersion": 3, "requires": true, "packages": pkgs}, "", "  ")
	return b
}
