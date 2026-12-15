// Package tarball reads an npm package tarball into memory without writing
// anything to disk and without running any of it.
package tarball

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Limits keep a hostile tarball from exhausting memory.
const (
	MaxFileSize  = 32 << 20  // a single file (typescript.js is about 9 MB)
	MaxTotalSize = 256 << 20 // all files, uncompressed
	MaxFiles     = 50000
)

// File is one regular file in the package.
type File struct {
	Path string // relative to the package root, e.g. lib/index.js
	Size int64
	Hash [32]byte
	Data []byte // kept for files npm-update-audit scans; nil for the rest
}

// Package is the content of one tarball.
type Package struct {
	Files     map[string]*File
	Truncated bool // a limit was hit; some files are missing
}

// Scannable reports whether npm-update-audit keeps and scans a file's content.
func Scannable(p string) bool {
	p = strings.ToLower(p)
	if strings.HasSuffix(p, ".d.ts") || strings.HasSuffix(p, ".map") {
		return false
	}
	switch path.Ext(p) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".sh", ".node", ".wasm", ".py", ".json":
		return true
	case "":
		return true // bin scripts often have no extension
	}
	return false
}

// Read unpacks a gzip-compressed npm tarball.
func Read(tgz []byte) (*Package, error) {
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("not a gzip tarball: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	pkg := &Package{Files: map[string]*File{}}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("corrupt tarball: %w", err)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		rel := stripRoot(h.Name)
		if rel == "" {
			continue
		}
		if len(pkg.Files) >= MaxFiles || total+h.Size > MaxTotalSize {
			pkg.Truncated = true
			break
		}
		limit := h.Size
		if limit > MaxFileSize {
			limit = MaxFileSize
			pkg.Truncated = true
		}
		data, err := io.ReadAll(io.LimitReader(tr, limit))
		if err != nil {
			return nil, fmt.Errorf("corrupt tarball entry %s: %w", rel, err)
		}
		total += int64(len(data))
		f := &File{Path: rel, Size: h.Size, Hash: sha256.Sum256(data)}
		if Scannable(rel) {
			f.Data = data
		}
		pkg.Files[rel] = f
	}
	return pkg, nil
}

// stripRoot removes the top-level directory (usually "package/") and cleans
// the path so "../" entries cannot point outside the package.
func stripRoot(name string) string {
	name = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(name, "\\", "/")), "/")
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return ""
}

// Resolve finds the file a script refers to, the way node would for
// `node ./bin/x`: exact path, then .js/.cjs/.mjs, then index.js.
func (p *Package) Resolve(ref string) (*File, bool) {
	ref = strings.TrimPrefix(path.Clean(strings.TrimPrefix(ref, "./")), "/")
	for _, c := range []string{ref, ref + ".js", ref + ".cjs", ref + ".mjs", ref + "/index.js"} {
		if f, ok := p.Files[c]; ok {
			return f, true
		}
	}
	return nil, false
}
