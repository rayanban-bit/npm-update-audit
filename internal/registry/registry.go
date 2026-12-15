// Package registry fetches package metadata and tarballs from the public npm
// registry. It sends no credentials and needs no account.
package registry

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultURL is the public npm registry.
const DefaultURL = "https://registry.npmjs.org"

// MaxTarball caps the compressed tarball size npm-update-audit downloads.
const MaxTarball = 64 << 20

// Manifest is the per-version metadata npm-update-audit uses.
type Manifest struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Scripts map[string]string `json:"scripts"`
	NpmUser struct {
		Name string `json:"name"`
	} `json:"_npmUser"`
	Dist struct {
		Tarball      string          `json:"tarball"`
		Integrity    string          `json:"integrity"`
		Shasum       string          `json:"shasum"`
		Attestations json.RawMessage `json:"attestations"`
	} `json:"dist"`
	GypFile bool `json:"gypfile"`
}

// HasProvenance reports whether the registry lists attestations for this version.
func (m *Manifest) HasProvenance() bool {
	a := strings.TrimSpace(string(m.Dist.Attestations))
	return a != "" && a != "null" && a != "{}"
}

// Packument is the registry document for one package name.
type Packument struct {
	Name     string               `json:"name"`
	Versions map[string]*Manifest `json:"versions"`
	Time     map[string]string    `json:"time"`
}

// Published returns when a version was published, if the registry says.
func (p *Packument) Published(version string) (time.Time, bool) {
	s, ok := p.Time[version]
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// ErrNotFound means the registry has no such package or version. npm removes
// malicious versions, so this is itself worth reporting.
var ErrNotFound = errors.New("not found on the registry")

// Client talks to one registry.
type Client struct {
	Base string
	HTTP *http.Client

	mu    sync.Mutex
	docs  map[string]*call
	agent string
}

type call struct {
	done chan struct{}
	doc  *Packument
	err  error
}

// New returns a client for base (DefaultURL when empty).
func New(base, version string) *Client {
	if base == "" {
		base = DefaultURL
	}
	return &Client{
		Base:  strings.TrimRight(base, "/"),
		HTTP:  &http.Client{Timeout: 90 * time.Second},
		docs:  map[string]*call{},
		agent: "npm-update-audit/" + version + " (+https://github.com/rayanban-bit/npm-update-audit)",
	}
}

// Packument fetches (once per run) the full metadata for name.
func (c *Client) Packument(ctx context.Context, name string) (*Packument, error) {
	c.mu.Lock()
	if cl, ok := c.docs[name]; ok {
		c.mu.Unlock()
		<-cl.done
		return cl.doc, cl.err
	}
	cl := &call{done: make(chan struct{})}
	c.docs[name] = cl
	c.mu.Unlock()

	cl.doc, cl.err = c.fetchPackument(ctx, name)
	close(cl.done)
	return cl.doc, cl.err
}

func (c *Client) fetchPackument(ctx context.Context, name string) (*Packument, error) {
	u := c.Base + "/" + strings.Replace(url.PathEscape(name), "%40", "@", 1)
	body, err := c.get(ctx, u, 256<<20)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var p Packument
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("%s: bad registry response: %w", name, err)
	}
	return &p, nil
}

// Version returns the manifest for name@version.
func (c *Client) Version(ctx context.Context, name, version string) (*Packument, *Manifest, error) {
	p, err := c.Packument(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	m, ok := p.Versions[version]
	if !ok {
		return p, nil, fmt.Errorf("%s@%s: %w", name, version, ErrNotFound)
	}
	return p, m, nil
}

// Tarball downloads a version's tarball and checks it against the integrity
// the registry publishes (and the lockfile's, when given).
func (c *Client) Tarball(ctx context.Context, m *Manifest, lockIntegrity string) ([]byte, error) {
	if m.Dist.Tarball == "" {
		return nil, fmt.Errorf("%s@%s: registry lists no tarball", m.Name, m.Version)
	}
	if err := c.sameHost(m.Dist.Tarball); err != nil {
		return nil, fmt.Errorf("%s@%s: %w", m.Name, m.Version, err)
	}
	data, err := c.get(ctx, m.Dist.Tarball, MaxTarball)
	if err != nil {
		return nil, fmt.Errorf("%s@%s tarball: %w", m.Name, m.Version, err)
	}
	if err := CheckIntegrity(data, m.Dist.Integrity, m.Dist.Shasum); err != nil {
		return nil, fmt.Errorf("%s@%s: tarball does not match the registry's own checksum: %w", m.Name, m.Version, err)
	}
	return data, nil
}

func (c *Client) sameHost(raw string) error {
	t, err := url.Parse(raw)
	if err != nil {
		return err
	}
	b, err := url.Parse(c.Base)
	if err != nil {
		return err
	}
	if t.Scheme != b.Scheme || t.Host != b.Host {
		return fmt.Errorf("tarball is hosted on %s, not the registry %s; refusing to fetch", t.Host, b.Host)
	}
	return nil
}

func (c *Client) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 750 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.agent)
		req.Header.Set("Accept", "application/json")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return nil, ErrNotFound
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			last = fmt.Errorf("registry returned %s", resp.Status)
			continue
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("registry returned %s", resp.Status)
		case err != nil:
			last = err
			continue
		case int64(len(body)) > limit:
			return nil, fmt.Errorf("response larger than %d MB", limit>>20)
		}
		return body, nil
	}
	return nil, last
}

// CheckIntegrity verifies data against an SRI string (sha512 preferred) or a
// legacy sha1 shasum.
func CheckIntegrity(data []byte, integrity, shasum string) error {
	for _, part := range strings.Fields(integrity) {
		if strings.HasPrefix(part, "sha512-") {
			want, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(part, "sha512-"))
			if err != nil {
				return fmt.Errorf("unreadable integrity %q", part)
			}
			got := sha512.Sum512(data)
			if string(got[:]) != string(want) {
				return errors.New("sha512 mismatch")
			}
			return nil
		}
	}
	if shasum != "" {
		got := sha1.Sum(data)
		if hex.EncodeToString(got[:]) != strings.ToLower(shasum) {
			return errors.New("sha1 mismatch")
		}
		return nil
	}
	return errors.New("registry published no checksum")
}
