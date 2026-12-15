// Command npm-update-audit shows what changed inside the npm packages a pull request
// updates: new or changed install scripts and capabilities the previous
// version did not have. It reads public registry data only and needs no
// account or token.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"

	"github.com/rayanban-bit/npm-update-audit/internal/analyze"
	"github.com/rayanban-bit/npm-update-audit/internal/lockfile"
	"github.com/rayanban-bit/npm-update-audit/internal/registry"
	"github.com/rayanban-bit/npm-update-audit/internal/report"
)

var version = "0.1.0"

const usage = `npm-update-audit shows what changed inside the npm packages a change updates.

Usage:
  npm-update-audit [flags] [<base>..<head>]      compare package-lock.json between two git revisions
                                          (default main..HEAD; "<base>.." means the working tree)
  npm-update-audit [flags] --old A.json --new B.json
                                          compare two lockfile files
  npm-update-audit [flags] pkg <name> <old> <new>
                                          compare two versions of one package
  npm-update-audit version

Flags:
`

type config struct {
	lockPath string
	format   string
	failOn   string
	minAge   time.Duration
	registry string
	workers  int
	verbose  bool
	noColor  bool
	oldFile  string
	newFile  string
	output   string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var cfg config
	fs := flag.NewFlagSet("npm-update-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&cfg.lockPath, "lockfile", "", "path of the lockfile inside the repository (default package-lock.json, then npm-shrinkwrap.json)")
	fs.StringVar(&cfg.format, "format", "text", "output format: text, md (pull-request comment) or json")
	fs.StringVar(&cfg.failOn, "fail-on", "fail", "exit 1 when any package reaches this level: fail, warn, info or never")
	fs.DurationVar(&cfg.minAge, "min-age", 72*time.Hour, "warn about versions published more recently than this (0 to disable)")
	fs.StringVar(&cfg.registry, "registry", envOr("NPM_UPDATE_AUDIT_REGISTRY", registry.DefaultURL), "npm registry URL (no credentials are sent)")
	fs.IntVar(&cfg.workers, "workers", 8, "packages checked in parallel")
	fs.BoolVar(&cfg.verbose, "v", false, "also list packages and findings below WARN")
	fs.BoolVar(&cfg.noColor, "no-color", false, "disable colour (also honours NO_COLOR)")
	fs.StringVar(&cfg.oldFile, "old", "", "old lockfile path (with --new)")
	fs.StringVar(&cfg.newFile, "new", "", "new lockfile path (with --old)")
	fs.StringVar(&cfg.output, "o", "", "write the report to this file instead of stdout")
	if err := fs.Parse(reorder(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	threshold, ok := analyze.ParseLevel(cfg.failOn)
	if !ok {
		fmt.Fprintf(stderr, "npm-update-audit: --fail-on must be fail, warn, info or never\n")
		return 2
	}
	switch cfg.format {
	case "text", "md", "markdown", "json":
	default:
		fmt.Fprintf(stderr, "npm-update-audit: --format must be text, md or json\n")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	rest := fs.Args()
	if len(rest) > 0 && rest[0] == "version" {
		fmt.Fprintln(stdout, "npm-update-audit", version)
		return 0
	}

	client := registry.New(cfg.registry, version)
	fetcher := &analyze.Fetcher{Client: client}
	opt := analyze.Options{MinAge: cfg.minAge, Now: time.Now()}

	var (
		diff    lockfile.Diff
		skipped int
		rng     string
	)
	switch {
	case len(rest) > 0 && rest[0] == "pkg":
		if len(rest) != 4 {
			fmt.Fprintln(stderr, "npm-update-audit: usage: npm-update-audit pkg <name> <old-version> <new-version>")
			return 2
		}
		diff.Changes = []lockfile.Change{{Name: rest[1], OldVersion: rest[2], NewVersion: rest[3]}}
		rng = fmt.Sprintf("%s %s..%s", rest[1], rest[2], rest[3])
	case cfg.oldFile != "" || cfg.newFile != "":
		if cfg.oldFile == "" || cfg.newFile == "" || len(rest) > 0 {
			fmt.Fprintln(stderr, "npm-update-audit: --old and --new go together, without a git range")
			return 2
		}
		a, err := os.ReadFile(cfg.oldFile)
		if err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
		b, err := os.ReadFile(cfg.newFile)
		if err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
		d, sk, err := diffBytes(a, b)
		if err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
		diff, skipped, rng = d, sk, cfg.oldFile+" → "+cfg.newFile
	default:
		if len(rest) > 1 {
			fs.Usage()
			return 2
		}
		spec := "main..HEAD"
		if len(rest) == 1 {
			spec = rest[0]
		}
		base, head, ok := strings.Cut(spec, "..")
		if !ok || base == "" {
			fmt.Fprintf(stderr, "npm-update-audit: expected a range like main..HEAD, got %q\n", spec)
			return 2
		}
		path, a, err := gitLockfile(ctx, base, cfg.lockPath)
		if err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
		var b []byte
		if head == "" {
			b, err = os.ReadFile(path)
		} else {
			b, err = gitShow(ctx, head, path)
		}
		if err != nil {
			fmt.Fprintf(stderr, "npm-update-audit: reading %s at %s: %v\n", path, orWorkingTree(head), err)
			return 2
		}
		d, sk, err := diffBytes(a, b)
		if err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
		diff, skipped, rng = d, sk, spec
	}

	var progress func(done, total int)
	if isTerminal(os.Stderr) && len(diff.Changes) > 3 {
		progress = func(done, total int) {
			fmt.Fprintf(stderr, "\rchecking %d/%d packages…", done, total)
			if done == total {
				fmt.Fprint(stderr, "\r\x1b[K")
			}
		}
	}
	results := analyze.Run(ctx, fetcher, diff.Changes, opt, cfg.workers, progress)
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "npm-update-audit: interrupted")
		return 2
	}
	sum := report.Build(version, rng, diff, skipped, results)

	out := stdout
	color := !cfg.noColor && os.Getenv("NO_COLOR") == "" && cfg.output == "" && isTerminal(stdout)
	var buf bytes.Buffer
	if cfg.output != "" {
		out = &buf
	}
	switch cfg.format {
	case "json":
		if err := report.JSON(out, sum); err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
	case "md", "markdown":
		report.Markdown(out, sum)
	default:
		report.Text(out, sum, color, cfg.verbose)
	}
	if cfg.output != "" {
		if err := os.WriteFile(cfg.output, buf.Bytes(), 0o644); err != nil {
			fmt.Fprintln(stderr, "npm-update-audit:", err)
			return 2
		}
	}
	if sum.Level >= threshold && len(results) > 0 {
		return 1
	}
	return 0
}

func diffBytes(a, b []byte) (lockfile.Diff, int, error) {
	prev, err := lockfile.Parse(a)
	if err != nil {
		return lockfile.Diff{}, 0, fmt.Errorf("old lockfile: %w", err)
	}
	next, err := lockfile.Parse(b)
	if err != nil {
		return lockfile.Diff{}, 0, fmt.Errorf("new lockfile: %w", err)
	}
	return lockfile.Compare(prev, next), len(next.Skipped), nil
}

// gitLockfile reads the lockfile at rev, trying the usual names.
func gitLockfile(ctx context.Context, rev, path string) (string, []byte, error) {
	candidates := []string{path}
	if path == "" {
		candidates = []string{"package-lock.json", "npm-shrinkwrap.json"}
	}
	var firstErr error
	for _, p := range candidates {
		data, err := gitShow(ctx, rev, p)
		if err == nil {
			return p, data, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", nil, fmt.Errorf("no npm lockfile at %s (%v); only package-lock.json v2/v3 is supported in this version", rev, firstErr)
}

func gitShow(ctx context.Context, rev, path string) ([]byte, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("invalid revision %q", rev)
	}
	prefix, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-prefix").Output()
	if err != nil {
		return nil, errors.New("not inside a git repository")
	}
	full := strings.TrimSpace(string(prefix)) + path
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", "show", rev+":"+full)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out, nil
}

func orWorkingTree(rev string) string {
	if rev == "" {
		return "the working tree"
	}
	return rev
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// reorder lets flags come after positional arguments (npm-update-audit main..HEAD --format md).
func reorder(args []string) []string {
	var flags, pos []string
	valueFlags := map[string]bool{"-lockfile": true, "-format": true, "-fail-on": true, "-min-age": true, "-registry": true, "-workers": true, "-old": true, "-new": true, "-o": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := "-" + strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
			if valueFlags[name] && !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
