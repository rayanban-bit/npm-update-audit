// Package report renders npm-update-audit results for a terminal, a pull-request
// comment or a machine.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rayanban-bit/npm-update-audit/internal/analyze"
	"github.com/rayanban-bit/npm-update-audit/internal/lockfile"
)

// Summary is the whole run.
type Summary struct {
	Tool    string            `json:"tool"`
	Version string            `json:"version"`
	Range   string            `json:"range"`
	Updated int               `json:"updated"`
	Added   int               `json:"added"`
	Removed int               `json:"removed"`
	Skipped int               `json:"skipped_non_registry"`
	Level   analyze.Level     `json:"level"`
	Results []*analyze.Result `json:"results"`
	Counts  map[string]int    `json:"counts"`
}

// Build totals a run.
func Build(version, rng string, d lockfile.Diff, skipped int, results []*analyze.Result) *Summary {
	s := &Summary{Tool: "npm-update-audit", Version: version, Range: rng, Removed: len(d.Removed), Skipped: skipped, Results: results, Counts: map[string]int{}}
	for _, r := range results {
		if r.Kind == "added" {
			s.Added++
		} else {
			s.Updated++
		}
		if r.Level > s.Level {
			s.Level = r.Level
		}
		s.Counts[r.Level.String()]++
	}
	sort.SliceStable(s.Results, func(i, j int) bool {
		if s.Results[i].Level != s.Results[j].Level {
			return s.Results[i].Level > s.Results[j].Level
		}
		return s.Results[i].Name < s.Results[j].Name
	})
	return s
}

// JSON writes the summary as indented JSON.
func JSON(w io.Writer, s *Summary) error {
	// Empty lists print as [] rather than null, so scripts can iterate safely.
	if s.Results == nil {
		s.Results = []*analyze.Result{}
	}
	for _, r := range s.Results {
		if r.Findings == nil {
			r.Findings = []analyze.Finding{}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func title(r *analyze.Result) string {
	if r.OldVersion == "" {
		return fmt.Sprintf("%s %s (new)", r.Name, r.NewVersion)
	}
	return fmt.Sprintf("%s %s → %s", r.Name, r.OldVersion, r.NewVersion)
}

func headline(s *Summary) string {
	parts := []string{}
	for _, l := range []string{"FAIL", "WARN", "INFO", "OK"} {
		if n := s.Counts[l]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, l))
		}
	}
	h := fmt.Sprintf("%d updated, %d added, %d removed", s.Updated, s.Added, s.Removed)
	if len(parts) > 0 {
		h += " · " + strings.Join(parts, ", ")
	}
	return h
}

// Text writes a terminal report. Packages with nothing to say are counted,
// not listed, unless verbose.
func Text(w io.Writer, s *Summary, color, verbose bool) {
	c := func(code, t string) string {
		if !color {
			return t
		}
		return "\x1b[" + code + "m" + t + "\x1b[0m"
	}
	lvl := func(l analyze.Level) string {
		switch l {
		case analyze.Fail:
			return c("1;31", "FAIL")
		case analyze.Warn:
			return c("33", "WARN")
		case analyze.Info:
			return c("36", "INFO")
		}
		return c("32", "OK  ")
	}
	fmt.Fprintf(w, "%s  %s\n%s\n\n", c("1", "npm-update-audit"), s.Range, headline(s))
	quiet := 0
	for _, r := range s.Results {
		if r.Level <= analyze.Info && !verbose {
			quiet++
			continue
		}
		fmt.Fprintf(w, "%s  %s\n", lvl(r.Level), c("1", title(r)))
		for _, f := range r.Findings {
			if f.Level < analyze.Warn && !verbose {
				continue
			}
			mark := "·"
			if f.Level >= analyze.Warn {
				mark = "+"
			}
			fmt.Fprintf(w, "      %s %s\n", mark, f.Message)
			for _, e := range f.Evidence {
				if e.Line == 0 {
					fmt.Fprintf(w, "          %s\n", e.File)
					continue
				}
				fmt.Fprintf(w, "          %s:%d  %s\n", e.File, e.Line, c("2", e.Snippet))
			}
		}
		if ctx := context(r); ctx != "" {
			fmt.Fprintf(w, "      %s\n", c("2", ctx))
		}
		fmt.Fprintln(w)
	}
	if quiet > 0 {
		noun := "packages"
		if quiet == 1 {
			noun = "package"
		}
		other := ""
		if quiet < len(s.Results) {
			other = "other "
		}
		fmt.Fprintf(w, "%s  nothing to flag in %d %s%s (-v lists them)\n", lvl(analyze.OK), quiet, other, noun)
	}
}

// context is the one quiet line of publisher, provenance and age facts.
func context(r *analyze.Result) string {
	var parts []string
	if !r.Published.IsZero() {
		parts = append(parts, "published "+r.Published.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if r.NewPublisher != "" {
		if r.OldPublisher != "" && r.OldPublisher != r.NewPublisher {
			parts = append(parts, fmt.Sprintf("publisher %s (was %s)", r.NewPublisher, r.OldPublisher))
		} else {
			parts = append(parts, "publisher "+r.NewPublisher)
		}
	}
	return strings.Join(parts, " · ")
}

// Markdown writes a pull-request comment.
func Markdown(w io.Writer, s *Summary) {
	icon := map[analyze.Level]string{analyze.Fail: "🔴", analyze.Warn: "🟡", analyze.Info: "🔵", analyze.OK: "🟢"}
	fmt.Fprintf(w, "<!-- npm-update-audit -->\n### %s npm-update-audit: %s\n\n", icon[s.Level], headline(s))
	fmt.Fprintf(w, "What changed inside the npm packages this PR updates (`%s`).\n\n", codeEscape(s.Range))
	listed := 0
	for _, r := range s.Results {
		if r.Level < analyze.Warn {
			continue
		}
		listed++
		fmt.Fprintf(w, "#### %s %s `%s`\n\n", icon[r.Level], r.Level, codeEscape(title(r)))
		for _, f := range r.Findings {
			if f.Level < analyze.Warn {
				continue
			}
			fmt.Fprintf(w, "- %s\n", mdEscape(f.Message))
			for _, e := range f.Evidence {
				if e.Line == 0 {
					fmt.Fprintf(w, "  - `%s`\n", codeEscape(e.File))
					continue
				}
				fmt.Fprintf(w, "  - `%s:%d` `%s`\n", codeEscape(e.File), e.Line, codeEscape(e.Snippet))
			}
		}
		if ctx := context(r); ctx != "" {
			fmt.Fprintf(w, "- <sub>%s</sub>\n", mdEscape(ctx))
		}
		fmt.Fprintln(w)
	}
	if listed == 0 {
		fmt.Fprintln(w, "Nothing at warning level or above.")
		fmt.Fprintln(w)
	}
	var info []string
	for _, r := range s.Results {
		for _, f := range r.Findings {
			if f.Level == analyze.Info {
				info = append(info, fmt.Sprintf("- `%s`: %s", codeEscape(title(r)), mdEscape(f.Message)))
			}
		}
	}
	if len(info) > 0 {
		fmt.Fprintf(w, "<details><summary>%d for your information</summary>\n\n%s\n\n</details>\n\n", len(info), strings.Join(info, "\n"))
	}
	fmt.Fprintln(w, "<sub>npm-update-audit compares each package with the version it replaces, using public npm registry data only. Findings are facts about the code, not verdicts about intent.</sub>")
}

func mdEscape(s string) string {
	r := strings.NewReplacer("`", "'", "<", "&lt;", ">", "&gt;", "|", "\\|", "\n", " ", "@", "@​")
	return r.Replace(s)
}

func codeEscape(s string) string {
	return strings.NewReplacer("`", "'", "\n", " ").Replace(s)
}
