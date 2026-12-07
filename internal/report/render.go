package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Formats lists the output formats Render accepts.
var Formats = []string{"table", "json", "markdown"}

// Render writes a change list in the named format. head is the journal
// head after the changes, or empty when nothing was journaled.
func Render(w io.Writer, format, root string, evs []monitor.Event, head string) error {
	switch format {
	case "table", "":
		return table(w, root, evs, head)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if evs == nil {
			evs = []monitor.Event{}
		}
		return enc.Encode(struct {
			Root    string          `json:"root"`
			Head    string          `json:"head,omitempty"`
			Changes []monitor.Event `json:"changes"`
		}{root, head, evs})
	case "markdown", "md":
		return markdown(w, root, evs, head)
	default:
		return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
	}
}

func table(w io.Writer, root string, evs []monitor.Event, head string) error {
	b := &errWriter{w: w}
	b.printf("sealfs: %s, %d change(s)\n", root, len(evs))
	if head != "" {
		b.printf("journal head %s\n", head)
	}
	b.printf("\n")
	if len(evs) == 0 {
		b.printf("no changes since the last scan\n")
		return b.err
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tKIND\tPATH\tRULE\tTECHNIQUE\tDETAIL")
	for _, e := range evs {
		tech := "-"
		if e.Verdict.Technique != nil {
			tech = e.Verdict.Technique.ID
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(e.Verdict.Severity.String()), e.Change.Kind,
			e.Change.Path, e.Verdict.Rule, tech, Detail(e.Change))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return b.err
}

func markdown(w io.Writer, root string, evs []monitor.Event, head string) error {
	b := &errWriter{w: w}
	b.printf("# sealfs report\n\nRoot: `%s`  \nGenerated: %s  \n", root, time.Now().UTC().Format(time.RFC3339))
	if head != "" {
		b.printf("Journal head: `%s`\n", head)
	}
	b.printf("\n## Changes\n\n")
	if len(evs) == 0 {
		b.printf("No changes.\n")
		return b.err
	}
	b.printf("| Severity | Kind | Path | Rule | Technique | Detail |\n|---|---|---|---|---|---|\n")
	for _, e := range evs {
		tech := "-"
		if t := e.Verdict.Technique; t != nil {
			tech = fmt.Sprintf("[%s](%s)", t.ID, t.URL())
		}
		b.printf("| %s | %s | `%s` | %s | %s | %s |\n", e.Verdict.Severity, e.Change.Kind, e.Change.Path,
			e.Verdict.Title, tech, strings.ReplaceAll(Detail(e.Change), "|", `\|`))
	}
	return b.err
}

// Detail describes what changed in a few words.
func Detail(c snapshot.Change) string {
	switch c.Kind {
	case snapshot.Added:
		return fmt.Sprintf("new, %s, %d bytes", c.New.Mode, c.New.Size)
	case snapshot.Removed:
		return fmt.Sprintf("gone, was %d bytes", c.Old.Size)
	case snapshot.Modified:
		return fmt.Sprintf("content %s -> %s, %d -> %d bytes", short(c.Old.Hash), short(c.New.Hash), c.Old.Size, c.New.Size)
	case snapshot.Perms:
		return fmt.Sprintf("mode %s -> %s", c.Old.Mode, c.New.Mode)
	case snapshot.Relinked:
		return fmt.Sprintf("link %q -> %q", c.Old.Link, c.New.Link)
	}
	return ""
}

func short(h string) string {
	if len(h) > 10 {
		return h[:10]
	}
	return h
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(e, format, args...)
}
