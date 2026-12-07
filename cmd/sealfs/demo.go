package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/demo"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
)

func init() {
	register(command{"demo", "write a sample baseline and journal, optionally a tampered copy", writeDemo})
}

func writeDemo(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("demo", stderr, "")
	seed := fs.Uint64("seed", 7, "random seed; the same seed gives the same journal")
	journal := fs.String("journal", "demo-journal.jsonl", "where to write the journal")
	baselineOut := fs.String("baseline", "demo-baseline.json", "where to write the baseline")
	tampered := fs.String("tamper", "", "also write a copy where the intruder edited the web shell record away")
	start := fs.String("start", "2026-11-28T09:00:00Z", "baseline time, RFC 3339")
	key := keyFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339, *start)
	if err != nil {
		return err
	}
	if _, err := os.Stat(*journal); err == nil {
		return fmt.Errorf("%s exists; remove it first, journals are append-only", *journal)
	}
	sc := demo.New(*seed)
	b := sc.Baseline(at)
	if err := b.Save(*baselineOut); err != nil {
		return err
	}
	j, _, err := chain.Open(*journal, key())
	if err != nil {
		return err
	}
	defer func() { _ = j.Close() }()
	m, err := monitor.New(sc.FS, j, b, sc.Clock.Now)
	if err != nil {
		return err
	}
	if err := sc.History(context.Background(), m, at, at.Add(72*time.Hour)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "baseline %s\njournal  %s: %d records, head %s\n", *baselineOut, *journal, j.Len(), j.Head())
	if *tampered == "" {
		return nil
	}
	n, err := tamper(*journal, *tampered)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "tampered %s: record %d rewritten to hide the web shell\n", *tampered, n)
	return err
}

// tamper copies a journal and rewrites the first web-shell record to look
// like harmless churn, recomputing nothing: exactly what an intruder with
// write access but without the chain would do.
func tamper(src, dst string) (int, error) {
	data, err := os.ReadFile(src) // #nosec G304 -- file written by this command
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, l := range lines {
		var r chain.Record
		if json.Unmarshal([]byte(l), &r) != nil || r.Verdict == nil || r.Verdict.Rule != "web-shell" {
			continue
		}
		r.Change.Path = "var/cache/thumb.tmp"
		r.Change.New.Path = r.Change.Path
		r.Verdict.Rule, r.Verdict.Title, r.Verdict.Technique, r.Verdict.Reasons = "churn", "Expected churn", nil, nil
		r.Verdict.Severity = 0
		b, err := json.Marshal(r)
		if err != nil {
			return 0, err
		}
		lines[i] = string(b)
		return r.Seq, os.WriteFile(dst, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	}
	return 0, errors.New("no web-shell record to tamper with")
}
