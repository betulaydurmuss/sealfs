package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/report"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

func init() {
	register(command{"check", "compare a directory with its baseline once", check})
}

// setup holds what check, watch and serve share.
type setup struct {
	baseline *string
	journal  *string
	key      func() []byte
	skip     func() []string
}

func setupFlags(fs *flag.FlagSet) setup {
	return setup{
		baseline: fs.String("baseline", "baseline.json", "baseline written by 'sealfs baseline'"),
		journal:  fs.String("journal", "", "append changes to this journal (default: in memory only)"),
		key:      keyFlag(fs),
		skip:     skipFlag(fs),
	}
}

// open loads the baseline and journal and builds a monitor for dir. The
// returned close function closes the journal.
func (s setup) open(dir string) (*monitor.Monitor, *chain.Journal, snapshot.Baseline, func(), error) {
	b, err := snapshot.LoadBaseline(*s.baseline)
	if err != nil {
		return nil, nil, b, nil, err
	}
	if dir == "" {
		dir = b.Root
	}
	j := chain.Memory(s.key())
	if *s.journal != "" {
		if j, _, err = chain.Open(*s.journal, s.key()); err != nil {
			return nil, nil, b, nil, err
		}
	}
	m, err := monitor.New(snapshot.Dir{Root: dir, Skip: s.skip()}, j, b, nil)
	if err != nil {
		_ = j.Close()
		return nil, nil, b, nil, err
	}
	return m, j, b, func() { _ = j.Close() }, nil
}

func check(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("check", stderr, "[dir]")
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	minSev := fs.String("min-severity", "low", "hide changes below this severity")
	failOn := fs.String("fail-on", "", "exit 1 when a change reaches this severity")
	set := setupFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return errUsage
	}
	floor, err := policy.ParseSeverity(*minSev)
	if err != nil {
		return err
	}
	m, j, b, closeFn, err := set.open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer closeFn()
	evs, err := m.Scan(context.Background())
	if err != nil {
		return err
	}
	var shown []monitor.Event
	for _, e := range evs {
		if e.Verdict.Severity >= floor {
			shown = append(shown, e)
		}
	}
	head := ""
	if *set.journal != "" {
		head = j.Head()
	}
	if err := report.Render(stdout, *format, b.Root, shown, head); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := policy.ParseSeverity(*failOn)
		if err != nil {
			return err
		}
		for _, e := range evs {
			if e.Verdict.Severity >= gate {
				fmt.Fprintf(stderr, "sealfs check: %s change to %s\n", e.Verdict.Severity, e.Change.Path)
				return errFailed
			}
		}
	}
	return nil
}
