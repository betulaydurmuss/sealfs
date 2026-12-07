package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/report"
)

func init() {
	register(command{"watch", "rescan on an interval and print changes", watch})
}

func watch(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("watch", stderr, "[dir]")
	interval := fs.Duration("interval", 30*time.Second, "time between scans")
	minSev := fs.String("min-severity", "low", "print changes at or above this severity")
	set := setupFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *set.journal == "" {
		return errors.New("watch needs -journal: the point is a lasting record")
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	updates, cancel := m.Subscribe()
	defer cancel()
	go func() {
		for u := range updates {
			for _, e := range u.Events {
				if e.Verdict.Severity >= floor {
					fmt.Fprintf(stdout, "%s  %-8s %-9s %-40s %s\n", e.Time.Local().Format(time.DateTime),
						strings.ToUpper(e.Verdict.Severity.String()), e.Change.Kind, e.Change.Path, report.Detail(e.Change))
				}
			}
			fmt.Fprintf(stdout, "  sealed, head %.16s\n", u.Head)
		}
	}()
	fmt.Fprintf(stderr, "watching %s every %s, journal %s (%d records, head %.16s)\n", b.Root, *interval, *set.journal, j.Len(), j.Head())
	if _, err := m.Scan(ctx); err != nil {
		return err
	}
	m.Run(ctx, *interval, func(err error) { fmt.Fprintf(stderr, "scan failed: %v\n", err) })
	return nil
}
