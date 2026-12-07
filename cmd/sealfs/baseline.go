package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

func init() {
	register(command{"baseline", "record the known-good state of a directory", baseline})
}

func baseline(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("baseline", stderr, "<dir>")
	out := fs.String("out", "baseline.json", "where to write the baseline")
	skip := skipFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	root, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	st, err := snapshot.Dir{Root: root, Skip: skip()}.Snapshot(context.Background())
	if err != nil {
		return err
	}
	b := snapshot.NewBaseline(root, st, time.Now())
	if err := b.Save(*out); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "baseline of %s: %d files, digest %s\nwritten to %s\n", root, st.Files(), b.Digest, *out)
	return err
}
