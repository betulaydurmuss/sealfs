package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

func init() {
	register(command{"verify", "check that a journal has not been edited", verify})
}

func verify(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("verify", stderr, "<journal>")
	head := fs.String("head", "", "expected hash of the newest record, kept elsewhere")
	baselinePath := fs.String("baseline", "", "also check that the journal starts from this baseline")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	key := keyFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	res := chain.Verify(f, key(), *head)

	if res.OK && *baselinePath != "" {
		b, err := snapshot.LoadBaseline(*baselinePath)
		if err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		var first chain.Record
		line, _, _ := strings.Cut(readAll(f), "\n")
		if json.Unmarshal([]byte(line), &first) != nil || first.Baseline != b.Digest {
			res.OK = false
			res.Break = &chain.Break{Seq: 0, Line: 1, Reason: "the journal was not started from this baseline"}
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		printResult(stdout, fs.Arg(0), res)
	}
	if !res.OK {
		return errFailed
	}
	return nil
}

func printResult(w io.Writer, name string, res chain.Result) {
	sig := "unsigned"
	switch {
	case res.Signed && res.Checked:
		sig = "signatures checked"
	case res.Signed:
		sig = "signed, but no key given so signatures were not checked"
	}
	if res.OK {
		fmt.Fprintf(w, "OK  %s: %d records intact, %s\n    head %s\n", name, res.Records, sig, res.Head)
		return
	}
	fmt.Fprintf(w, "BROKEN  %s at record %d (line %d): %s\n", name, res.Break.Seq, res.Break.Line, res.Break.Reason)
	fmt.Fprintf(w, "        %d records before it are intact, last good head %s\n", res.Records, res.Head)
}

func readAll(r io.Reader) string {
	b, _ := io.ReadAll(r)
	return string(b)
}
