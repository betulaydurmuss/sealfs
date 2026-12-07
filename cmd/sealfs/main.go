// Command sealfs watches a directory tree for changes that matter to an
// intruder and seals every change into a tamper-evident journal.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

// errUsage marks errors already explained by a usage message.
var errUsage = errors.New("usage")

// errFailed makes a command exit 1 without printing more.
var errFailed = errors.New("failed")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stderr)
		return 2
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "sealfs: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	if err := c.run(args[1:], stdout, stderr); err != nil {
		switch {
		case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
			return 2
		case errors.Is(err, errFailed):
			return 1
		}
		fmt.Fprintf(stderr, "sealfs %s: %v\n", c.name, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "sealfs - file integrity monitoring with a tamper-evident journal")
	fmt.Fprintln(w, "\nusage: sealfs <command> [flags] [args]")
	fmt.Fprintln(w, "\ncommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-9s %s\n", n, commands[n].summary)
	}
	fmt.Fprintln(w, "\nrun 'sealfs <command> -h' for the flags of one command")
}

func newFlags(name string, stderr io.Writer, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: sealfs %s [flags] %s\n\nflags:\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

// keyFlag registers -key-env and returns a function reading the signing
// key from that variable. An unset variable means an unsigned journal.
func keyFlag(fs *flag.FlagSet) func() []byte {
	name := fs.String("key-env", "SEALFS_KEY", "environment variable holding the journal signing key")
	return func() []byte {
		if v := os.Getenv(*name); v != "" {
			return []byte(v)
		}
		return nil
	}
}

// skipFlag registers -skip, a comma-separated list of globs.
func skipFlag(fs *flag.FlagSet) func() []string {
	v := fs.String("skip", "", "comma-separated globs not to record, e.g. 'proc/**,var/cache/**'")
	return func() []string {
		var out []string
		for _, p := range strings.Split(*v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
}

func init() {
	register(command{"version", "print the version", func(_ []string, stdout, _ io.Writer) error {
		_, err := fmt.Fprintln(stdout, "sealfs", version)
		return err
	}})
}
