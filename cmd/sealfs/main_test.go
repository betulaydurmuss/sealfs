package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardAddr(t *testing.T) {
	for _, c := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"127.0.0.1:8742", false, true},
		{"[::1]:8742", false, true},
		{"localhost:8742", false, true},
		{"0.0.0.0:8742", false, false},
		{":8742", false, false},
		{"0.0.0.0:8742", true, true},
		{"nonsense", true, false},
	} {
		if err := guardAddr(c.addr, c.remote); (err == nil) != c.ok {
			t.Errorf("guardAddr(%q, %v) = %v", c.addr, c.remote, err)
		}
	}
}

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBaselineCheckVerify(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	write(t, tree, "etc/hosts", "127.0.0.1 localhost\n")
	write(t, tree, "var/www/index.html", "hi")
	base, journal := filepath.Join(dir, "b.json"), filepath.Join(dir, "j.jsonl")
	t.Setenv("SEALFS_KEY", "test-key")

	var out, errb bytes.Buffer
	if code := run([]string{"baseline", "-out", base, tree}, &out, &errb); code != 0 {
		t.Fatalf("baseline %d: %s", code, errb.String())
	}
	if code := run([]string{"check", "-baseline", base, "-journal", journal}, &out, &errb); code != 0 {
		t.Fatalf("clean check %d: %s", code, errb.String())
	}

	write(t, tree, "var/www/up.php", "<?php /* placeholder */ ?>")
	write(t, tree, "etc/hosts", "127.0.0.1 localhost\n203.0.113.9 updates\n")
	out.Reset()
	if code := run([]string{"check", "-baseline", base, "-journal", journal, "-fail-on", "critical"}, &out, &errb); code != 1 {
		t.Fatalf("check should fail on the web shell, got %d", code)
	}
	if !strings.Contains(out.String(), "var/www/up.php") || !strings.Contains(out.String(), "journal head") {
		t.Fatalf("check output:\n%s", out.String())
	}
	out.Reset()
	if code := run([]string{"check", "-baseline", base, "-journal", journal}, &out, &errb); code != 0 || !strings.Contains(out.String(), "no changes") {
		t.Fatalf("second check must be quiet: %d\n%s", code, out.String())
	}

	out.Reset()
	if code := run([]string{"verify", "-baseline", base, journal}, &out, &errb); code != 0 || !strings.Contains(out.String(), "signatures checked") {
		t.Fatalf("verify %d: %s%s", code, out.String(), errb.String())
	}
	t.Setenv("SEALFS_KEY", "wrong")
	if code := run([]string{"verify", journal}, &out, &errb); code != 1 {
		t.Fatal("wrong key must fail")
	}
}

func TestDemoAndTamper(t *testing.T) {
	dir := t.TempDir()
	j, b, bad := filepath.Join(dir, "j.jsonl"), filepath.Join(dir, "b.json"), filepath.Join(dir, "bad.jsonl")
	var out, errb bytes.Buffer
	if code := run([]string{"demo", "-journal", j, "-baseline", b, "-tamper", bad}, &out, &errb); code != 0 {
		t.Fatalf("demo %d: %s", code, errb.String())
	}
	if code := run([]string{"verify", "-baseline", b, j}, &out, &errb); code != 0 {
		t.Fatalf("clean demo journal fails: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"verify", bad}, &out, &errb); code != 1 || !strings.Contains(out.String(), "edited") {
		t.Fatalf("tampered journal: %d %s", code, out.String())
	}
	if code := run([]string{"demo", "-journal", j, "-baseline", b}, &out, &errb); code != 1 {
		t.Fatal("demo must not overwrite a journal")
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "verify") {
		t.Fatal("usage")
	}
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatal("unknown command")
	}
	if code := run([]string{"watch"}, &out, &errb); code != 1 {
		t.Fatal("watch without journal must fail")
	}
}
