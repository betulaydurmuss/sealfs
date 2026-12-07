package snapshot

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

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

func TestDirSnapshotAndDiff(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/passwd", "root:x:0:0\n")
	write(t, root, "var/www/index.html", "<h1>hi</h1>")
	write(t, root, "var/log/app.log", "one\n")
	d := Dir{Root: root, Skip: []string{"var/log/**"}}

	before, err := d.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := before["var/log/app.log"]; ok {
		t.Fatal("skipped path recorded")
	}
	if e := before["etc/passwd"]; e.Hash != HashBytes([]byte("root:x:0:0\n")) || e.Size != 11 {
		t.Fatalf("entry %+v", e)
	}
	if !before["etc"].IsDir() {
		t.Fatal("directories are recorded")
	}

	write(t, root, "etc/passwd", "root:x:0:0\nevil:x:0:0\n")
	write(t, root, "var/www/shell.php", "<?php /* dropped */ ?>")
	if err := os.Remove(filepath.Join(root, "var", "www", "index.html")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, "etc"), now, now); err != nil {
		t.Fatal(err)
	}
	after, err := d.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Kind{}
	for _, c := range Diff(before, after) {
		got[c.Path] = c.Kind
	}
	want := map[string]Kind{"etc/passwd": Modified, "var/www/shell.php": Added, "var/www/index.html": Removed}
	if len(got) != len(want) {
		t.Fatalf("changes %v", got)
	}
	for p, k := range want {
		if got[p] != k {
			t.Errorf("%s: got %s want %s", p, got[p], k)
		}
	}
}

func TestPermsAndLinks(t *testing.T) {
	old := State{
		"usr/bin/tool": {Path: "usr/bin/tool", Mode: 0o755, Hash: "a"},
		"etc/alt":      {Path: "etc/alt", Mode: fs.ModeSymlink | 0o777, Link: "/usr/bin/a"},
	}
	now := State{
		"usr/bin/tool": {Path: "usr/bin/tool", Mode: 0o755 | fs.ModeSetuid, Hash: "a"},
		"etc/alt":      {Path: "etc/alt", Mode: fs.ModeSymlink | 0o777, Link: "/tmp/b"},
	}
	cs := Diff(old, now)
	if len(cs) != 2 || cs[0].Kind != Relinked || cs[1].Kind != Perms {
		t.Fatalf("%+v", cs)
	}
}

func TestSymlinkNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	root := t.TempDir()
	write(t, root, "real/file", "x")
	if err := os.Symlink("/etc", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	st, err := Dir{Root: root}.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e := st["link"]; e.Link != "/etc" || e.Hash != "" {
		t.Fatalf("link entry %+v", e)
	}
	for p := range st {
		if filepath.Dir(p) == "link" {
			t.Fatal("followed a symlink")
		}
	}
}

func TestDigestOrderIndependent(t *testing.T) {
	a := State{"a": {Path: "a", Hash: "1"}, "b": {Path: "b", Hash: "2"}}
	b := State{"b": {Path: "b", Hash: "2"}, "a": {Path: "a", Hash: "1"}}
	if a.Digest() != b.Digest() {
		t.Fatal("digest depends on map order")
	}
	b["a"] = Entry{Path: "a", Hash: "9"}
	if a.Digest() == b.Digest() {
		t.Fatal("digest ignores content")
	}
}

func TestBaselineRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	st := State{"etc/hosts": {Path: "etc/hosts", Size: 3, Mode: 0o644, Hash: HashBytes([]byte("abc"))}}
	p := filepath.Join(dir, "baseline.json")
	if err := NewBaseline("/srv", st, time.Unix(0, 0)).Save(p); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(p)
	if err != nil || len(b.Entries) != 1 || b.State().Digest() != st.Digest() {
		t.Fatalf("load %+v %v", b, err)
	}
	data, _ := os.ReadFile(p)
	tampered := []byte(strings.Replace(string(data), `"size": 3`, `"size": 4`, 1))
	if err := os.WriteFile(p, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(p); err == nil {
		t.Fatal("edited baseline accepted")
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pat, p string
		want   bool
	}{
		{"etc/passwd", "etc/passwd", true},
		{"etc/*", "etc/passwd", true},
		{"etc/*", "etc/ssh/sshd_config", false},
		{"etc/**", "etc/ssh/sshd_config", true},
		{"**/.ssh/authorized_keys", "home/deploy/.ssh/authorized_keys", true},
		{"**/.ssh/authorized_keys", ".ssh/authorized_keys", true},
		{"var/www/**/*.php", "var/www/html/up/x.php", true},
		{"var/www/**/*.php", "var/www/x.php", true},
		{"var/www/**/*.php", "var/www/x.html", false},
		{"**", "anything/at/all", true},
		{"[", "x", false},
	} {
		if got := Match(c.pat, c.p); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.pat, c.p, got)
		}
	}
}
