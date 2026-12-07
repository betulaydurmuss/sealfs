package policy

import (
	"encoding/json"
	"io/fs"
	"testing"

	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

func change(kind snapshot.Kind, path string, oldMode, newMode fs.FileMode) snapshot.Change {
	c := snapshot.Change{Kind: kind, Path: path}
	if kind != snapshot.Added {
		c.Old = &snapshot.Entry{Path: path, Mode: oldMode}
	}
	if kind != snapshot.Removed {
		c.New = &snapshot.Entry{Path: path, Mode: newMode}
	}
	return c
}

func TestPathRules(t *testing.T) {
	for _, c := range []struct {
		kind snapshot.Kind
		path string
		rule string
		sev  Severity
		tech string
	}{
		{snapshot.Added, "var/www/html/uploads/img.php", "web-shell", Critical, "T1505.003"},
		{snapshot.Modified, "var/www/html/index.php", "web-script", High, "T1505.003"},
		{snapshot.Added, "var/www/html/logo.png", "other", Low, ""},
		{snapshot.Modified, "home/deploy/.ssh/authorized_keys", "ssh-keys", Critical, "T1098.004"},
		{snapshot.Added, "etc/sudoers.d/90-backdoor", "sudoers", Critical, "T1548.003"},
		{snapshot.Modified, "etc/passwd", "accounts", High, "T1136.001"},
		{snapshot.Added, "etc/cron.d/updater", "cron", High, "T1053.003"},
		{snapshot.Added, "etc/systemd/system/sync.service", "systemd", High, "T1543.002"},
		{snapshot.Modified, "usr/bin/ssh", "binary-replaced", Critical, "T1554"},
		{snapshot.Added, "usr/local/bin/helper", "binary-added", High, "T1554"},
		{snapshot.Removed, "usr/bin/last", "binary-removed", Medium, "T1554"},
		{snapshot.Modified, "etc/ssh/sshd_config", "config", Medium, "T1565.001"},
		{snapshot.Modified, "var/log/auth.log", "churn", Info, ""},
		{snapshot.Removed, "var/log/auth.log", "log-removed", High, "T1070.004"},
		{snapshot.Modified, "home/alice/notes.txt", "other", Low, ""},
	} {
		v := Classify(change(c.kind, c.path, 0o644, 0o644))
		tech := ""
		if v.Technique != nil {
			tech = v.Technique.ID
		}
		if v.Rule != c.rule || v.Severity != c.sev || tech != c.tech {
			t.Errorf("%s %s: got %s/%s/%s, want %s/%s/%s", c.kind, c.path, v.Rule, v.Severity, tech, c.rule, c.sev, c.tech)
		}
	}
}

func TestModeRules(t *testing.T) {
	v := Classify(change(snapshot.Perms, "usr/local/share/tool", 0o755, 0o755|fs.ModeSetuid))
	if v.Rule != "setuid" || v.Severity != Critical {
		t.Fatalf("setuid: %+v", v)
	}
	v = Classify(change(snapshot.Perms, "opt/app/run.sh", 0o755, 0o757))
	if v.Rule != "world-writable" || v.Severity != High {
		t.Fatalf("world-writable: %+v", v)
	}
	v = Classify(change(snapshot.Perms, "tmp", fs.ModeDir|0o755, fs.ModeDir|fs.ModeSticky|0o777))
	if v.Rule == "world-writable" {
		t.Fatal("sticky world-writable dir is normal (/tmp)")
	}
	v = Classify(change(snapshot.Perms, "home/alice/a.txt", 0o644, 0o600))
	if v.Rule != "perms" || v.Severity != Low {
		t.Fatalf("plain perms: %+v", v)
	}
	v = Classify(change(snapshot.Added, "home/alice/run", 0, 0o4755|fs.ModeSetuid))
	if v.Rule != "setuid" {
		t.Fatalf("new setuid file: %+v", v)
	}
}

func TestDirectories(t *testing.T) {
	v := Classify(change(snapshot.Added, "usr/local/bin", 0, fs.ModeDir|0o755))
	if v.Rule != "directory" || v.Severity != Low {
		t.Fatalf("new dir graded as %+v", v)
	}
	v = Classify(change(snapshot.Perms, "var/www/html/uploads", fs.ModeDir|0o755, fs.ModeDir|0o777))
	if v.Rule != "world-writable" {
		t.Fatalf("world-writable dir: %+v", v)
	}
}

func TestWorseVerdictWinsAndKeepsReasons(t *testing.T) {
	v := Classify(change(snapshot.Perms, "etc/sudoers", 0o440, 0o442))
	if v.Rule != "sudoers" || v.Severity != Critical || len(v.Reasons) != 2 {
		t.Fatalf("%+v", v)
	}
}

func TestRulesAreValid(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules {
		if seen[r.Name] {
			t.Errorf("duplicate rule %s", r.Name)
		}
		seen[r.Name] = true
		if len(r.Paths) == 0 || r.Title == "" {
			t.Errorf("rule %s incomplete", r.Name)
		}
	}
	if Rules[len(Rules)-1].Paths[0] != "**" {
		t.Fatal("the last rule must catch everything")
	}
}

func TestSeverityText(t *testing.T) {
	b, _ := json.Marshal(High)
	var s Severity
	if string(b) != `"high"` || json.Unmarshal([]byte(`"CRITICAL"`), &s) != nil || s != Critical {
		t.Fatal("text round trip")
	}
	if _, err := ParseSeverity("x"); err == nil {
		t.Fatal("bogus severity")
	}
}
