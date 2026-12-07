package report

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func file(p, body string) snapshot.Entry {
	return snapshot.Entry{Path: p, Size: int64(len(body)), Mode: 0o644, Hash: snapshot.HashBytes([]byte(body))}
}

func event(seq int, c snapshot.Change, at time.Time) monitor.Event {
	return monitor.Event{Seq: seq, Time: at, Change: c, Verdict: policy.Classify(c), Hash: "h"}
}

func view() monitor.View {
	base := snapshot.State{
		"etc":            {Path: "etc", Mode: fs.ModeDir | 0o755},
		"etc/passwd":     file("etc/passwd", "root"),
		"var/www/a":      file("var/www/a", "x"),
		"var/www/b":      file("var/www/b", "y"),
		"var/log/syslog": file("var/log/syslog", "1"),
	}
	cur := snapshot.State{}
	for k, v := range base {
		cur[k] = v
	}
	shell := file("var/www/up.php", "x")
	cur["var/www/up.php"] = shell
	pw := file("etc/passwd", "root\nmallory")
	cur["etc/passwd"] = pw
	old := base["etc/passwd"]
	evs := []monitor.Event{
		event(1, snapshot.Change{Kind: snapshot.Added, Path: "var/www/up.php", New: &shell}, t0.Add(time.Hour)),
		event(2, snapshot.Change{Kind: snapshot.Modified, Path: "etc/passwd", Old: &old, New: &pw}, t0.Add(2*time.Hour)),
	}
	return monitor.View{
		Baseline: snapshot.NewBaseline("/srv", base, t0), Base: base, Current: cur, Events: evs,
		Records: []chain.Record{{Hash: "a"}, {Hash: "b"}, {Hash: "c"}}, Scans: 3, LastScan: t0.Add(3 * time.Hour),
	}
}

func TestBuild(t *testing.T) {
	s := Build(view())
	if s.Files != 5 || s.Changes != 2 || s.Drift != 2 || s.Records != 3 || s.Head != "c" {
		t.Fatalf("%+v", s)
	}
	if s.BySeverity["critical"] != 1 || s.BySeverity["high"] != 1 || s.Risk != 35 {
		t.Fatalf("severity %v risk %d", s.BySeverity, s.Risk)
	}
	if s.TopDirs[0].Dir != "etc" && s.TopDirs[0].Dir != "var" {
		t.Fatalf("dirs %+v", s.TopDirs)
	}
	var web bool
	for _, h := range s.Techniques {
		web = web || (h.ID == "T1505.003" && h.Count == 1 && h.Severity == "critical")
	}
	if !web {
		t.Fatalf("techniques %+v", s.Techniques)
	}
	total := 0
	for _, b := range s.Timeline {
		total += b.Critical + b.High + b.Medium + b.Low + b.Info
	}
	if total != 2 {
		t.Fatalf("timeline %d", total)
	}
}

func TestTree(t *testing.T) {
	root := Tree(view(), 3, 2)
	if root.Files != 5 || root.Changes != 2 || root.Worst != "critical" {
		t.Fatalf("root %+v", root)
	}
	var varNode *Node
	for _, c := range root.Children {
		if c.Name == "var" {
			varNode = c
		}
	}
	if varNode == nil || varNode.Worst != "critical" || len(varNode.Children) != 2 {
		t.Fatalf("var %+v", varNode)
	}
	www := varNode.Children[0]
	if www.Name != "www" || len(www.Children) != 2 || www.Children[1].Name != "…" {
		t.Fatalf("width cap: %+v", www)
	}
}

func TestRender(t *testing.T) {
	evs := view().Events
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Render(&buf, f, "/srv", evs, "abc"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "var/www/up.php") {
			t.Errorf("%s output lacks the path:\n%s", f, buf.String())
		}
	}
	var buf bytes.Buffer
	_ = Render(&buf, "json", "/srv", nil, "")
	var back struct {
		Changes []monitor.Event `json:"changes"`
	}
	if json.Unmarshal(buf.Bytes(), &back) != nil || back.Changes == nil {
		t.Fatal("changes must encode as a list")
	}
	if Render(&buf, "xml", "/srv", nil, "") == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestDetail(t *testing.T) {
	a, b := file("x", "1"), file("x", "22")
	b.Mode = 0o600
	if d := Detail(snapshot.Change{Kind: snapshot.Modified, Old: &a, New: &b}); !strings.Contains(d, "1 -> 2 bytes") {
		t.Fatal(d)
	}
	if d := Detail(snapshot.Change{Kind: snapshot.Perms, Old: &a, New: &b}); !strings.Contains(d, "-rw-------") {
		t.Fatal(d)
	}
}
