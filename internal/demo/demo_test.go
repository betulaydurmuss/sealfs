package demo

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
)

var start = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

func run(t *testing.T, seed uint64) (*Scenario, *monitor.Monitor, *chain.Journal) {
	t.Helper()
	s := New(seed)
	j := chain.Memory([]byte("demo"))
	m, err := monitor.New(s.FS, j, s.Baseline(start), s.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.History(context.Background(), m, start, start.Add(72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	return s, m, j
}

func TestHistoryTriggersTheStory(t *testing.T) {
	_, m, j := run(t, 7)
	rules := map[string]policy.Severity{}
	for _, e := range m.View().Events {
		rules[e.Verdict.Rule] = e.Verdict.Severity
	}
	for _, r := range []string{"web-shell", "ssh-keys", "cron", "binary-added", "binary-replaced", "setuid", "sudoers",
		"log-removed", "systemd", "web-script", "accounts", "config", "perms", "world-writable", "churn"} {
		if _, ok := rules[r]; !ok {
			t.Errorf("rule %s never fired", r)
		}
	}
	if res := j.Verify(); !res.OK {
		t.Fatalf("demo chain broken: %+v", res.Break)
	}
}

func TestHistoryTimesFollowScript(t *testing.T) {
	_, m, _ := run(t, 7)
	evs := m.View().Events
	for i := 1; i < len(evs); i++ {
		if evs[i].Time.Before(evs[i-1].Time) {
			t.Fatal("events out of order")
		}
	}
	if evs[0].Time.Before(start) || evs[len(evs)-1].Time.After(start.Add(72*time.Hour)) {
		t.Fatalf("events outside the scripted window: %v .. %v", evs[0].Time, evs[len(evs)-1].Time)
	}
}

func TestHistoryStopsAtUntil(t *testing.T) {
	s := New(1)
	m, _ := monitor.New(s.FS, chain.Memory(nil), s.Baseline(start), s.Clock.Now)
	if err := s.History(context.Background(), m, start, start.Add(12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, e := range m.View().Events {
		if e.Time.After(start.Add(12 * time.Hour)) {
			t.Fatal("step after until ran")
		}
	}
	if s.Clock.Now().Before(time.Now().Add(-time.Minute)) {
		t.Fatal("clock must be real after history")
	}
}

func TestDeterministic(t *testing.T) {
	_, _, a := run(t, 3)
	_, _, b := run(t, 3)
	if a.Head() != b.Head() {
		t.Fatal("same seed must give the same chain")
	}
}

func TestTicksScanCleanly(t *testing.T) {
	s, m, j := run(t, 9)
	for range 200 {
		s.Tick()
		if _, err := m.Scan(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if res := j.Verify(); !res.OK {
		t.Fatalf("%+v", res.Break)
	}
}

func TestMemFS(t *testing.T) {
	c := &Clock{}
	c.Set(start)
	f := NewMemFS("/x", c.Now)
	f.Write("a/b/c.txt", []byte("hi"), 0o600)
	f.Symlink("a/link", "/etc")
	st, _ := f.Snapshot(context.Background())
	if !st["a"].IsDir() || !st["a/b"].IsDir() || st["a/b/c.txt"].Size != 2 || st["a/link"].Link != "/etc" {
		t.Fatalf("%+v", st)
	}
	f.Chmod("a/b/c.txt", 0o644|fs.ModeSetuid)
	st, _ = f.Snapshot(context.Background())
	if st["a/b/c.txt"].Mode&fs.ModeSetuid == 0 {
		t.Fatal("chmod")
	}
	f.Remove("a/b/c.txt")
	if f.Has("a/b/c.txt") {
		t.Fatal("remove")
	}
}
