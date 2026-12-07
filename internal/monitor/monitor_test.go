package monitor

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

type fake struct {
	mu sync.Mutex
	st snapshot.State
}

func (f *fake) Name() string { return "fake" }

func (f *fake) Snapshot(context.Context) (snapshot.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := snapshot.State{}
	for k, v := range f.st {
		out[k] = v
	}
	return out, nil
}

func (f *fake) put(p, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.st[p] = snapshot.Entry{Path: p, Size: int64(len(body)), Mode: 0o644, Hash: snapshot.HashBytes([]byte(body))}
}

func (f *fake) del(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.st, p)
}

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func setup(t *testing.T, j *chain.Journal) (*fake, *Monitor, snapshot.Baseline) {
	t.Helper()
	src := &fake{st: snapshot.State{}}
	src.put("etc/passwd", "root")
	src.put("var/www/index.html", "hi")
	st, _ := src.Snapshot(context.Background())
	b := snapshot.NewBaseline("/srv", st, t0)
	m, err := New(src, j, b, func() time.Time { return t0.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	return src, m, b
}

func TestScanJournalsAndSeals(t *testing.T) {
	j := chain.Memory([]byte("k"))
	src, m, _ := setup(t, j)
	ch, cancel := m.Subscribe()
	defer cancel()

	if evs, err := m.Scan(context.Background()); err != nil || len(evs) != 0 {
		t.Fatalf("quiet scan: %v %v", evs, err)
	}
	if j.Len() != 1 {
		t.Fatal("a quiet scan must not add records")
	}

	src.put("var/www/up.php", "x")
	src.put("etc/passwd", "root\nmallory")
	src.del("var/www/index.html")
	evs, err := m.Scan(context.Background())
	if err != nil || len(evs) != 3 {
		t.Fatalf("scan: %v %v", evs, err)
	}
	u := <-ch
	if len(u.Events) != 3 || u.Seal == nil || u.Seal.Changes != 3 || u.Head != j.Head() {
		t.Fatalf("update %+v", u)
	}
	byPath := map[string]Event{}
	for _, e := range evs {
		byPath[e.Change.Path] = e
	}
	if byPath["var/www/up.php"].Verdict.Rule != "web-shell" || byPath["etc/passwd"].Verdict.Severity != policy.High {
		t.Fatalf("verdicts %+v", byPath)
	}
	if res := m.Verify(); !res.OK || res.Records != 5 {
		t.Fatalf("verify %+v", res)
	}
	if e, ok := m.Event(evs[0].Seq); !ok || e.Hash == "" {
		t.Fatal("event lookup")
	}
	v := m.View()
	if v.Scans != 2 || len(v.Events) != 3 || len(v.Current) != 2 {
		t.Fatalf("view %+v", v)
	}
}

func TestRestartReplaysInsteadOfRelogging(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j.jsonl")
	j, _, err := chain.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	src, m, b := setup(t, j)
	src.put("etc/cron.d/job", "* * * * * x")
	if _, err := m.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()

	j2, _, err := chain.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j2.Close() }()
	m2, err := New(src, j2, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.View().Events) != 1 {
		t.Fatal("events must be reloaded from the journal")
	}
	if evs, _ := m2.Scan(context.Background()); len(evs) != 0 {
		t.Fatalf("restart re-logged %d changes", len(evs))
	}
}

func TestJournalFromOtherBaselineRefused(t *testing.T) {
	j := chain.Memory(nil)
	setup(t, j)
	other := snapshot.NewBaseline("/other", snapshot.State{"x": {Path: "x", Hash: "1"}}, t0)
	if _, err := New(&fake{st: snapshot.State{}}, j, other, nil); err == nil {
		t.Fatal("mismatched baseline accepted")
	}
}

func TestRun(t *testing.T) {
	src, m, _ := setup(t, chain.Memory(nil))
	ch, cancel := m.Subscribe()
	defer cancel()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go m.Run(ctx, 5*time.Millisecond, func(err error) { t.Error(err) })
	src.put("home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA")
	select {
	case u := <-ch:
		if u.Events[0].Verdict.Severity != policy.Critical {
			t.Fatalf("%+v", u.Events[0].Verdict)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run never scanned")
	}
}
