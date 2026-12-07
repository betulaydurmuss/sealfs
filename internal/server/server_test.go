package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/demo"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
)

var start = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

func newServer(t *testing.T, token string) (*httptest.Server, *demo.Scenario, *monitor.Monitor) {
	t.Helper()
	s := demo.New(7)
	m, err := monitor.New(s.FS, chain.Memory([]byte("k")), s.Baseline(start), s.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.History(context.Background(), m, start, start.Add(72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(Options{Monitor: m, Token: token, Heartbeat: 20 * time.Millisecond, Meta: Meta{Version: "test"}}))
	t.Cleanup(ts.Close)
	return ts, s, m
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestAPI(t *testing.T) {
	ts, _, m := newServer(t, "")
	var sum struct {
		Changes int    `json:"changes"`
		Records int    `json:"records"`
		Signed  bool   `json:"signed"`
		Head    string `json:"head"`
	}
	res := get(t, ts.URL+"/api/summary", &sum)
	if res.StatusCode != 200 || sum.Changes == 0 || !sum.Signed || sum.Head == chain.Zero {
		t.Fatalf("summary %+v", sum)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("csp")
	}

	var evs []monitor.Event
	get(t, ts.URL+"/api/events?severity=critical", &evs)
	if len(evs) == 0 || evs[0].Verdict.Severity.String() != "critical" {
		t.Fatalf("events %+v", evs)
	}
	if len(evs) > 1 && evs[0].Seq < evs[1].Seq {
		t.Fatal("events must be newest first")
	}
	var shells []monitor.Event
	get(t, ts.URL+"/api/events?q=T1505.003", &shells)
	if len(shells) == 0 {
		t.Fatal("search by technique")
	}

	var detail struct {
		Seq    int           `json:"seq"`
		Record chain.Record  `json:"record"`
		Before *chain.Record `json:"before"`
		URL    string        `json:"technique_url"`
	}
	get(t, fmt.Sprintf("%s/api/events/%d", ts.URL, evs[0].Seq), &detail)
	if detail.Record.Hash == "" || detail.Before == nil || detail.Record.Prev != detail.Before.Hash || detail.URL == "" {
		t.Fatalf("detail %+v", detail)
	}
	for path, code := range map[string]int{"/api/events/99999": 404, "/api/events/x": 400, "/api/events?severity=loud": 400} {
		if res := get(t, ts.URL+path, nil); res.StatusCode != code {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}

	var ch struct {
		Total int    `json:"total"`
		Links []Link `json:"links"`
	}
	get(t, ts.URL+"/api/chain?limit=5", &ch)
	if ch.Total != len(m.View().Records) || len(ch.Links) != 5 || ch.Links[4].Seq != ch.Total-1 {
		t.Fatalf("chain %+v", ch)
	}
	get(t, ts.URL+"/api/chain?from=0&limit=2", &ch)
	if ch.Links[0].Kind != chain.Genesis || ch.Links[1].Prev != ch.Links[0].Hash {
		t.Fatalf("chain head %+v", ch.Links)
	}

	var ver chain.Result
	get(t, ts.URL+"/api/verify", &ver)
	if !ver.OK || !ver.Checked || ver.Records != ch.Total {
		t.Fatalf("verify %+v", ver)
	}
	var tree struct {
		Files    int   `json:"files"`
		Children []any `json:"children"`
	}
	get(t, ts.URL+"/api/tree?depth=3", &tree)
	if tree.Files == 0 || len(tree.Children) == 0 {
		t.Fatalf("tree %+v", tree)
	}
	var drift []DriftItem
	get(t, ts.URL+"/api/drift", &drift)
	if len(drift) == 0 || drift[0].Verdict.Severity.String() != "critical" {
		t.Fatalf("drift %+v", drift)
	}
	var rules struct {
		Rules []any `json:"rules"`
	}
	get(t, ts.URL+"/api/rules", &rules)
	if len(rules.Rules) == 0 {
		t.Fatal("rules")
	}
}

func TestTokenGuard(t *testing.T) {
	ts, _, _ := newServer(t, "s3cret")
	if res := get(t, ts.URL+"/api/summary", nil); res.StatusCode != 401 {
		t.Fatalf("no token %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=s3cret", nil); res.StatusCode != 200 {
		t.Fatalf("query token %d", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/verify", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("bearer %v %v", res, err)
	}
	_ = res.Body.Close()
	if res := get(t, ts.URL+"/healthz", nil); res.StatusCode != 200 {
		t.Fatal("healthz must stay open")
	}
}

func TestUIServed(t *testing.T) {
	ts, _, _ := newServer(t, "")
	for _, p := range []string{"/", "/app.js", "/viz.js", "/styles.css", "/favicon.svg"} {
		if res := get(t, ts.URL+p, nil); res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestStream(t *testing.T) {
	ts, s, m := newServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	want := []string{"event: hello", "event: update"}
	for sc.Scan() && len(want) > 0 {
		if sc.Text() == want[0] {
			if want[0] == "event: hello" {
				s.FS.Write("etc/cron.d/new", []byte("x"), 0o644)
				if _, err := m.Scan(context.Background()); err != nil {
					t.Error(err)
				}
			}
			want = want[1:]
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing %v", want)
	}
}
