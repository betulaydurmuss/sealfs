// Package report turns the monitor's view into a summary for the panel
// and renders change lists as a table, JSON or Markdown.
package report

import (
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/attack"
	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Summary is the aggregate view for the panel.
type Summary struct {
	Root       string         `json:"root"`
	Baseline   string         `json:"baseline"`
	Taken      time.Time      `json:"taken"`
	Files      int            `json:"files"`
	Dirs       int            `json:"dirs"`
	Bytes      int64          `json:"bytes"`
	Scans      int            `json:"scans"`
	LastScan   time.Time      `json:"last_scan"`
	Records    int            `json:"records"`
	Head       string         `json:"head"`
	Signed     bool           `json:"signed"`
	Changes    int            `json:"changes"`
	BySeverity map[string]int `json:"by_severity"`
	ByKind     map[string]int `json:"by_kind"`
	Risk       int            `json:"risk"`
	Drift      int            `json:"drift"`
	Timeline   []Bucket       `json:"timeline"`
	Techniques []TechniqueHit `json:"techniques"`
	TopDirs    []DirStat      `json:"top_dirs"`
	Rules      []RuleHit      `json:"rules"`
}

// Bucket counts changes in one time slice by severity.
type Bucket struct {
	Start    time.Time `json:"start"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	Low      int       `json:"low"`
	Info     int       `json:"info"`
}

// TechniqueHit counts changes per ATT&CK technique.
type TechniqueHit struct {
	attack.Technique
	Count    int    `json:"count"`
	Severity string `json:"severity,omitempty"`
}

// DirStat counts changes under one top-level directory.
type DirStat struct {
	Dir     string `json:"dir"`
	Files   int    `json:"files"`
	Changes int    `json:"changes"`
	Worst   string `json:"worst,omitempty"`
}

// RuleHit counts changes per policy rule.
type RuleHit struct {
	Name     string `json:"name"`
	Title    string `json:"title"`
	Count    int    `json:"count"`
	Severity string `json:"severity"`
}

const buckets = 48

// weights turn severities into a 0-100 risk figure.
var weights = map[policy.Severity]int{policy.Low: 1, policy.Medium: 4, policy.High: 10, policy.Critical: 25}

// Build summarises a monitor view.
func Build(v monitor.View) Summary {
	s := Summary{
		Root:       v.Baseline.Root,
		Baseline:   v.Baseline.Digest,
		Taken:      v.Baseline.Taken,
		Scans:      v.Scans,
		LastScan:   v.LastScan,
		Records:    len(v.Records),
		Head:       chain.Zero,
		Signed:     v.Signed,
		Changes:    len(v.Events),
		BySeverity: map[string]int{},
		ByKind:     map[string]int{},
		Drift:      len(snapshot.Diff(v.Base, v.Current)),
	}
	if n := len(v.Records); n > 0 {
		s.Head = v.Records[n-1].Hash
	}
	dirs := map[string]*DirStat{}
	dir := func(p string) *DirStat {
		top, _, _ := strings.Cut(p, "/")
		d := dirs[top]
		if d == nil {
			d = &DirStat{Dir: top}
			dirs[top] = d
		}
		return d
	}
	for _, e := range v.Current {
		switch {
		case e.Mode.IsRegular():
			s.Files++
			s.Bytes += e.Size
			if strings.Contains(e.Path, "/") {
				dir(e.Path).Files++
			}
		case e.Mode.IsDir():
			s.Dirs++
		}
	}

	hits := map[string]*TechniqueHit{}
	rules := map[string]*RuleHit{}
	for _, e := range v.Events {
		sev := e.Verdict.Severity
		s.BySeverity[sev.String()]++
		s.ByKind[string(e.Change.Kind)]++
		s.Risk += weights[sev]
		d := dir(e.Change.Path)
		d.Changes++
		d.Worst = worse(d.Worst, sev)
		if t := e.Verdict.Technique; t != nil {
			h := hits[t.ID]
			if h == nil {
				h = &TechniqueHit{Technique: *t}
				hits[t.ID] = h
			}
			h.Count++
			h.Severity = worse(h.Severity, sev)
		}
		r := rules[e.Verdict.Rule]
		if r == nil {
			r = &RuleHit{Name: e.Verdict.Rule, Title: e.Verdict.Title}
			rules[e.Verdict.Rule] = r
		}
		r.Count++
		r.Severity = worse(r.Severity, sev)
	}
	s.Risk = min(s.Risk, 100)

	for _, t := range attack.All() {
		if h := hits[t.ID]; h != nil {
			s.Techniques = append(s.Techniques, *h)
		} else {
			s.Techniques = append(s.Techniques, TechniqueHit{Technique: t})
		}
	}
	for _, d := range dirs {
		s.TopDirs = append(s.TopDirs, *d)
	}
	sort.Slice(s.TopDirs, func(i, j int) bool {
		a, b := s.TopDirs[i], s.TopDirs[j]
		if a.Changes != b.Changes {
			return a.Changes > b.Changes
		}
		return a.Dir < b.Dir
	})
	for _, r := range rules {
		s.Rules = append(s.Rules, *r)
	}
	sort.Slice(s.Rules, func(i, j int) bool {
		if s.Rules[i].Count != s.Rules[j].Count {
			return s.Rules[i].Count > s.Rules[j].Count
		}
		return s.Rules[i].Name < s.Rules[j].Name
	})
	s.Timeline = timeline(v.Events, v.Baseline.Taken, v.LastScan)
	return s
}

func timeline(evs []monitor.Event, from, to time.Time) []Bucket {
	if len(evs) == 0 {
		return nil
	}
	if from.IsZero() || evs[0].Time.Before(from) {
		from = evs[0].Time
	}
	if last := evs[len(evs)-1].Time; last.After(to) {
		to = last
	}
	step := to.Sub(from) / buckets
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if step <= d {
			step = d
			break
		}
	}
	start := from.Truncate(step)
	n := int(to.Sub(start)/step) + 1
	out := make([]Bucket, n)
	for i := range out {
		out[i].Start = start.Add(time.Duration(i) * step)
	}
	for _, e := range evs {
		i := int(e.Time.Sub(start) / step)
		if i < 0 || i >= n {
			continue
		}
		switch e.Verdict.Severity {
		case policy.Critical:
			out[i].Critical++
		case policy.High:
			out[i].High++
		case policy.Medium:
			out[i].Medium++
		case policy.Low:
			out[i].Low++
		default:
			out[i].Info++
		}
	}
	return out
}

func worse(cur string, s policy.Severity) string {
	if cur != "" {
		if c, _ := policy.ParseSeverity(cur); c >= s {
			return cur
		}
	}
	return s.String()
}
