// Package monitor rescans a source, grades what changed since the last
// scan, seals it into the journal and tells subscribers.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Event is one graded change as it sits in the journal.
type Event struct {
	Seq     int             `json:"seq"`
	Time    time.Time       `json:"time"`
	Change  snapshot.Change `json:"change"`
	Verdict policy.Verdict  `json:"verdict"`
	Hash    string          `json:"hash"`
}

// Update is pushed to subscribers after a scan that found changes.
type Update struct {
	Events []Event       `json:"events"`
	Seal   *chain.Record `json:"seal,omitempty"`
	Head   string        `json:"head"`
	Scans  int           `json:"scans"`
}

// Monitor is safe for concurrent use.
type Monitor struct {
	mu       sync.RWMutex
	src      snapshot.Source
	journal  *chain.Journal
	baseline snapshot.Baseline
	base     snapshot.State
	last     snapshot.State
	events   []Event
	scans    int
	lastScan time.Time
	subs     map[chan Update]struct{}
	now      func() time.Time
}

// New binds a source to a journal. An empty journal gets a genesis record
// for the baseline; an existing one must have been started from the same
// baseline, and its changes are replayed so a restart does not log them
// twice.
func New(src snapshot.Source, j *chain.Journal, b snapshot.Baseline, now func() time.Time) (*Monitor, error) {
	if now == nil {
		now = time.Now
	}
	m := &Monitor{src: src, journal: j, baseline: b, base: b.State(), subs: map[chan Update]struct{}{}, now: now}
	recs := j.Records()
	if len(recs) == 0 {
		if _, err := j.Append(chain.Record{Kind: chain.Genesis, Time: b.Taken, Root: b.Root, Baseline: b.Digest, Files: m.base.Files()}); err != nil {
			return nil, err
		}
		recs = j.Records()
	}
	if recs[0].Baseline != b.Digest {
		return nil, fmt.Errorf("journal was started from baseline %.12s, not %.12s", recs[0].Baseline, b.Digest)
	}
	m.last = replay(m.base, recs)
	for _, r := range recs {
		if r.Kind == chain.Change && r.Change != nil && r.Verdict != nil {
			m.events = append(m.events, Event{Seq: r.Seq, Time: r.Time, Change: *r.Change, Verdict: *r.Verdict, Hash: r.Hash})
		}
	}
	return m, nil
}

// replay applies logged changes to the baseline to recover the last state.
func replay(base snapshot.State, recs []chain.Record) snapshot.State {
	st := make(snapshot.State, len(base))
	for p, e := range base {
		st[p] = e
	}
	for _, r := range recs {
		if r.Kind != chain.Change || r.Change == nil {
			continue
		}
		if r.Change.New == nil {
			delete(st, r.Change.Path)
		} else {
			st[r.Change.Path] = *r.Change.New
		}
	}
	return st
}

// Scan takes a snapshot, journals every change since the last one and
// seals the batch. It returns the new events.
func (m *Monitor) Scan(ctx context.Context) ([]Event, error) {
	cur, err := m.src.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.scans++
	at := m.now().UTC()
	m.lastScan = at
	changes := snapshot.Diff(m.last, cur)
	var fresh []Event
	for _, c := range changes {
		c := c
		v := policy.Classify(c)
		rec, err := m.journal.Append(chain.Record{Kind: chain.Change, Time: at, Change: &c, Verdict: &v})
		if err != nil {
			m.mu.Unlock()
			return fresh, err
		}
		fresh = append(fresh, Event{Seq: rec.Seq, Time: rec.Time, Change: c, Verdict: v, Hash: rec.Hash})
	}
	var seal *chain.Record
	if len(changes) > 0 {
		r, err := m.journal.Append(chain.Record{Kind: chain.Seal, Time: at, State: cur.Digest(), Changes: len(changes), Files: cur.Files()})
		if err != nil {
			m.mu.Unlock()
			return fresh, err
		}
		seal = &r
	}
	m.last = cur
	m.events = append(m.events, fresh...)
	u := Update{Events: fresh, Seal: seal, Head: m.journal.Head(), Scans: m.scans}
	m.mu.Unlock()

	if len(fresh) > 0 {
		m.broadcast(u)
	}
	return fresh, nil
}

// Run scans every interval until ctx ends. Scan errors are passed to
// onErr and do not stop the loop.
func (m *Monitor) Run(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := m.Scan(ctx); err != nil && onErr != nil && !errors.Is(err, context.Canceled) {
				onErr(err)
			}
		}
	}
}

// View is a consistent copy of the monitor's state for reporting.
type View struct {
	Baseline snapshot.Baseline
	Base     snapshot.State
	Current  snapshot.State
	Events   []Event
	Records  []chain.Record
	Scans    int
	LastScan time.Time
	Signed   bool
}

// View returns copies safe to read without locks.
func (m *Monitor) View() View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return View{
		Baseline: m.baseline, Base: m.base, Current: m.last,
		Events: append([]Event(nil), m.events...), Records: m.journal.Records(),
		Scans: m.scans, LastScan: m.lastScan, Signed: m.journal.Signed(),
	}
}

// Event looks a journaled change up by sequence number.
func (m *Monitor) Event(seq int) (Event, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, e := range m.events {
		if e.Seq == seq {
			return e, true
		}
	}
	return Event{}, false
}

// Verify re-checks the whole chain.
func (m *Monitor) Verify() chain.Result { return m.journal.Verify() }

// Subscribe returns a channel of updates and a function that ends it.
func (m *Monitor) Subscribe() (<-chan Update, func()) {
	ch := make(chan Update, 32)
	m.mu.Lock()
	m.subs[ch] = struct{}{}
	m.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			m.mu.Lock()
			delete(m.subs, ch)
			m.mu.Unlock()
			close(ch)
		})
	}
}

func (m *Monitor) broadcast(u Update) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for ch := range m.subs {
		select {
		case ch <- u:
		default: // a slow client misses an update rather than stalling scans
		}
	}
}
