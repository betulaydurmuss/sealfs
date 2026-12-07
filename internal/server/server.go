// Package server hosts the panel: a JSON API, a server-sent event stream
// and the embedded single-page UI.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/attack"
	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/report"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version  string        `json:"version"`
	Started  time.Time     `json:"started"`
	Mode     string        `json:"mode"`
	Journal  string        `json:"journal"`
	Interval time.Duration `json:"interval"`
}

// Options configure New.
type Options struct {
	Monitor *monitor.Monitor
	Log     *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token     string
	Meta      Meta
	Heartbeat time.Duration
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(s.meta))
	s.mux.Handle("GET /api/summary", s.guard(s.summary))
	s.mux.Handle("GET /api/events", s.guard(s.events))
	s.mux.Handle("GET /api/events/{seq}", s.guard(s.event))
	s.mux.Handle("GET /api/chain", s.guard(s.chain))
	s.mux.Handle("GET /api/verify", s.guard(s.verify))
	s.mux.Handle("GET /api/tree", s.guard(s.tree))
	s.mux.Handle("GET /api/drift", s.guard(s.drift))
	s.mux.Handle("GET /api/rules", s.guard(s.rules))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if s.opt.Log != nil && r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="sealfs"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opt.Meta)
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, report.Build(s.opt.Monitor.View()))
}

// events lists journaled changes, newest first.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	floor := policy.Info
	if v := q.Get("severity"); v != "" {
		var err error
		if floor, err = policy.ParseSeverity(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	needle := strings.ToLower(q.Get("q"))
	all := s.opt.Monitor.View().Events
	out := []monitor.Event{}
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		e := all[i]
		if e.Verdict.Severity < floor {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(e.Change.Path+" "+e.Verdict.Rule+" "+techID(e.Verdict)), needle) {
			continue
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, out)
}

func techID(v policy.Verdict) string {
	if v.Technique == nil {
		return ""
	}
	return v.Technique.ID
}

// event returns one change with its journal record and neighbours, so the
// panel can show the links on either side.
func (s *Server) event(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.Atoi(r.PathValue("seq"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "seq must be a number")
		return
	}
	e, ok := s.opt.Monitor.Event(seq)
	if !ok {
		writeError(w, http.StatusNotFound, "no change with that sequence number")
		return
	}
	recs := s.opt.Monitor.View().Records
	var history []monitor.Event
	for _, other := range s.opt.Monitor.View().Events {
		if other.Change.Path == e.Change.Path {
			history = append(history, other)
		}
	}
	out := struct {
		monitor.Event
		Record  chain.Record    `json:"record"`
		Before  *chain.Record   `json:"before,omitempty"`
		After   *chain.Record   `json:"after,omitempty"`
		URL     string          `json:"technique_url,omitempty"`
		Detail  string          `json:"detail"`
		History []monitor.Event `json:"history"`
	}{Event: e, Record: recs[seq], Detail: report.Detail(e.Change), History: history}
	if seq > 0 {
		out.Before = &recs[seq-1]
	}
	if seq+1 < len(recs) {
		out.After = &recs[seq+1]
	}
	if e.Verdict.Technique != nil {
		out.URL = e.Verdict.Technique.URL()
	}
	writeJSON(w, http.StatusOK, out)
}

// Link is a compact chain record for the chain view.
type Link struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Path     string    `json:"path,omitempty"`
	Change   string    `json:"change,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Rule     string    `json:"rule,omitempty"`
	Changes  int       `json:"changes,omitempty"`
	Prev     string    `json:"prev"`
	Hash     string    `json:"hash"`
	Signed   bool      `json:"signed"`
}

func (s *Server) chain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	recs := s.opt.Monitor.View().Records
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	from := len(recs) - limit
	if v := q.Get("from"); v != "" {
		from, _ = strconv.Atoi(v)
	}
	from = max(0, min(from, len(recs)))
	end := min(len(recs), from+limit)
	out := make([]Link, 0, end-from)
	for _, rec := range recs[from:end] {
		l := Link{Seq: rec.Seq, Time: rec.Time, Kind: rec.Kind, Prev: rec.Prev, Hash: rec.Hash, Signed: rec.MAC != "", Changes: rec.Changes}
		if rec.Change != nil {
			l.Path, l.Change = rec.Change.Path, string(rec.Change.Kind)
		}
		if rec.Verdict != nil {
			l.Severity, l.Rule = rec.Verdict.Severity.String(), rec.Verdict.Rule
		}
		if rec.Kind == chain.Genesis {
			l.Path, l.Changes = rec.Root, rec.Files
		}
		out = append(out, l)
	}
	writeJSON(w, http.StatusOK, struct {
		Total int    `json:"total"`
		From  int    `json:"from"`
		Links []Link `json:"links"`
	}{len(recs), from, out})
}

func (s *Server) verify(w http.ResponseWriter, _ *http.Request) {
	start := time.Now()
	res := s.opt.Monitor.Verify()
	writeJSON(w, http.StatusOK, struct {
		chain.Result
		At   time.Time `json:"at"`
		Took float64   `json:"took_ms"`
	}{res, time.Now().UTC(), float64(time.Since(start).Microseconds()) / 1000})
}

func (s *Server) tree(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	depth, _ := strconv.Atoi(q.Get("depth"))
	width, _ := strconv.Atoi(q.Get("width"))
	if depth < 1 || depth > 8 {
		depth = 4
	}
	if width < 2 || width > 64 {
		width = 16
	}
	writeJSON(w, http.StatusOK, report.Tree(s.opt.Monitor.View(), depth, width))
}

// DriftItem is one difference between the baseline and now.
type DriftItem struct {
	snapshot.Change
	Verdict policy.Verdict `json:"verdict"`
	Detail  string         `json:"detail"`
}

func (s *Server) drift(w http.ResponseWriter, _ *http.Request) {
	v := s.opt.Monitor.View()
	out := []DriftItem{}
	for _, c := range snapshot.Diff(v.Base, v.Current) {
		out = append(out, DriftItem{Change: c, Verdict: policy.Classify(c), Detail: report.Detail(c)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Verdict.Severity > out[j].Verdict.Severity })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Rules      []policy.Rule      `json:"rules"`
		Tactics    []string           `json:"tactics"`
		Techniques []attack.Technique `json:"techniques"`
	}{policy.Rules, attack.Tactics, attack.All()})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")

	updates, cancel := s.opt.Monitor.Subscribe()
	defer cancel()
	if err := sse(w, "hello", map[string]int{"records": len(s.opt.Monitor.View().Records)}); err != nil {
		return
	}
	fl.Flush()

	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
		case u, ok := <-updates:
			if !ok {
				return
			}
			if err := sse(w, "update", u); err != nil {
				return
			}
		}
		fl.Flush()
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
