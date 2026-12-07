// Package snapshot records the state of a file tree (content hash, size,
// mode, link target) and diffs two states into changes.
package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry is one file, directory or link.
type Entry struct {
	Path    string      `json:"path"`
	Size    int64       `json:"size"`
	Mode    fs.FileMode `json:"mode"`
	ModTime time.Time   `json:"mtime"`
	Hash    string      `json:"hash,omitempty"`
	Link    string      `json:"link,omitempty"`
}

// IsDir reports whether the entry is a directory.
func (e Entry) IsDir() bool { return e.Mode.IsDir() }

// State maps slash-separated relative paths to entries.
type State map[string]Entry

// Source produces the current state of something being monitored.
type Source interface {
	Snapshot(ctx context.Context) (State, error)
	Name() string
}

// Dir walks a directory on disk. Links are recorded, never followed.
type Dir struct {
	Root string
	// Skip holds glob patterns (see Match) of paths not to record.
	Skip []string
}

// Name is the root path.
func (d Dir) Name() string { return d.Root }

// Snapshot walks the tree and hashes every regular file with SHA-256.
func (d Dir) Snapshot(ctx context.Context) (State, error) {
	st := State{}
	root := filepath.Clean(d.Root)
	err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return nil // unreadable corners are skipped, not fatal
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, pat := range d.Skip {
			if Match(pat, rel) {
				if de.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		info, err := de.Info()
		if err != nil {
			return nil
		}
		e := Entry{Path: rel, Size: info.Size(), Mode: info.Mode(), ModTime: info.ModTime().UTC()}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			e.Link, _ = os.Readlink(p)
			e.Size = 0
		case info.Mode().IsRegular():
			h, err := hashFile(p)
			if err != nil {
				return nil
			}
			e.Hash = h
		case info.IsDir():
			e.Size = 0
		}
		st[rel] = e
		return nil
	})
	return st, err
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- walking the tree the operator asked to monitor
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashBytes is the content hash used for in-memory sources.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Digest is a single hash over the whole state, independent of map order.
func (s State) Digest() string {
	h := sha256.New()
	for _, p := range s.Paths() {
		e := s[p]
		fmt.Fprintf(h, "%s\x00%o\x00%d\x00%s\x00%s\n", e.Path, uint32(e.Mode), e.Size, e.Hash, e.Link)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Paths returns the paths in sorted order.
func (s State) Paths() []string {
	ps := make([]string, 0, len(s))
	for p := range s {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return ps
}

// Files counts regular files.
func (s State) Files() int {
	n := 0
	for _, e := range s {
		if e.Mode.IsRegular() {
			n++
		}
	}
	return n
}

// Baseline is a saved state with its digest.
type Baseline struct {
	Root    string    `json:"root"`
	Taken   time.Time `json:"taken"`
	Digest  string    `json:"digest"`
	Entries []Entry   `json:"entries"`
}

// NewBaseline wraps a state for saving.
func NewBaseline(root string, st State, at time.Time) Baseline {
	b := Baseline{Root: root, Taken: at.UTC(), Digest: st.Digest()}
	for _, p := range st.Paths() {
		b.Entries = append(b.Entries, st[p])
	}
	return b
}

// State rebuilds the map form.
func (b Baseline) State() State {
	st := make(State, len(b.Entries))
	for _, e := range b.Entries {
		st[e.Path] = e
	}
	return st
}

// Save writes the baseline as indented JSON with owner-only permissions.
func (b Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// LoadBaseline reads a baseline and checks its digest against its entries.
func LoadBaseline(path string) (Baseline, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names the baseline
	if err != nil {
		return Baseline{}, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return Baseline{}, fmt.Errorf("%s: %w", path, err)
	}
	if got := b.State().Digest(); got != b.Digest {
		return Baseline{}, fmt.Errorf("%s: digest mismatch, the baseline was edited (%s != %s)", path, short(got), short(b.Digest))
	}
	return b, nil
}

// Kind classifies a change.
type Kind string

// Change kinds.
const (
	Added    Kind = "added"
	Removed  Kind = "removed"
	Modified Kind = "modified"
	Perms    Kind = "perms"
	Relinked Kind = "relinked"
)

// Change is one difference between two states.
type Change struct {
	Kind Kind   `json:"kind"`
	Path string `json:"path"`
	Old  *Entry `json:"old,omitempty"`
	New  *Entry `json:"new,omitempty"`
}

// Diff lists what changed from old to now, sorted by path. Directory
// entries only report additions, removals and permission changes; a
// timestamp-only change is not a change.
func Diff(old, now State) []Change {
	var out []Change
	for _, p := range now.Paths() {
		n := now[p]
		o, ok := old[p]
		switch {
		case !ok:
			out = append(out, Change{Kind: Added, Path: p, New: ptr(n)})
		case o.Link != n.Link || (o.Mode&fs.ModeSymlink) != (n.Mode&fs.ModeSymlink):
			out = append(out, Change{Kind: Relinked, Path: p, Old: ptr(o), New: ptr(n)})
		case !n.IsDir() && (o.Hash != n.Hash || o.Size != n.Size):
			out = append(out, Change{Kind: Modified, Path: p, Old: ptr(o), New: ptr(n)})
		case o.Mode != n.Mode:
			out = append(out, Change{Kind: Perms, Path: p, Old: ptr(o), New: ptr(n)})
		}
	}
	for _, p := range old.Paths() {
		if _, ok := now[p]; !ok {
			out = append(out, Change{Kind: Removed, Path: p, Old: ptr(old[p])})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func ptr(e Entry) *Entry { return &e }

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Match reports whether a slash-separated path matches a glob pattern. A
// "**" segment matches any number of segments, including none; other
// segments use path.Match syntax.
func Match(pattern, p string) bool {
	return matchSegs(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, err := path.Match(pat[0], segs[0]); err != nil || !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}
