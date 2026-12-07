// Package demo provides an in-memory file tree and a scripted intrusion
// so sealfs can be shown without touching a real system. Nothing in the
// demo is written to disk unless the operator asks for the journal.
package demo

import (
	"context"
	"io/fs"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

type node struct {
	data []byte
	mode fs.FileMode
	link string
	mod  time.Time
}

// MemFS is a minimal in-memory tree that implements snapshot.Source.
type MemFS struct {
	mu    sync.Mutex
	root  string
	files map[string]*node
	clock func() time.Time
}

// NewMemFS returns an empty tree reported under root.
func NewMemFS(root string, clock func() time.Time) *MemFS {
	return &MemFS{root: root, files: map[string]*node{}, clock: clock}
}

// Name is the pretend root path.
func (m *MemFS) Name() string { return m.root }

// Write creates or replaces a file, keeping its mode when mode is 0.
func (m *MemFS) Write(p string, data []byte, mode fs.FileMode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.files[p]
	if n == nil {
		n = &node{mode: 0o644}
		m.files[p] = n
	}
	if mode != 0 {
		n.mode = mode
	}
	n.data = append([]byte(nil), data...)
	n.link = ""
	n.mod = m.clock()
}

// Append adds bytes to a file, creating it if needed.
func (m *MemFS) Append(p string, data []byte) {
	m.mu.Lock()
	n := m.files[p]
	m.mu.Unlock()
	if n == nil {
		m.Write(p, data, 0o640)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n.data = append(n.data, data...)
	n.mod = m.clock()
}

// Chmod changes a file's mode bits.
func (m *MemFS) Chmod(p string, mode fs.FileMode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.files[p]; n != nil {
		n.mode = mode
	}
}

// Symlink creates a link.
func (m *MemFS) Symlink(p, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[p] = &node{mode: fs.ModeSymlink | 0o777, link: target, mod: m.clock()}
}

// Remove deletes a file.
func (m *MemFS) Remove(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, p)
}

// Has reports whether a path exists.
func (m *MemFS) Has(p string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.files[p]
	return ok
}

// Snapshot implements snapshot.Source. Parent directories are implied.
func (m *MemFS) Snapshot(context.Context) (snapshot.State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := snapshot.State{}
	for p, n := range m.files {
		e := snapshot.Entry{Path: p, Mode: n.mode, ModTime: n.mod}
		if n.link != "" {
			e.Link = n.link
		} else {
			e.Size = int64(len(n.data))
			e.Hash = snapshot.HashBytes(n.data)
		}
		st[p] = e
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			if _, ok := st[d]; !ok {
				st[d] = snapshot.Entry{Path: d, Mode: fs.ModeDir | 0o755}
			}
		}
	}
	if tmp, ok := st["tmp"]; ok {
		tmp.Mode = fs.ModeDir | fs.ModeSticky | 0o777
		st["tmp"] = tmp
	}
	return st, nil
}

// Clock is a settable clock: scripted history runs on it, then it is
// switched to real time for the live part.
type Clock struct {
	fixed atomic.Int64
}

// Set pins the clock to t.
func (c *Clock) Set(t time.Time) { c.fixed.Store(t.UnixNano()) }

// Real makes the clock follow time.Now.
func (c *Clock) Real() { c.fixed.Store(0) }

// Now returns the pinned time, or the wall clock.
func (c *Clock) Now() time.Time {
	if v := c.fixed.Load(); v != 0 {
		return time.Unix(0, v).UTC()
	}
	return time.Now().UTC()
}
