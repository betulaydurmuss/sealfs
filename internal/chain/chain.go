// Package chain keeps an append-only, hash-chained journal of what the
// monitor saw. Every record carries the hash of the one before it, so
// editing, deleting or reordering any record breaks every link after it.
// With a key, each record is also signed (HMAC-SHA256), so someone who can
// write the file still cannot forge a consistent chain.
//
// One gap a chain alone cannot close is truncation of the newest records.
// Keep the head hash somewhere else (a ticket, a log shipper, a chat
// message) and pass it to Verify to close it.
package chain

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Record kinds.
const (
	Genesis = "genesis"
	Change  = "change"
	Seal    = "seal"
)

// Zero is the previous-hash of the genesis record.
var Zero = strings.Repeat("0", 64)

// Record is one journal line.
type Record struct {
	Seq  int       `json:"seq"`
	Time time.Time `json:"time"`
	Kind string    `json:"kind"`

	// Genesis: what was baselined.
	Root     string `json:"root,omitempty"`
	Baseline string `json:"baseline,omitempty"`
	Files    int    `json:"files,omitempty"`

	// Change: one difference and its grade.
	Change  *snapshot.Change `json:"change,omitempty"`
	Verdict *policy.Verdict  `json:"verdict,omitempty"`

	// Seal: closes a scan that found changes.
	State   string `json:"state,omitempty"`
	Changes int    `json:"changes,omitempty"`

	Prev string `json:"prev"`
	Hash string `json:"hash"`
	MAC  string `json:"mac,omitempty"`
}

// digest hashes the record's canonical form: its JSON with Hash and MAC
// cleared, prefixed by the previous hash.
func digest(r Record) (string, error) {
	r.Hash, r.MAC = "", ""
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(r.Prev))
	h.Write([]byte{'\n'})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sign(key []byte, hash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(hash))
	return hex.EncodeToString(m.Sum(nil))
}

// Journal is a chain kept in memory and, when it has a path, on disk.
// It is safe for concurrent use.
type Journal struct {
	mu   sync.RWMutex
	f    *os.File
	key  []byte
	recs []Record
}

// Memory returns a journal that is not written anywhere.
func Memory(key []byte) *Journal { return &Journal{key: key} }

// Open loads the journal at path, creating it if needed, and verifies it.
// A broken chain is returned as an error alongside the result so the
// caller can show where it broke; nothing is appended to a broken chain.
func Open(path string, key []byte) (*Journal, Result, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- the operator names the journal
	if err != nil {
		return nil, Result{}, err
	}
	recs, res := verify(f, key, "")
	if !res.OK {
		_ = f.Close()
		return nil, res, fmt.Errorf("journal %s is broken at record %d: %s", path, res.Break.Seq, res.Break.Reason)
	}
	return &Journal{f: f, key: key, recs: recs}, res, nil
}

// Close closes the file, if any.
func (j *Journal) Close() error {
	if j.f == nil {
		return nil
	}
	return j.f.Close()
}

// Append links r onto the chain, writes it and returns the stored record.
func (j *Journal) Append(r Record) (Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	r.Seq = len(j.recs)
	r.Prev = Zero
	if r.Seq > 0 {
		r.Prev = j.recs[r.Seq-1].Hash
	} else if r.Kind != Genesis {
		return Record{}, errors.New("the first record must be the genesis record")
	}
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	r.Time = r.Time.UTC()
	h, err := digest(r)
	if err != nil {
		return Record{}, err
	}
	r.Hash = h
	if len(j.key) > 0 {
		r.MAC = sign(j.key, h)
	}
	if j.f != nil {
		line, err := json.Marshal(r)
		if err != nil {
			return Record{}, err
		}
		if _, err := j.f.Write(append(line, '\n')); err != nil {
			return Record{}, err
		}
		if err := j.f.Sync(); err != nil {
			return Record{}, err
		}
	}
	j.recs = append(j.recs, r)
	return r, nil
}

// Records returns a copy of the chain.
func (j *Journal) Records() []Record {
	j.mu.RLock()
	defer j.mu.RUnlock()
	out := make([]Record, len(j.recs))
	copy(out, j.recs)
	return out
}

// Len is the number of records.
func (j *Journal) Len() int {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return len(j.recs)
}

// Head is the hash of the newest record, or Zero.
func (j *Journal) Head() string {
	j.mu.RLock()
	defer j.mu.RUnlock()
	if len(j.recs) == 0 {
		return Zero
	}
	return j.recs[len(j.recs)-1].Hash
}

// Signed reports whether the journal signs records.
func (j *Journal) Signed() bool { return len(j.key) > 0 }

// Verify re-checks the records held in memory with the journal's key.
func (j *Journal) Verify() Result {
	return VerifyRecords(j.Records(), j.key)
}

// Result is the outcome of a verification.
type Result struct {
	OK      bool   `json:"ok"`
	Records int    `json:"records"`
	Head    string `json:"head"`
	Signed  bool   `json:"signed"`
	Checked bool   `json:"mac_checked"`
	Break   *Break `json:"break,omitempty"`
}

// Break says where and how a chain failed.
type Break struct {
	Seq    int    `json:"seq"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Verify checks a journal read from r. key may be nil; then signatures
// are reported but not checked. expectHead, when set, must equal the hash
// of the last record, which catches removal of the newest records.
func Verify(r io.Reader, key []byte, expectHead string) Result {
	_, res := verify(r, key, expectHead)
	return res
}

// VerifyRecords checks records already in memory.
func VerifyRecords(recs []Record, key []byte) Result {
	res := Result{OK: true, Head: Zero, Checked: len(key) > 0}
	for i, r := range recs {
		if b := check(i, r, res.Head, key); b != nil {
			b.Line = i + 1
			res.OK, res.Break = false, b
			return res
		}
		res.Records++
		res.Head = r.Hash
		res.Signed = res.Signed || r.MAC != ""
	}
	return res
}

func verify(r io.Reader, key []byte, expectHead string) ([]Record, Result) {
	var recs []Record
	res := Result{OK: true, Head: Zero, Checked: len(key) > 0}
	fail := func(seq, line int, why string) ([]Record, Result) {
		res.OK = false
		res.Break = &Break{Seq: seq, Line: line, Reason: why}
		return recs, res
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			return fail(len(recs), line, "line is not a valid record: "+err.Error())
		}
		if b := check(len(recs), rec, res.Head, key); b != nil {
			return fail(b.Seq, line, b.Reason)
		}
		recs = append(recs, rec)
		res.Records++
		res.Head = rec.Hash
		res.Signed = res.Signed || rec.MAC != ""
	}
	if err := sc.Err(); err != nil {
		return fail(len(recs), line, err.Error())
	}
	if expectHead != "" && !strings.EqualFold(expectHead, res.Head) {
		return fail(len(recs), line, "head does not match the expected hash: newest records were removed or replaced")
	}
	return recs, res
}

func check(i int, r Record, prev string, key []byte) *Break {
	h, err := digest(r)
	switch {
	case err != nil:
		return &Break{Seq: i, Reason: err.Error()}
	case h != r.Hash:
		return &Break{Seq: i, Reason: "record content does not match its hash: it was edited"}
	case r.Prev != prev:
		return &Break{Seq: i, Reason: "record does not point at the one before it: records were removed, inserted or reordered"}
	case r.Seq != i:
		return &Break{Seq: i, Reason: fmt.Sprintf("sequence number %d where %d was expected", r.Seq, i)}
	case i == 0 && r.Kind != Genesis:
		return &Break{Seq: i, Reason: "the chain does not start with a genesis record"}
	case len(key) > 0 && !hmac.Equal([]byte(r.MAC), []byte(sign(key, r.Hash))):
		return &Break{Seq: i, Reason: "signature does not match the key: the record was forged or the key is wrong"}
	}
	return nil
}
