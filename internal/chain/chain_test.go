package chain

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/policy"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func build(t *testing.T, key []byte, n int) (string, *Journal) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j, res, err := Open(path, key)
	if err != nil || !res.OK || res.Records != 0 {
		t.Fatalf("open: %+v %v", res, err)
	}
	if _, err := j.Append(Record{Kind: Genesis, Time: t0, Root: "/srv", Baseline: strings.Repeat("a", 64), Files: 10}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < n; i++ {
		c := snapshot.Change{Kind: snapshot.Modified, Path: "etc/hosts"}
		v := policy.Classify(c)
		if _, err := j.Append(Record{Kind: Change, Time: t0.Add(time.Duration(i) * time.Minute), Change: &c, Verdict: &v}); err != nil {
			t.Fatal(err)
		}
	}
	return path, j
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func verifyLines(ls []string, key []byte, head string) Result {
	return Verify(strings.NewReader(strings.Join(ls, "\n")+"\n"), key, head)
}

func TestAppendAndReopen(t *testing.T) {
	key := []byte("k3y")
	path, j := build(t, key, 5)
	head := j.Head()
	_ = j.Close()

	j2, res, err := Open(path, key)
	if err != nil || !res.OK || res.Records != 5 || res.Head != head || !res.Signed || !res.Checked {
		t.Fatalf("reopen %+v %v", res, err)
	}
	r, err := j2.Append(Record{Kind: Seal, State: "s", Changes: 4})
	if err != nil || r.Seq != 5 || r.Prev != head {
		t.Fatalf("append after reopen: %+v %v", r, err)
	}
	_ = j2.Close()
	if res := verifyLines(lines(t, path), key, r.Hash); !res.OK {
		t.Fatalf("%+v", res.Break)
	}
}

func TestEditIsDetected(t *testing.T) {
	path, j := build(t, nil, 5)
	_ = j.Close()
	ls := lines(t, path)
	var rec map[string]any
	_ = json.Unmarshal([]byte(ls[2]), &rec)
	rec["change"].(map[string]any)["path"] = "etc/motd"
	b, _ := json.Marshal(rec)
	ls[2] = string(b)
	res := verifyLines(ls, nil, "")
	if res.OK || res.Break.Seq != 2 || res.Break.Line != 3 || !strings.Contains(res.Break.Reason, "edited") {
		t.Fatalf("%+v", res.Break)
	}
}

func TestRemovalAndReorderAreDetected(t *testing.T) {
	path, j := build(t, nil, 5)
	_ = j.Close()
	ls := lines(t, path)

	removed := append(append([]string{}, ls[:2]...), ls[3:]...)
	if res := verifyLines(removed, nil, ""); res.OK || res.Break.Seq != 2 || !strings.Contains(res.Break.Reason, "removed") {
		t.Fatalf("removal: %+v", res.Break)
	}
	swapped := append([]string{}, ls...)
	swapped[2], swapped[3] = swapped[3], swapped[2]
	if res := verifyLines(swapped, nil, ""); res.OK || res.Break.Seq != 2 {
		t.Fatalf("reorder: %+v", res.Break)
	}
}

func TestTruncationNeedsExpectedHead(t *testing.T) {
	path, j := build(t, nil, 5)
	head := j.Head()
	_ = j.Close()
	ls := lines(t, path)[:3]
	if res := verifyLines(ls, nil, ""); !res.OK {
		t.Fatal("a truncated chain is still internally consistent")
	}
	if res := verifyLines(ls, nil, head); res.OK || !strings.Contains(res.Break.Reason, "head") {
		t.Fatalf("truncation with anchor: %+v", res)
	}
}

func TestForgeryWithoutKeyIsDetected(t *testing.T) {
	key := []byte("secret")
	path, j := build(t, key, 4)
	_ = j.Close()
	ls := lines(t, path)

	// Rebuild the whole chain from record 1 with a different key, as an
	// attacker who can write the file but does not hold the key would.
	var recs []Record
	for _, l := range ls {
		var r Record
		_ = json.Unmarshal([]byte(l), &r)
		recs = append(recs, r)
	}
	forged := Memory([]byte("guess"))
	for _, r := range recs {
		r.Change = nil
		if r.Kind == Change {
			c := snapshot.Change{Kind: snapshot.Modified, Path: "etc/motd"}
			r.Change = &c
		}
		if _, err := forged.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	for _, r := range forged.Records() {
		b, _ := json.Marshal(r)
		buf.Write(append(b, '\n'))
	}
	if res := Verify(&buf, nil, ""); !res.OK {
		t.Fatal("without the key a rebuilt chain looks consistent")
	}
	buf.Reset()
	for _, r := range forged.Records() {
		b, _ := json.Marshal(r)
		buf.Write(append(b, '\n'))
	}
	if res := Verify(&buf, key, ""); res.OK || !strings.Contains(res.Break.Reason, "signature") {
		t.Fatalf("forgery with key check: %+v", res)
	}
}

func TestOpenRefusesBrokenJournal(t *testing.T) {
	path, j := build(t, nil, 3)
	_ = j.Close()
	ls := lines(t, path)
	ls[1] = "{not json"
	if err := os.WriteFile(path, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, res, err := Open(path, nil); err == nil || res.Break.Line != 2 {
		t.Fatalf("broken journal opened: %+v %v", res, err)
	}
}

func TestGenesisFirst(t *testing.T) {
	if _, err := Memory(nil).Append(Record{Kind: Change}); err == nil {
		t.Fatal("chain must start with genesis")
	}
	j := Memory(nil)
	if j.Head() != Zero || j.Len() != 0 {
		t.Fatal("empty head")
	}
	if _, err := j.Append(Record{Kind: Genesis}); err != nil {
		t.Fatal(err)
	}
	if res := VerifyRecords(j.Records(), nil); !res.OK || res.Records != 1 {
		t.Fatalf("%+v", res)
	}
	bad := j.Records()
	bad[0].Kind = Seal
	if res := VerifyRecords(bad, nil); res.OK {
		t.Fatal("edited genesis accepted")
	}
}
