# Architecture

```mermaid
flowchart LR
  D[directory on disk] --> S[snapshot: walk, SHA-256, lstat]
  M[in-memory demo tree] --> S
  B[baseline.json] --> MON
  S --> MON[monitor: diff since last scan]
  MON --> P[policy: rules, mode checks]
  P --> MON
  MON --> J[chain: hash-linked, HMAC-signed journal]
  J --> V[verify]
  MON --> R[report: summary, tree, renderers]
  R --> CLI[check / watch: table, json, markdown]
  MON --> H[server: JSON API + SSE]
  H --> UI[embedded panel]
```

## Packages

| Package | Role |
|---|---|
| `internal/snapshot` | Walks a tree without following links, hashes regular files, diffs two states, saves and loads baselines that carry their own digest, and matches `**` globs. |
| `internal/policy` | Grades a change: ordered path rules (first match wins), directories graded apart, then setuid/setgid, world-writable and permission checks that can raise the grade. |
| `internal/attack` | ATT&CK techniques the rules map to. |
| `internal/chain` | The journal: append, open, verify, sign. |
| `internal/monitor` | Binds a source to a journal; replays logged changes on restart so nothing is logged twice; scans and broadcasts. |
| `internal/report` | Summary, the sunburst tree and the `check` renderers. |
| `internal/server` | JSON API, event stream, token guard, security headers and the embedded UI. |
| `internal/demo` | An in-memory host and a scripted three-day intrusion. |

## The journal

Each line of the journal is a JSON record:

| Field | Meaning |
|---|---|
| `seq` | position, starting at 0 |
| `kind` | `genesis` (baseline digest), `change` (one change and its verdict) or `seal` (closes a scan, holds the digest of the tree after it) |
| `prev` | hash of the previous record, 64 zeros for genesis |
| `hash` | SHA-256 of `prev`, a newline, and the record's JSON with `hash` and `mac` empty |
| `mac` | HMAC-SHA256 of `hash` with `SEALFS_KEY`, when a key is set |

Verification recomputes every hash and checks, in order: the content matches
its hash (else it was edited), `prev` matches the previous hash (else records
were removed, inserted or reordered), `seq` is the expected position, the
first record is a genesis, and with a key, each signature. With `-head`, the
last hash must also match a value kept elsewhere, which catches truncation.

## Restarts

On start, the monitor replays every `change` record onto the baseline to
rebuild the last state it journaled. The first scan after a restart therefore
reports only what changed while sealfs was not running.
