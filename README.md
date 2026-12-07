<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="sealfs" width="340">
  </picture>
</p>

<p align="center">File integrity monitoring that grades changes by intent and seals them into a tamper-evident, hash-chained journal.</p>

<p align="center">
  <a href="https://github.com/betulaydurmuss/sealfs/actions/workflows/ci.yml"><img src="https://github.com/betulaydurmuss/sealfs/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/betulaydurmuss/sealfs/actions/workflows/codeql.yml"><img src="https://github.com/betulaydurmuss/sealfs/actions/workflows/codeql.yml/badge.svg" alt="codeql"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <img src="https://img.shields.io/badge/dependencies-none-e8b04a" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

![Overview](docs/screenshots/overview.png)

## What it does

sealfs records a known-good baseline of a directory tree (SHA-256 of every
file, its size, mode and link target), then rescans it and reports what
changed. Each change is graded by a policy that knows what intruders touch:
a script dropped in a web root, a key added to `authorized_keys`, a new cron
job or systemd unit, a replaced system binary, a new setuid bit, a deleted log.
Every grade maps to a MITRE ATT&CK technique.

What makes it different is where the findings go. Every change is appended to
a journal in which each record carries the hash of the record before it, and,
with a key, an HMAC signature. An intruder who edits the journal to hide the
web shell they dropped breaks the chain at that record, and `sealfs verify`
says exactly where:

```text
$ sealfs verify testdata/journal.jsonl
OK  testdata/journal.jsonl: 59 records intact, unsigned
    head 1d2a53f82d6d340a59fb5c0050da56a6b4937f3a09c26464402ed28bcd8d0d16

$ sealfs verify testdata/journal-tampered.jsonl
BROKEN  testdata/journal-tampered.jsonl at record 16 (line 17): record content does not match its hash: it was edited
        16 records before it are intact, last good head d527546782489cdb17ff58ef8cbc5c02a974442d151fdd5370235aaf269bf5b1
```

It is a single static binary built only on the Go standard library.

| Rule | Fires when | Technique |
|---|---|---|
| `web-shell` | a server-side script appears in a web root | T1505.003 Web Shell |
| `web-script` | an existing script in a web root changes | T1505.003 Web Shell |
| `ssh-keys` | an `authorized_keys` file changes | T1098.004 SSH Authorized Keys |
| `sudoers` | the sudo policy changes | T1548.003 Sudo and Sudo Caching |
| `setuid` | a file gains the setuid or setgid bit | T1548.001 Setuid and Setgid |
| `binary-replaced`, `binary-added` | a program or library in a system path changes or appears | T1554 Compromise Host Software Binary |
| `cron` | a cron table or job is added or edited | T1053.003 Cron |
| `systemd` | a systemd unit is added or edited | T1543.002 Systemd Service |
| `accounts` | `passwd`, `shadow` or `group` changes | T1136.001 Local Account |
| `log-removed` | a log file disappears | T1070.004 File Deletion |
| `world-writable` | a file or non-sticky directory becomes world-writable | T1222.002 Permissions Modification |
| `config` | anything else under `etc` changes | T1565.001 Stored Data Manipulation |
| `churn` | logs, caches and temp files change | informational |

## Architecture

```mermaid
flowchart LR
  D[directory] --> S[snapshot]
  B[baseline.json] --> M
  S --> M[monitor: diff since last scan]
  M --> P[policy]
  P --> M
  M --> J[hash-chained journal]
  J --> V[verify]
  M --> R[report]
  R --> CLI[check / watch]
  M --> H[server: API + SSE]
  H --> UI[embedded panel]
```

The journal format and verification steps are in [docs/architecture.md](docs/architecture.md).

## Screenshots

The chain view draws every record as a block linked to the one before it.
"Verify chain" sweeps the links and turns them green, or marks the first
broken one.

![Chain](docs/screenshots/chain.png)

| File tree | Change detail |
|---|---|
| ![File tree](docs/screenshots/tree.png) | ![Change](docs/screenshots/change.png) |
| **Changes** | **Drift** |
| ![Changes](docs/screenshots/changes.png) | ![Drift](docs/screenshots/drift.png) |
| **Policy** | **ATT&CK** |
| ![Policy](docs/screenshots/policy.png) | ![ATT&CK](docs/screenshots/attack.png) |

## Install

```bash
go install github.com/betulaydurmuss/sealfs/cmd/sealfs@latest
```

Or download a binary from [Releases](https://github.com/betulaydurmuss/sealfs/releases).
The container image runs the demo by default:

```bash
docker compose -f deploy/docker-compose.yml up --build   # http://127.0.0.1:8742/?token=change-me
```

## Usage

```bash
export SEALFS_KEY='a long random secret'                 # optional: sign every record

sealfs baseline -out baseline.json -skip 'var/cache/**' /srv/www
sealfs check -baseline baseline.json -journal journal.jsonl        # one scan, journaled
sealfs check -baseline baseline.json -format markdown -fail-on high
sealfs watch -baseline baseline.json -journal journal.jsonl -interval 1m
sealfs serve -baseline baseline.json -journal journal.jsonl        # panel on 127.0.0.1:8742
sealfs verify -baseline baseline.json -head <hash kept elsewhere> journal.jsonl

sealfs serve -demo                                                 # in-memory host, scripted intrusion
sealfs demo -journal j.jsonl -baseline b.json -tamper bad.jsonl    # sample files to verify
```

`check` without `-journal` compares against the baseline in memory and writes
nothing. With a journal, each run reports only what changed since the last
journaled state, so repeated runs from cron do not repeat findings. On
restart, the journal is replayed onto the baseline to recover that state.

## Security note

sealfs only reads the monitored tree, never follows symlinks and never sends
anything over the network. The panel exposes paths and hashes, so `serve`
listens on loopback only and refuses any other address unless `-allow-remote`
is passed; set `-token` (or `SEALFS_TOKEN`) when you do. A hash chain cannot
detect its newest records being cut off on its own: keep the head hash
somewhere the host cannot reach and pass it to `verify -head`. Demo and test
files hold placeholders, not working malicious content. See
[SECURITY.md](SECURITY.md) for the threat model.

## License

[MIT](LICENSE), Copyright (c) 2026 Betülay Durmuş
