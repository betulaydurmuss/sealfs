# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/sealfs/security/advisories/new)
rather than a public issue. Include the version, how to reproduce it and the
impact. A way to alter a journal so that `sealfs verify` still passes is in
scope and especially welcome.

## Threat model

- The journal detects edits, removals, insertions and reordering of records.
  With `SEALFS_KEY` set, records are signed with HMAC-SHA256, so an intruder
  who can write the journal but does not hold the key cannot forge a chain
  that verifies.
- Cutting off the newest records leaves a consistent but shorter chain. Copy
  the head hash somewhere the host cannot reach (a ticket, a log shipper) and
  pass it to `sealfs verify -head`.
- Keep the key out of the monitored host's reach where you can; an intruder
  with the key and write access to the journal can rewrite history.
- The baseline file carries its own digest and is refused if edited, and the
  journal's first record pins the baseline it was started from.

## Design notes

- sealfs only reads the monitored tree and never follows symlinks.
- `serve` binds to loopback and refuses other addresses unless
  `-allow-remote` is given. When exposing it, set `-token` (or
  `SEALFS_TOKEN`); the token is compared in constant time.
- The panel sends a strict Content-Security-Policy with no inline script or
  style, and escapes every path before rendering it.
