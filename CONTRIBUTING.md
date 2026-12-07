# Contributing

1. Use Go 1.25 and only the standard library.
2. Run `make test lint` before opening a pull request.
3. Every package under `internal/` keeps its tests next to it.
4. A policy rule needs a row in `policy.Rules`, an ATT&CK technique from
   `internal/attack` where one applies, and a case in `policy_test.go`. If the
   demo should show it, add a step to `internal/demo/scenario.go`.
5. Changes to `chain.Record` must keep existing journals verifiable: add
   fields with `omitempty`, never rename or reorder.
6. Test and demo files must not contain working malicious content; use
   placeholders.
7. Commit messages follow Conventional Commits (`feat(policy): ...`).
