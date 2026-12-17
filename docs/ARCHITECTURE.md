# Architecture — baysoz-authzgate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Overview

`baysoz-authzgate` is a deterministic authorization-matrix oracle. It evaluates explicit access-control cases (actor × endpoint × object × expectation) and emits evidence-rich verdicts for red-team workflows and CI gates.

```
policy.yaml ──┐
              ├─> policy loader/validator ──> engine ──> findings/report ──┬─> text
              │                                 ^                          ├─> JSON
              │                                 │                          └─> SARIF 2.1.0
saved evidence.json (optional, replay) ──────────┘
```

## Modules

- `baysoz_authzgate.model` — typed dataclasses/enums for Policy, Actor, Case, Expectation, Exchange, Finding, Report.
- `baysoz_authzgate.policy` — YAML loader + strict validation (schema-ish checks, unknown-key rejection, duplicate IDs, actor reference integrity).
- `baysoz_authzgate.engine` — transport abstraction, case execution, expectation evaluation, report assembly, header redaction.
- `baysoz_authzgate.sarif` — SARIF 2.1.0 emitter mapping findings to rules/results.
- `baysoz_authzgate.cli` — argparse CLI (`validate`, `run`, `replay`) with stable exit codes.

## Data flow

1. **Load policy**: parse YAML, validate structure, normalize defaults (`anonymous` actor, default deny statuses).
2. **Execute** (`run`): for each case, resolve actor headers, build URL/query, send HTTP request via transport, capture bounded response.
3. **Evaluate**: compare observed status/body against case expectation. Produce PASS/FAIL/INCONCLUSIVE/SKIP finding with evidence.
4. **Report**: aggregate counts and timing; render as text/JSON/SARIF. Optionally persist redacted exchanges for offline replay.
5. **Replay**: load evidence bundle, serve responses through `ReplayTransport`, evaluate the same policy without network.

## Trust boundaries / safety

- **Input boundary**: policy YAML and evidence JSON are untrusted; strict validation and typed parsing prevent malformed control data.
- **Network boundary**: only explicit policy base URL + case endpoints are contacted. No redirects logic beyond stdlib default handler; scheme restricted to http/https.
- **Secret boundary**: sensitive headers (`Authorization`, `Cookie`, `*token*`, `*secret*`, `*api-key*`) are redacted in request snapshots/reports.
- **Resource bounds**: response body capped at 1 MiB; per-request timeout; optional fail-fast and case filtering.
- **Determinism**: no LLMs, no probabilistic scoring, no external services. Same policy + same evidence => same verdict.

## Exit codes

- `0` — all selected cases passed (no fail/inconclusive).
- `1` — one or more cases failed or inconclusive (gate failure).
- `2` — policy/evidence/usage error.

## Extension points

- New transports (e.g., mTLS/custom client) can implement `Transport.send`.
- New expectation operators can be added in `engine._status_matches/_body_matches` with policy validation updates.
- Rule IDs map by finding kind (`AUTHZ/BOLA`, `AUTHZ/BFLA`, etc.) for stable SARIF gating.
