# Market Research — baysoz-authzgate

**Product:** `baysoz-authzgate`  
**Division:** appsec-redteam, Baysöz Labs (`baysozlabs@proton.me`)  
**Date:** 2026-12-17

## Problem statement

Broken Object Level Authorization (BOLA/IDOR, OWASP API1:2023) and Broken Function Level Authorization (BFLA, OWASP API5:2023) remain the dominant real-world API breach class because they are *semantic* failures: the request is syntactically valid, authenticated, and often passes WAF/schema validation. Detection requires **multi-identity, object-level, stateful** testing against an explicit access-control policy.

Red teams and AppSec teams need a deterministic, CI-gatable way to prove "actor A must not access object owned by B" and "role user must not invoke admin function" — with auditable evidence (JSON/SARIF) and without shipping traffic to SaaS or relying on probabilistic LLM judgment.

## Ecosystem scan (live signals)

The 2026 open-source landscape shows clear demand but fragmented execution:

| Project | Signal | Gap relevant to red-team CI |
|---|---:|---|
| `rendidwisa/aura` (Go, ~2026) | New CLI IDOR/BOLA scanner; discovers endpoints from JS bundles | GET-only focus, no declarative policy matrix, no SARIF, no offline replay evidence mode, limited multi-actor model |
| `jbarach2012/AuthProbe` (Python) | Multi-identity BOLA scanner from OpenAPI; CI exit codes | Tightly coupled to OpenAPI + login flow; less suited for red-team "explicit matrix / adversarial case" workflows and SARIF-native gating |
| `kabiri-labs/overstep` (Python, 2025+) | Declarative auth matrix for REST/MCP, drift baselines, SARIF | Broader/complex system; MCP focus expanding scope; heavier dependency/runtime model for teams wanting a small deterministic oracle |
| `aroh3006/WrongDoor` (Python) | Real object seeding, ownership ledger, strong confirmation | Requires seeding/mutation flows and live app semantics; not an offline replayable evidence oracle |
| `deep-sengupta/AuthForge` (Go) | Burp-traffic-driven actor/object inference | Depends on Burp traffic capture; not a standalone policy-as-code CI gate |
| `su6osec/authdiff` (Java/Burp) | Auth diffing, HAR compare, Burp CE | Burp/HAR-centric; differential heuristic vs explicit deny/allow contract; Java runtime |
| `OWASP/astf` (Java) | Broad API Top 10 framework including BOLA | Heavy framework, Java, broad scope; not a small focused red-team oracle |
| `PalisadeResearch/badsecrets` / JWT tools | Token-level attacks | Complementary; do not model object/function authorization matrices |

Observed GitHub search signal (2026-12-17): direct "IDOR scanner CLI" / "BOLA API authorization testing" queries return few dedicated, maintained, CI-first tools; many results are demos or Burp plugins. Existing Baysöz Labs portfolio (90+ repos) already covers protocol conformance/oracles but has **no** authorization-matrix BOLA/BFLA red-team gate.

## Gap / opportunity

A missing sweet spot for appsec-redteam teams:

1. **Policy-as-code authorization matrix** (YAML) that reads like a red-team test plan: actors, object owners, explicit deny/allow expectations, BOLA/BFLA/BOPLA/MISSING_AUTH cases.
2. **Deterministic evidence**: every case yields a reproducible verdict with observed status/body constraints, redacted request capture, and machine-readable output.
3. **CI-native gating**: `--format sarif` (SARIF 2.1.0) + non-zero exit on fail/inconclusive; JSON for pipelines; text for humans.
4. **Offline replay mode**: evaluate saved evidence bundles without network access (air-gapped review, deterministic regression, safe artifact sharing).
5. **Small, auditable, zero-heavy-service** runtime: Python 3.13+, stdlib HTTP transport, PyYAML only; no browser, no DB, no LLM, no cloud.

## Why this is non-trivial and needed

- BOLA is the #1 API security risk (OWASP API Top 10 2023) and a common pentest finding that regresses silently.
- WAFs and schema validators cannot detect it; unit tests rarely encode cross-actor ownership.
- Teams need a red-team-friendly artifact: "here is the exact case, actor, object, expected denial, observed response" — suitable for bug reports, CI gates, and retest evidence.

## Product decision

Build **baysoz-authzgate**: an offline-capable, deterministic authorization-matrix oracle CLI/library.

Core commands:
- `validate` — strict policy validation (no network).
- `run` — execute cases against a target, emit text/JSON/SARIF, optionally save redacted evidence.
- `replay` — evaluate saved evidence offline against policy (no network).

Safety/quality constraints:
- Explicit actor headers; no credential brute force, no crawling, no exploit payload generation.
- Sensitive headers redacted in reports.
- Body size cap, timeout, fail-fast, case filtering.
- SARIF 2.1.0 with rule metadata and Baysöz Labs attribution.

## Success criteria

- Detects BOLA, BFLA, missing-auth, and BOPLA regressions in tests.
- Produces deterministic JSON/SARIF/text outputs.
- Passes pytest, ruff (E,F,W,S,B), and semgrep p/default with zero findings.
- CLI and docs clearly attribute Baysöz Labs (`baysozlabs@proton.me`).
