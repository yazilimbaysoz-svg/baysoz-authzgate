# Plan owner: Baysöz Labs <baysozlabs@proton.me>

# Plan — baysoz-authzgate

## Goal
Deliver a deterministic, CI-gatable authorization-matrix oracle for appsec red teams to detect BOLA/BFLA/IDOR/BOPLA/missing-auth regressions.

## Scope (v0.1.0)
- YAML policy model: actors, cases, expectations.
- Strict policy validation.
- Live execution via stdlib HTTP transport.
- Offline replay from saved evidence.
- Reports: text, JSON, SARIF 2.1.0.
- Redaction of sensitive headers.
- Pytest coverage for policy, engine, CLI, SARIF.
- CI workflow for lint + tests + semgrep.

## Non-goals
- Crawling/discovery.
- Automated exploitation/payload mutation fuzzing.
- Browser automation.
- Cloud/SaaS dependencies.
- LLM-based judgment.

## Quality gates
- `uv run pytest -q` passes.
- `uv run ruff check --select E,F,W,S,B .` clean.
- `uv run semgrep --config p/default --error .` clean.
- Live CLI smoke run captured for README.
