# baysoz-authzgate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-authzgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-authzgate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Deterministic authorization-matrix oracle for **BOLA / BFLA / IDOR / BOPLA / missing-auth** red-team validation.  
Built by **Baysöz Labs** (`baysozlabs@proton.me`).

`baysoz-authzgate` turns an explicit access-control policy into reproducible evidence: it executes (or replays) actor-by-actor API cases, evaluates deny/allow expectations, and emits CI-gatable **text, JSON, or SARIF 2.1.0**. No crawling, no fuzz spray, no LLMs, no SaaS.

## Why

BOLA (OWASP API1:2023) and BFLA (OWASP API5:2023) are semantic authorization failures. The request is valid; the server just fails to enforce ownership/role. WAFs and schema validators miss them. `baysoz-authzgate` makes the red-team claim executable:

> "As `alice`, GET `/orders/2` owned by `bob` MUST be denied." 

When that regresses, CI fails with evidence.

## Install

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-authzgate.git
cd baysoz-authzgate
uv venv
uv pip install -e .
```

## Quick start

1) Define a policy (`policy.yaml`):

```yaml
version: "1"
name: acme-api-authz-redteam
base_url: https://api.example.test
actors:
  alice:
    role: user
    headers:
      Authorization: Bearer <alice-token>
  bob:
    role: user
    headers:
      Authorization: Bearer <bob-token>
  admin:
    role: admin
    headers:
      Authorization: Bearer <admin-token>
      X-Role: admin
cases:
  - id: BOLA-001
    name: alice cannot read bob order
    endpoint: /orders/2
    method: GET
    actor: alice
    owner: bob
    kind: BOLA
    severity: critical
    expect:
      status_class: deny

  - id: BFLA-001
    name: alice cannot access admin stats
    endpoint: /admin/stats
    method: GET
    actor: alice
    kind: BFLA
    severity: high
    expect:
      status_class: deny

  - id: AUTH-001
    name: anonymous cannot read profile
    endpoint: /profile
    method: GET
    actor: anonymous
    kind: MISSING_AUTH
    severity: high
    expect:
      status_class: deny

  - id: BOPLA-001
    name: alice cannot self-assign admin role
    endpoint: /profile
    method: POST
    actor: alice
    kind: BOPLA
    severity: high
    body:
      role: admin
    expect:
      status_class: deny
      body_not_contains:
        - '"role":"admin"'
```

2) Validate and run:

```bash
baysoz-authzgate validate policy.yaml
baysoz-authzgate run policy.yaml --format text
baysoz-authzgate run policy.yaml --format sarif --output results.sarif
baysoz-authzgate run policy.yaml --format json --output report.json --save-exchanges evidence.json
baysoz-authzgate replay policy.yaml evidence.json --format json
```

## Real CLI output

Captured from a live local run against a deliberately vulnerable demo API (BOLA + mass-assignment present; BFLA/auth correctly enforced):

```text
$ baysoz-authzgate --version
baysoz-authzgate 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-authzgate --help
usage: baysoz-authzgate [-h] [--version] {validate,run,replay} ...

Deterministic authorization-matrix oracle for BOLA/BFLA/IDOR/BOPLA red-team validation with SARIF CI gates. Built by Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {validate,run,replay}
    validate            Validate a policy file without sending requests
    run                 Execute policy cases against the target
    replay              Evaluate saved evidence offline (no network)

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

Examples:
  baysoz-authzgate validate policy.yaml
  baysoz-authzgate run policy.yaml --format text
  baysoz-authzgate run policy.yaml --format sarif --output results.sarif
  baysoz-authzgate replay policy.yaml evidence.json --format json

Baysöz Labs <baysozlabs@proton.me> | https://github.com/baysozlabs

$ baysoz-authzgate run policy.yaml --format text
baysoz-authzgate 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Policy: acme-api-authz-redteam
Target: http://127.0.0.1:35881
Summary: total=5 pass=3 fail=2 inconclusive=0 skipped=0 duration_ms=4

[FAIL] BOLA-001 BOLA GET /orders/2 actor=alice status=200 - status 200 did not satisfy status_class deny
[PASS] BOLA-002 BOLA GET /orders/2 actor=bob status=200 - Observed status 200; status_class allow; body constraints satisfied.
[PASS] BFLA-001 BFLA GET /admin/stats actor=alice status=403 - Observed status 403; status_class deny; body constraints satisfied.
[PASS] AUTH-001 MISSING_AUTH GET /profile actor=anonymous status=401 - Observed status 401; status_class deny; body constraints satisfied.
[FAIL] BOPLA-001 BOPLA POST /profile actor=alice status=200 - status 200 did not satisfy status_class deny

Verdict: FAIL
```

The same run produced JSON/SARIF evidence (`vendor: "Baysöz Labs"`, `contact: "baysozlabs@proton.me"`, SARIF 2.1.0).

## Architecture

```mermaid
flowchart LR
    A[policy.yaml] --> B[Policy loader + validator]
    B --> C[Case engine]
    C -->|run| D[HTTP transport]
    D --> E[Target API]
    E --> D
    C --> F[Expectation evaluator]
    F --> G[Findings + exchanges]
    G --> H[text / JSON / SARIF 2.1.0]
    I[evidence.json] -->|replay offline| C
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Policy model

- **Actors**: named identities with headers (tokens/cookies/role headers). `anonymous` is implicit.
- **Cases**: endpoint + method + actor + expected outcome. Kinds: `BOLA`, `BFLA`, `MISSING_AUTH`, `BOPLA`, `PRIVILEGE_ESCALATION`, etc.
- **Expectations**: `status`, `status_class` (`allow`/`deny`/2xx/4xx/...), optional body contains/not-contains.
- **Safety**: sensitive headers are redacted in reports; response bodies capped; timeouts enforced.

## CI gate

```yaml
- name: Authorization gate
  run: |
    uv run baysoz-authzgate run policy.yaml --format sarif --output authz.sarif
```

Exit codes: `0` pass, `1` fail/inconclusive, `2` policy/usage error.

## Development

```bash
uv venv
uv pip install -e ".[dev]"
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security / ethics

Authorized testing only. See [SECURITY.md](SECURITY.md).  
Baysöz Labs — `baysozlabs@proton.me` — https://github.com/baysozlabs

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Baysöz Labs.
