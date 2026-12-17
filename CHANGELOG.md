# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added
- Initial release of `baysoz-authzgate` by Baysöz Labs (`baysozlabs@proton.me`).
- YAML policy model for authorization-matrix testing (actors, cases, expectations).
- Strict policy validation with actionable errors.
- Deterministic engine for BOLA/BFLA/IDOR/missing-auth/BOPLA case evaluation.
- Stdlib HTTP transport with timeout and response-size cap.
- Sensitive-header redaction in captured exchanges/reports.
- Output formats: text, JSON, SARIF 2.1.0.
- `validate`, `run`, and offline `replay` CLI commands.
- Pytest suite, Ruff config, Semgrep-friendly code, and GitHub Actions CI.
- Project documentation: market research, architecture, security policy, plan, README.
