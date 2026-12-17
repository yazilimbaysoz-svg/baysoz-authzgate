# Security Policy — baysoz-authzgate

**Baysöz Labs** (`baysozlabs@proton.me`)

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Report security issues privately to **baysozlabs@proton.me**. Include:
- affected version (`baysoz-authzgate --version`)
- policy/evidence sample (redact secrets)
- reproduction steps and impact assessment

We will acknowledge reports and coordinate a fix/release.

## Safe use

`baysoz-authzgate` is an **authorized** red-team/AppSec testing tool. Use it only against systems you own or have explicit written permission to test.

The tool:
- sends only requests explicitly defined in the policy
- does not perform credential brute forcing, crawling, or exploit chaining
- redacts sensitive headers in saved reports
- caps response bodies and supports timeouts

## Security design notes

- Strict YAML policy validation rejects unknown/malformed fields.
- URL scheme limited to `http`/`https`.
- No shell execution, no deserialization of arbitrary objects, no eval.
- Offline replay mode allows evidence review without target access.
