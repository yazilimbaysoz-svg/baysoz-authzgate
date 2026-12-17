from __future__ import annotations

from typing import Any

from .model import Finding, Report, Severity, Verdict


_SEVERITY_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SCORE = {
    Severity.CRITICAL: "9.8",
    Severity.HIGH: "8.2",
    Severity.MEDIUM: "6.1",
    Severity.LOW: "3.5",
    Severity.INFO: "0.0",
}


def _rule(f: Finding) -> dict[str, Any]:
    return {
        "id": f.rule_id,
        "name": f.kind.value,
        "shortDescription": {"text": f.kind.value},
        "fullDescription": {"text": f.title},
        "help": {"text": f.remediation, "markdown": f.remediation},
        "defaultConfiguration": {"level": _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")},
        "properties": {
            "security-severity": _SEVERITY_TO_SCORE.get(f.severity, "0.0"),
            "tags": ["security", "authorization", f.kind.value.lower()],
        },
    }


def _result(f: Finding) -> dict[str, Any]:
    level = _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")
    kind = "fail" if f.verdict == Verdict.FAIL else "pass"
    if f.verdict == Verdict.INCONCLUSIVE:
        kind = "review"
        level = "warning"
    return {
        "ruleId": f.rule_id,
        "level": level,
        "kind": kind,
        "message": {"text": f"{f.title}: {f.message}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f.endpoint},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [
                    {
                        "name": f.case_id,
                        "kind": "function",
                        "fullyQualifiedName": f"{f.method} {f.endpoint}",
                    }
                ],
            }
        ],
        "properties": {
            "caseId": f.case_id,
            "actor": f.actor,
            "owner": f.owner,
            "method": f.method,
            "endpoint": f.endpoint,
            "observedStatus": f.observed_status,
            "expected": f.expected,
            "verdict": f.verdict.value,
            "severity": f.severity.value,
            "kind": f.kind.value,
            "evidence": f.evidence,
            "remediation": f.remediation,
        },
    }


def to_sarif(report: Report) -> dict[str, Any]:
    # Deduplicate rules by rule_id
    rules_by_id: dict[str, dict[str, Any]] = {}
    for f in report.findings:
        rules_by_id.setdefault(f.rule_id, _rule(f))

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-authzgate",
                        "semanticVersion": report.version,
                        "informationUri": "https://github.com/baysozlabs/baysoz-authzgate",
                        "organization": "Baysöz Labs",
                        "contact": {
                            "name": "Baysöz Labs",
                            "email": report.contact,
                        },
                        "rules": list(rules_by_id.values()),
                        "properties": {
                            "vendor": report.vendor,
                            "contact": report.contact,
                        },
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": report.started_at,
                        "endTimeUtc": report.finished_at,
                        "properties": {
                            "policy": report.policy_name,
                            "target": report.target,
                            "durationMs": report.duration_ms,
                        },
                    }
                ],
                "results": [_result(f) for f in report.findings if f.verdict != Verdict.SKIP],
            }
        ],
    }
