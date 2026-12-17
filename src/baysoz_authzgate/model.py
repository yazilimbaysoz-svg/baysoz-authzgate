"""Data models for baysoz-authzgate by Baysöz Labs (baysozlabs@proton.me)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"
    SKIP = "skip"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingKind(str, Enum):
    BOLA = "BOLA"
    BFLA = "BFLA"
    MISSING_AUTH = "MISSING_AUTH"
    BOPLA = "BOPLA"
    PRIV_ESC = "PRIVILEGE_ESCALATION"
    UNEXPECTED_ALLOW = "UNEXPECTED_ALLOW"
    UNEXPECTED_DENY = "UNEXPECTED_DENY"
    POLICY_ERROR = "POLICY_ERROR"


@dataclass(slots=True)
class Actor:
    name: str
    role: str = "user"
    headers: dict[str, str] = field(default_factory=dict)
    description: str = ""


@dataclass(slots=True)
class Expectation:
    status: int | None = None
    status_class: str | None = None  # "2xx", "4xx", "deny", "allow"
    max_status: int | None = None
    min_status: int | None = None
    body_not_contains: list[str] = field(default_factory=list)
    body_contains: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Case:
    id: str
    name: str
    endpoint: str
    method: str = "GET"
    actor: str = "anonymous"
    owner: str | None = None
    resource_id: str | None = None
    body: dict[str, Any] | None = None
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    expect: Expectation = field(default_factory=Expectation)
    severity: Severity = Severity.HIGH
    kind: FindingKind = FindingKind.BOLA
    tags: list[str] = field(default_factory=list)
    description: str = ""


@dataclass(slots=True)
class Policy:
    version: str
    name: str
    description: str
    base_url: str
    actors: dict[str, Actor]
    cases: list[Case]
    default_deny_statuses: list[int] = field(default_factory=lambda: [401, 403, 404])
    default_allow_statuses: list[int] = field(default_factory=lambda: [200, 201, 202, 204])


@dataclass(slots=True)
class Exchange:
    case_id: str
    request: dict[str, Any]
    response: dict[str, Any]
    error: str | None = None


@dataclass(slots=True)
class Finding:
    rule_id: str
    kind: FindingKind
    severity: Severity
    verdict: Verdict
    case_id: str
    title: str
    message: str
    endpoint: str
    method: str
    actor: str
    owner: str | None
    observed_status: int | None
    expected: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""


@dataclass(slots=True)
class Report:
    tool: str
    version: str
    vendor: str
    contact: str
    policy_name: str
    target: str
    started_at: str
    finished_at: str
    duration_ms: int
    total: int
    passed: int
    failed: int
    inconclusive: int
    skipped: int
    findings: list[Finding]
    exchanges: list[Exchange]

    @property
    def ok(self) -> bool:
        return self.failed == 0 and self.inconclusive == 0
