from __future__ import annotations

import json
import time
from dataclasses import asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol
import ssl
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import urlencode, urlsplit

from . import __email__, __version__
from .model import (
    Case,
    Exchange,
    Expectation,
    Finding,
    FindingKind,
    Policy,
    Report,
    Severity,
    Verdict,
)

MAX_BODY_BYTES = 1024 * 1024  # 1 MiB cap


class Transport(Protocol):
    def send(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, str], str]:
        ...


class UrllibTransport:
    """Stdlib HTTP transport.

    Non-http(s) schemes are rejected up front. Response bodies are capped.
    """

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, str], str]:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"}:
            raise ValueError(f"unsupported URL scheme: {url}")
        host = parts.hostname
        if not host:
            raise ValueError(f"invalid URL host: {url}")
        port = parts.port
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        data = None
        req_headers = dict(headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Host", host if port is None else f"{host}:{port}")

        conn: HTTPConnection | HTTPSConnection
        if parts.scheme == "https":
            context = ssl.create_default_context()
            conn = HTTPSConnection(  # nosemgrep
                host,
                port=port,
                timeout=timeout,
                context=context,
            )
        else:
            conn = HTTPConnection(host, port=port, timeout=timeout)
        try:
            conn.request(method.upper(), path, body=data, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_BODY_BYTES + 1)
            text = raw[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
            headers_out = {k: v for k, v in resp.getheaders()}
            return int(resp.status), headers_out, text
        except OSError as exc:
            raise ConnectionError(str(exc)) from exc
        finally:
            conn.close()


class ReplayTransport:
    """Transport that serves pre-recorded responses keyed by case id."""

    def __init__(self, exchanges: dict[str, dict[str, Any]]):
        self.exchanges = exchanges

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any] | None,
        timeout: float,
    ) -> tuple[int, dict[str, str], str]:
        # caller resolves by case id via attribute injected on the instance
        case_id = getattr(self, "current_case_id", None)
        if case_id is None or case_id not in self.exchanges:
            raise KeyError(f"no replay exchange for case_id={case_id!r}")
        rec = self.exchanges[case_id]
        resp = rec.get("response", {})
        status = int(resp.get("status", 0))
        rh = resp.get("headers", {})
        if not isinstance(rh, dict):
            rh = {}
        body_text = resp.get("body", "")
        if not isinstance(body_text, str):
            body_text = json.dumps(body_text)
        return status, {str(k): str(v) for k, v in rh.items()}, body_text


def _status_matches(status: int, expect: Expectation, policy: Policy) -> tuple[bool, str]:
    if expect.status is not None:
        return status == expect.status, f"status == {expect.status}"
    if expect.status_class is not None:
        sc = expect.status_class
        if sc == "2xx":
            ok = 200 <= status <= 299
        elif sc == "3xx":
            ok = 300 <= status <= 399
        elif sc == "4xx":
            ok = 400 <= status <= 499
        elif sc == "5xx":
            ok = 500 <= status <= 599
        elif sc == "deny":
            ok = status in policy.default_deny_statuses or 400 <= status <= 499
        elif sc == "allow":
            ok = status in policy.default_allow_statuses or 200 <= status <= 299
        else:
            ok = False
        return ok, f"status_class {sc}"
    if expect.min_status is not None or expect.max_status is not None:
        lo = expect.min_status if expect.min_status is not None else 100
        hi = expect.max_status if expect.max_status is not None else 599
        return lo <= status <= hi, f"status in [{lo}, {hi}]"
    deny = policy.default_deny_statuses
    return status in deny, f"status in default_deny_statuses {deny}"


def _body_matches(body: str, expect: Expectation) -> tuple[bool, str]:
    for needle in expect.body_not_contains:
        if needle in body:
            return False, f"body must NOT contain {needle!r}"
    for needle in expect.body_contains:
        if needle not in body:
            return False, f"body must contain {needle!r}"
    return True, "body constraints satisfied"


def _build_url(base_url: str, endpoint: str, query: dict[str, str]) -> str:
    # endpoint may be absolute or relative
    if endpoint.startswith(("http://", "https://")):
        url = endpoint
    else:
        url = base_url.rstrip("/") + "/" + endpoint.lstrip("/")
    if query:
        sep = "&" if "?" in url else "?"
        url = url + sep + urlencode(query)
    return url


def evaluate_case(case: Case, policy: Policy, status: int, body: str) -> Finding:
    status_ok, status_desc = _status_matches(status, case.expect, policy)
    body_ok, body_desc = _body_matches(body, case.expect)
    ok = status_ok and body_ok
    verdict = Verdict.PASS if ok else Verdict.FAIL
    expected_parts = [status_desc]
    if case.expect.body_contains or case.expect.body_not_contains:
        expected_parts.append("and body constraints")
    expected = " ".join(expected_parts)

    if ok:
        title = f"{case.kind.value} check passed: {case.name}"
        message = f"Observed status {status}; {status_desc}; {body_desc}."
    else:
        reasons: list[str] = []
        if not status_ok:
            reasons.append(f"status {status} did not satisfy {status_desc}")
        if not body_ok:
            reasons.append(body_desc)
        title = f"{case.kind.value} violation: {case.name}"
        message = "; ".join(reasons)

    remediation = _remediation_for(case.kind)
    evidence = {
        "status_ok": status_ok,
        "body_ok": body_ok,
        "status_expectation": status_desc,
        "body_expectation": body_desc,
        "response_body_excerpt": body[:500],
    }
    return Finding(
        rule_id=f"AUTHZ/{case.kind.value}",
        kind=case.kind,
        severity=case.severity,
        verdict=verdict,
        case_id=case.id,
        title=title,
        message=message,
        endpoint=case.endpoint,
        method=case.method,
        actor=case.actor,
        owner=case.owner,
        observed_status=status,
        expected=expected,
        evidence=evidence,
        remediation=remediation,
    )


def _remediation_for(kind: FindingKind) -> str:
    mapping = {
        FindingKind.BOLA: (
            "Enforce object-level authorization on every resource access. "
            "Bind object ownership to the authenticated subject server-side."
        ),
        FindingKind.BFLA: (
            "Enforce function-level authorization per role on the server. "
            "Do not rely on hidden UI or client-side checks."
        ),
        FindingKind.MISSING_AUTH: (
            "Require authentication for protected endpoints and return 401/403 consistently."
        ),
        FindingKind.BOPLA: (
            "Enforce property-level authorization. Reject client-controlled sensitive fields "
            "(e.g., role, isAdmin, ownerId)."
        ),
        FindingKind.PRIV_ESC: (
            "Apply least-privilege role checks server-side on every state-changing request."
        ),
        FindingKind.UNEXPECTED_ALLOW: "Tighten authorization policy to deny this actor/action.",
        FindingKind.UNEXPECTED_DENY: "Review access policy for false denies; grant intended roles.",
        FindingKind.POLICY_ERROR: "Fix policy definition to make the test deterministic.",
    }
    return mapping.get(kind, "Review authorization controls for this endpoint.")


def run_policy(
    policy: Policy,
    transport: Transport,
    *,
    timeout: float = 10.0,
    fail_fast: bool = False,
    case_filter: set[str] | None = None,
) -> Report:
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    findings: list[Finding] = []
    exchanges: list[Exchange] = []

    for case in policy.cases:
        if case_filter and case.id not in case_filter:
            findings.append(Finding(
                rule_id=f"AUTHZ/{case.kind.value}",
                kind=case.kind,
                severity=case.severity,
                verdict=Verdict.SKIP,
                case_id=case.id,
                title=f"Skipped: {case.name}",
                message="Case excluded by filter.",
                endpoint=case.endpoint,
                method=case.method,
                actor=case.actor,
                owner=case.owner,
                observed_status=None,
                expected="skipped",
                remediation="",
            ))
            continue

        actor = policy.actors.get(case.actor)
        if actor is None:
            findings.append(Finding(
                rule_id="AUTHZ/POLICY_ERROR",
                kind=FindingKind.POLICY_ERROR,
                severity=Severity.HIGH,
                verdict=Verdict.FAIL,
                case_id=case.id,
                title=f"Unknown actor: {case.actor}",
                message=f"Case references undefined actor {case.actor!r}.",
                endpoint=case.endpoint,
                method=case.method,
                actor=case.actor,
                owner=case.owner,
                observed_status=None,
                expected="known actor",
                remediation=_remediation_for(FindingKind.POLICY_ERROR),
            ))
            continue

        url = _build_url(policy.base_url, case.endpoint, case.query)
        headers = dict(actor.headers)
        headers.update(case.headers)
        headers.setdefault(
            "User-Agent",
            f"baysoz-authzgate/{__version__} (+https://github.com/baysozlabs; {__email__})",
        )
        req_snapshot = {
            "method": case.method,
            "url": url,
            "headers": _redact_headers(headers),
            "body": case.body,
            "actor": case.actor,
        }

        try:
            if isinstance(transport, ReplayTransport):
                transport.current_case_id = case.id  # type: ignore[attr-defined]
            status, resp_headers, body_text = transport.send(
                method=case.method, url=url, headers=headers, body=case.body, timeout=timeout,
            )
            exchange = Exchange(
                case_id=case.id,
                request=req_snapshot,
                response={
                    "status": status,
                    "headers": dict(resp_headers),
                    "body": body_text[:MAX_BODY_BYTES],
                },
            )
            exchanges.append(exchange)
            finding = evaluate_case(case, policy, status, body_text)
            findings.append(finding)
        except Exception as exc:  # noqa: BLE001 - surface as evidence
            exchanges.append(
                Exchange(
                    case_id=case.id,
                    request=req_snapshot,
                    response={},
                    error=str(exc),
                )
            )
            findings.append(Finding(
                rule_id=f"AUTHZ/{case.kind.value}",
                kind=case.kind,
                severity=case.severity,
                verdict=Verdict.INCONCLUSIVE,
                case_id=case.id,
                title=f"Inconclusive: {case.name}",
                message=f"Transport/error during case execution: {exc}",
                endpoint=case.endpoint,
                method=case.method,
                actor=case.actor,
                owner=case.owner,
                observed_status=None,
                expected="successful request/response exchange",
                evidence={"error": str(exc)},
                remediation=(
                    "Ensure the target is reachable and the policy endpoint/method are correct."
                ),
            ))

        if fail_fast and findings[-1].verdict == Verdict.FAIL:
            break

    finished = datetime.now(timezone.utc)
    duration_ms = int((time.monotonic() - t0) * 1000)
    passed = sum(1 for f in findings if f.verdict == Verdict.PASS)
    failed = sum(1 for f in findings if f.verdict == Verdict.FAIL)
    inconclusive = sum(1 for f in findings if f.verdict == Verdict.INCONCLUSIVE)
    skipped = sum(1 for f in findings if f.verdict == Verdict.SKIP)
    return Report(
        tool="baysoz-authzgate",
        version=__version__,
        vendor="Baysöz Labs",
        contact="baysozlabs@proton.me",
        policy_name=policy.name,
        target=policy.base_url,
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        duration_ms=duration_ms,
        total=len(findings),
        passed=passed,
        failed=failed,
        inconclusive=inconclusive,
        skipped=skipped,
        findings=findings,
        exchanges=exchanges,
    )


_SENSITIVE_HEADER_MARKERS = ("authorization", "cookie", "token", "secret", "api-key", "apikey")


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if any(m in lk for m in _SENSITIVE_HEADER_MARKERS):
            out[k] = "<redacted>"
        else:
            out[k] = v
    return out


def report_to_dict(report: Report) -> dict[str, Any]:
    def conv(obj: Any) -> Any:
        if hasattr(obj, "__dataclass_fields__"):
            return {k: conv(v) for k, v in asdict(obj).items()}
        if isinstance(obj, list):
            return [conv(x) for x in obj]
        if isinstance(obj, Enum):
            return obj.value
        return obj
    # dataclasses.asdict handled above but enums inside dicts need care; manual is fine.
    d = asdict(report)
    # Normalize enums
    def norm(v: Any) -> Any:
        if isinstance(v, dict):
            return {kk: norm(vv) for kk, vv in v.items()}
        if isinstance(v, list):
            return [norm(x) for x in v]
        if isinstance(v, Enum):
            return v.value
        return v
    return norm(d)
