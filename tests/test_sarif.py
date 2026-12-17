"""SARIF tests for baysoz-authzgate by Baysöz Labs (baysozlabs@proton.me)."""

from __future__ import annotations

from baysoz_authzgate.model import Actor, Case, Expectation, FindingKind, Policy, Severity
from baysoz_authzgate.engine import run_policy
from baysoz_authzgate.sarif import to_sarif


class DummyTransport:
    def send(self, *, method: str, url: str, headers: dict[str, str], body, timeout: float):
        if url.endswith("/admin"):
            return 200, {"content-type": "application/json"}, '{"ok":true}'
        return 403, {"content-type": "application/json"}, '{"error":"forbidden"}'


def test_sarif_contains_failure_result() -> None:
    policy = Policy(
        version="1",
        name="p",
        description="",
        base_url="http://example.local",
        actors={"alice": Actor(name="alice", headers={"Authorization": "Bearer x"})},
        cases=[
            Case(
                id="F1",
                name="admin should be denied",
                endpoint="/admin",
                method="GET",
                actor="alice",
                kind=FindingKind.BFLA,
                severity=Severity.HIGH,
                expect=Expectation(status_class="deny"),
            )
        ],
    )
    report = run_policy(policy, DummyTransport(), timeout=1)
    sarif = to_sarif(report)
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "AUTHZ/BFLA"
    assert result["kind"] == "fail"
    assert result["properties"]["actor"] == "alice"
