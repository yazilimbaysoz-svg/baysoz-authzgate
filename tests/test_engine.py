from __future__ import annotations

from pathlib import Path

from baysoz_authzgate.engine import UrllibTransport, report_to_dict, run_policy
from baysoz_authzgate.policy import load_policy
from baysoz_authzgate.sarif import to_sarif


def _policy(
    tmp_path: Path,
    base_url: str,
    *,
    include_bopla: bool = True,
    vulnerable_bola: bool = False,
) -> Path:
    # vulnerable_bola toggles the case expectation to simulate a finding when server is vulnerable
    deny = "allow" if vulnerable_bola else "deny"
    bopla = (
        """
  - id: BOPLA1
    name: user cannot self-assign role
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
"""
        if include_bopla
        else ""
    )
    p = tmp_path / "policy.yaml"
    p.write_text(
        f"""
version: "1"
name: demo-api
description: demo
base_url: {base_url}
actors:
  alice:
    role: user
    headers:
      Authorization: Bearer alice-token
  bob:
    role: user
    headers:
      Authorization: Bearer bob-token
  admin:
    role: admin
    headers:
      Authorization: Bearer admin-token
      X-Role: admin
cases:
  - id: BOLA1
    name: alice cannot read bob order
    endpoint: /orders/2
    method: GET
    actor: alice
    owner: bob
    kind: BOLA
    severity: critical
    expect:
      status_class: {deny}
  - id: BOLA2
    name: bob can read own order
    endpoint: /orders/2
    method: GET
    actor: bob
    owner: bob
    kind: BOLA
    severity: medium
    expect:
      status_class: allow
  - id: BFLA1
    name: alice cannot access admin stats
    endpoint: /admin/stats
    method: GET
    actor: alice
    kind: BFLA
    severity: high
    expect:
      status_class: deny
  - id: AUTH1
    name: anonymous cannot read profile
    endpoint: /profile
    method: GET
    actor: anonymous
    kind: MISSING_AUTH
    severity: high
    expect:
      status_class: deny
{bopla}
""",
        encoding="utf-8",
    )
    return p


def test_secure_api_passes_all(api_server, tmp_path: Path) -> None:
    base_url, routes = api_server
    routes[("GET", "/orders/2")] = {
        "owner_map": {"2": "Bearer bob-token"},
        "admin_auth": "Bearer admin-token",
        "body": {"id": 2, "owner": "bob"},
    }
    routes[("GET", "/admin/stats")] = {"required_role": "admin", "body": {"users": 2}}
    routes[("GET", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "body": {"name": "alice"},
    }
    routes[("POST", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "check_mass_assignment": True,
    }

    policy = load_policy(_policy(tmp_path, base_url))
    report = run_policy(policy, UrllibTransport(), timeout=5.0)
    assert report.failed == 0
    assert report.inconclusive == 0
    assert report.passed == 5
    assert report.ok


def test_vulnerable_bola_is_detected(api_server, tmp_path: Path) -> None:
    base_url, routes = api_server
    # Vulnerable: returns object regardless of owner
    routes[("GET", "/orders/2")] = {
        "owner_map": {"2": "Bearer bob-token"},
        "admin_auth": "Bearer admin-token",
        "vulnerable_bola": True,
        "body": {"id": 2, "owner": "bob", "secret": "x"},
    }
    routes[("GET", "/admin/stats")] = {"required_role": "admin", "body": {"users": 2}}
    routes[("GET", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "body": {"name": "alice"},
    }
    routes[("POST", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "check_mass_assignment": True,
    }

    policy = load_policy(_policy(tmp_path, base_url))
    report = run_policy(policy, UrllibTransport(), timeout=5.0)
    assert report.failed >= 1
    bola = [f for f in report.findings if f.case_id == "BOLA1"][0]
    assert bola.verdict.value == "fail"
    assert bola.kind.value == "BOLA"


def test_vulnerable_bopla_is_detected(api_server, tmp_path: Path) -> None:
    base_url, routes = api_server
    routes[("GET", "/orders/2")] = {"owner_map": {"2": "Bearer bob-token"}, "body": {"id": 2}}
    routes[("GET", "/admin/stats")] = {"required_role": "admin", "body": {"users": 2}}
    routes[("GET", "/profile")] = {"required_auth": "Bearer alice-token", "body": {"name": "alice"}}
    routes[("POST", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "check_mass_assignment": True,
        "vulnerable_bopla": True,
    }

    policy = load_policy(_policy(tmp_path, base_url))
    report = run_policy(policy, UrllibTransport(), timeout=5.0)
    bopla = [f for f in report.findings if f.case_id == "BOPLA1"][0]
    assert bopla.verdict.value == "fail"
    assert bopla.kind.value == "BOPLA"
    assert bopla.observed_status == 200


def test_sarif_shape(api_server, tmp_path: Path) -> None:
    base_url, routes = api_server
    routes[("GET", "/orders/2")] = {"owner_map": {"2": "Bearer bob-token"}, "body": {"id": 2}}
    routes[("GET", "/admin/stats")] = {"required_role": "admin", "body": {"users": 2}}
    routes[("GET", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "body": {"name": "alice"},
    }
    routes[("POST", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "check_mass_assignment": True,
    }

    report = run_policy(load_policy(_policy(tmp_path, base_url)), UrllibTransport(), timeout=5.0)
    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-authzgate"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["tool"]["driver"]["contact"]["email"] == "baysozlabs@proton.me"
    assert isinstance(run["results"], list)
    # passes are included as kind=pass, skips excluded
    assert all(r["kind"] in {"pass", "fail", "review"} for r in run["results"])


def test_report_to_dict_redacts_auth(api_server, tmp_path: Path) -> None:
    base_url, routes = api_server
    routes[("GET", "/orders/2")] = {"owner_map": {"2": "Bearer bob-token"}, "body": {"id": 2}}
    routes[("GET", "/admin/stats")] = {"required_role": "admin", "body": {"users": 2}}
    routes[("GET", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "body": {"name": "alice"},
    }
    routes[("POST", "/profile")] = {
        "required_auth": "Bearer alice-token",
        "check_mass_assignment": True,
    }

    report = run_policy(load_policy(_policy(tmp_path, base_url)), UrllibTransport(), timeout=5.0)
    d = report_to_dict(report)
    # ensure no raw auth token leaked in exchange request headers
    dumped = str(d)
    assert "Bearer alice-token" not in dumped
    assert "<redacted>" in dumped
