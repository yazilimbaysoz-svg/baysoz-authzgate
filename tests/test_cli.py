from __future__ import annotations

import json
from pathlib import Path

from baysoz_authzgate.cli import main


def _write_policy(tmp_path: Path, base_url: str) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(
        f"""
version: "1"
name: demo
base_url: {base_url}
actors:
  alice:
    headers:
      Authorization: Bearer alice-token
cases:
  - id: A1
    name: anon denied
    endpoint: /profile
    method: GET
    actor: anonymous
    kind: MISSING_AUTH
    expect:
      status_class: deny
""",
        encoding="utf-8",
    )
    return p


def test_validate_ok(tmp_path: Path, capsys) -> None:
    p = _write_policy(tmp_path, "http://127.0.0.1:1")
    rc = main(["validate", str(p), "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert rc == 0
    assert data["ok"] is True
    assert data["vendor"] == "Baysöz Labs"


def test_validate_bad(tmp_path: Path, capsys) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text("version: '1'\nname: x\n", encoding="utf-8")
    rc = main(["validate", str(p)])
    out = capsys.readouterr().out
    assert rc == 2
    assert "INVALID" in out


def test_run_and_replay(tmp_path: Path, api_server, capsys) -> None:
    base_url, routes = api_server
    routes[("GET", "/profile")] = {"required_auth": "Bearer alice-token", "body": {"ok": True}}
    p = _write_policy(tmp_path, base_url)
    evidence = tmp_path / "evidence.json"
    out_file = tmp_path / "report.json"

    rc = main([
        "run",
        str(p),
        "--format",
        "json",
        "--output",
        str(out_file),
        "--save-exchanges",
        str(evidence),
    ])
    captured = capsys.readouterr()  # stdout should be empty since output file
    assert captured.out == ""
    assert rc == 0
    report = json.loads(out_file.read_text())
    assert report["failed"] == 0
    assert report["inconclusive"] == 0
    assert evidence.exists()

    rc2 = main(["replay", str(p), str(evidence), "--format", "json"])
    out2 = capsys.readouterr().out
    report2 = json.loads(out2)
    assert rc2 == 0
    assert report2["passed"] == 1
