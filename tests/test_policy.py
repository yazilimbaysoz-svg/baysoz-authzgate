"""Policy tests for baysoz-authzgate by Baysöz Labs (baysozlabs@proton.me)."""

from __future__ import annotations

from pathlib import Path

import pytest

from baysoz_authzgate.policy import PolicyError, load_policy


def write_policy(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_load_valid_policy(tmp_path: Path) -> None:
    p = write_policy(
        tmp_path,
        """
version: "1"
name: demo
base_url: http://127.0.0.1:9999
actors:
  alice:
    role: user
    headers:
      Authorization: Bearer alice
cases:
  - id: A1
    name: deny other user
    endpoint: /items/2
    method: GET
    actor: alice
    owner: bob
    kind: BOLA
    expect:
      status_class: deny
""",
    )
    policy = load_policy(p)
    assert policy.name == "demo"
    assert "alice" in policy.actors
    assert "anonymous" in policy.actors
    assert policy.cases[0].id == "A1"
    assert policy.cases[0].expect.status_class == "deny"


def test_reject_unknown_actor(tmp_path: Path) -> None:
    p = write_policy(
        tmp_path,
        """
version: "1"
name: demo
base_url: http://127.0.0.1:9999
actors:
  alice:
    headers: {Authorization: Bearer a}
cases:
  - id: A1
    name: bad
    endpoint: /x
    actor: bob
    expect: {status_class: deny}
""",
    )
    with pytest.raises(PolicyError, match="unknown actor"):
        load_policy(p)


def test_reject_duplicate_case_id(tmp_path: Path) -> None:
    p = write_policy(
        tmp_path,
        """
version: "1"
name: demo
base_url: http://127.0.0.1:9999
actors:
  alice:
    headers: {Authorization: Bearer a}
cases:
  - id: A1
    name: one
    endpoint: /x
    actor: alice
    expect: {status_class: deny}
  - id: A1
    name: two
    endpoint: /y
    actor: alice
    expect: {status_class: deny}
""",
    )
    with pytest.raises(PolicyError, match="duplicate case id"):
        load_policy(p)


def test_reject_bad_status(tmp_path: Path) -> None:
    p = write_policy(
        tmp_path,
        """
version: "1"
name: demo
base_url: http://127.0.0.1:9999
actors:
  alice:
    headers: {Authorization: Bearer a}
cases:
  - id: A1
    name: bad
    endpoint: /x
    actor: alice
    expect: {status: 99}
""",
    )
    with pytest.raises(PolicyError, match="status"):
        load_policy(p)
