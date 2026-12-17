"""Policy loader/validator for baysoz-authzgate by Baysöz Labs (baysozlabs@proton.me)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .model import Actor, Case, Expectation, FindingKind, Policy, Severity


class PolicyError(ValueError):
    pass


def _require_str(data: dict[str, Any], key: str, ctx: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise PolicyError(f"{ctx}.{key} must be a non-empty string")
    return val.strip()


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    val = data.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise PolicyError(f"{key} must be a string when present")
    return val


def _as_headers(value: Any, ctx: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{ctx}.headers must be a mapping")
    out: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise PolicyError(f"{ctx}.headers keys and values must be strings")
        out[k] = v
    return out


def _parse_actor(name: str, raw: Any) -> Actor:
    if not isinstance(raw, dict):
        raise PolicyError(f"actors.{name} must be a mapping")
    role = raw.get("role", "user")
    if not isinstance(role, str) or not role.strip():
        raise PolicyError(f"actors.{name}.role must be a non-empty string")
    desc = raw.get("description", "")
    if not isinstance(desc, str):
        raise PolicyError(f"actors.{name}.description must be a string")
    return Actor(
        name=name,
        role=role.strip(),
        headers=_as_headers(raw.get("headers"), f"actors.{name}"),
        description=desc,
    )


def _parse_expectation(raw: Any, ctx: str) -> Expectation:
    if raw is None:
        return Expectation()
    if not isinstance(raw, dict):
        raise PolicyError(f"{ctx}.expect must be a mapping")
    allowed = {
        "status",
        "status_class",
        "max_status",
        "min_status",
        "body_not_contains",
        "body_contains",
    }
    extra = set(raw.keys()) - allowed
    if extra:
        raise PolicyError(f"{ctx}.expect has unknown keys: {sorted(extra)}")
    status = raw.get("status")
    if status is not None and (not isinstance(status, int) or status < 100 or status > 599):
        raise PolicyError(f"{ctx}.expect.status must be an HTTP status integer")
    status_class = raw.get("status_class")
    allowed_sc = {"2xx", "3xx", "4xx", "5xx", "deny", "allow"}
    if status_class is not None:
        if not isinstance(status_class, str) or status_class not in allowed_sc:
            raise PolicyError(f"{ctx}.expect.status_class must be one of {sorted(allowed_sc)}")
    max_status = raw.get("max_status")
    min_status = raw.get("min_status")
    for label, val in (("max_status", max_status), ("min_status", min_status)):
        if val is not None and (not isinstance(val, int) or val < 100 or val > 599):
            raise PolicyError(f"{ctx}.expect.{label} must be an HTTP status integer")
    def _str_list(key: str) -> list[str]:
        v = raw.get(key, [])
        if v is None:
            return []
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise PolicyError(f"{ctx}.expect.{key} must be a list of strings")
        return list(v)
    return Expectation(
        status=status,
        status_class=status_class,
        max_status=max_status,
        min_status=min_status,
        body_not_contains=_str_list("body_not_contains"),
        body_contains=_str_list("body_contains"),
    )


def _parse_case(raw: Any, index: int, actor_names: set[str]) -> Case:
    ctx = f"cases[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{ctx} must be a mapping")
    case_id = _require_str(raw, "id", ctx)
    name = _require_str(raw, "name", ctx)
    endpoint = _require_str(raw, "endpoint", ctx)
    method = raw.get("method", "GET")
    if not isinstance(method, str) or method.upper() not in {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    }:
        raise PolicyError(f"{ctx}.method must be a supported HTTP method")
    actor = raw.get("actor", "anonymous")
    if not isinstance(actor, str) or not actor.strip():
        raise PolicyError(f"{ctx}.actor must be a non-empty string")
    actor = actor.strip()
    if actor not in actor_names:
        raise PolicyError(f"{ctx}.actor references unknown actor '{actor}'")
    owner = _opt_str(raw, "owner")
    if owner is not None and owner.strip() == "":
        owner = None
    resource_id = _opt_str(raw, "resource_id")
    body = raw.get("body")
    if body is not None and not isinstance(body, dict):
        raise PolicyError(f"{ctx}.body must be a mapping when present")
    query = raw.get("query", {})
    if not isinstance(query, dict):
        raise PolicyError(f"{ctx}.query must be a mapping")
    norm_query: dict[str, str] = {}
    for k, v in query.items():
        if not isinstance(k, str) or not isinstance(v, (str, int, float, bool)):
            raise PolicyError(f"{ctx}.query must be a flat mapping of scalar values")
        norm_query[k] = str(v)
    severity_raw = raw.get("severity", "high")
    if not isinstance(severity_raw, str):
        raise PolicyError(f"{ctx}.severity must be a string")
    try:
        severity = Severity(severity_raw.lower())
    except ValueError as exc:
        raise PolicyError(f"{ctx}.severity must be one of: critical/high/medium/low/info") from exc
    kind_raw = raw.get("kind", "BOLA")
    if not isinstance(kind_raw, str):
        raise PolicyError(f"{ctx}.kind must be a string")
    try:
        kind = FindingKind(kind_raw.upper())
    except ValueError as exc:
        raise PolicyError(f"{ctx}.kind must be one of: {[k.value for k in FindingKind]}") from exc
    tags = raw.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise PolicyError(f"{ctx}.tags must be a list of strings")
    desc = raw.get("description", "")
    if not isinstance(desc, str):
        raise PolicyError(f"{ctx}.description must be a string")
    expect = _parse_expectation(raw.get("expect"), ctx)
    return Case(
        id=case_id,
        name=name,
        endpoint=endpoint,
        method=method.upper(),
        actor=actor,
        owner=owner,
        resource_id=resource_id,
        body=body,
        query=norm_query,
        headers=_as_headers(raw.get("headers"), ctx),
        expect=expect,
        severity=severity,
        kind=kind,
        tags=list(tags),
        description=desc,
    )


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    if not p.exists():
        raise PolicyError(f"policy file not found: {p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("policy root must be a mapping")
    version = str(raw.get("version", "1")).strip()
    if version not in {"1", "1.0"}:
        raise PolicyError("unsupported policy version (expected '1')")
    name = _require_str(raw, "name", "policy")
    description = raw.get("description", "")
    if not isinstance(description, str):
        raise PolicyError("policy.description must be a string")
    base_url = _require_str(raw, "base_url", "policy").rstrip("/")
    actors_raw = raw.get("actors")
    if not isinstance(actors_raw, dict) or not actors_raw:
        raise PolicyError("policy.actors must be a non-empty mapping")
    actors: dict[str, Actor] = {}
    for aname, av in actors_raw.items():
        if not isinstance(aname, str) or not aname.strip():
            raise PolicyError("actor names must be non-empty strings")
        actors[aname.strip()] = _parse_actor(aname.strip(), av)
    # Always ensure anonymous actor exists for convenience.
    if "anonymous" not in actors:
        actors["anonymous"] = Actor(
            name="anonymous",
            role="anonymous",
            headers={},
            description="Implicit anonymous actor",
        )
    actor_names = set(actors.keys())
    cases_raw = raw.get("cases")
    if not isinstance(cases_raw, list) or not cases_raw:
        raise PolicyError("policy.cases must be a non-empty list")
    cases = [_parse_case(c, i, actor_names) for i, c in enumerate(cases_raw)]
    seen_ids: set[str] = set()
    for c in cases:
        if c.id in seen_ids:
            raise PolicyError(f"duplicate case id: {c.id}")
        seen_ids.add(c.id)

    default_deny = raw.get("default_deny_statuses", [401, 403, 404])
    default_allow = raw.get("default_allow_statuses", [200, 201, 202, 204])
    checks = (("default_deny_statuses", default_deny), ("default_allow_statuses", default_allow))
    for label, val in checks:
        if not isinstance(val, list) or not all(isinstance(x, int) for x in val):
            raise PolicyError(f"policy.{label} must be a list of integers")
    return Policy(
        version=version,
        name=name,
        description=description,
        base_url=base_url,
        actors=actors,
        cases=cases,
        default_deny_statuses=list(default_deny),
        default_allow_statuses=list(default_allow),
    )
