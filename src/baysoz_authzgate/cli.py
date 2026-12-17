from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __author__, __email__, __version__
from .engine import ReplayTransport, UrllibTransport, report_to_dict, run_policy
from .policy import PolicyError, load_policy
from .sarif import to_sarif

BANNER = f"baysoz-authzgate {__version__} — {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-authzgate",
        description=(
            "Deterministic authorization-matrix oracle for BOLA/BFLA/IDOR/BOPLA red-team "
            "validation with SARIF CI gates. Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog=(
            "Examples:\n"
            "  baysoz-authzgate validate policy.yaml\n"
            "  baysoz-authzgate run policy.yaml --format text\n"
            "  baysoz-authzgate run policy.yaml --format sarif --output results.sarif\n"
            "  baysoz-authzgate replay policy.yaml evidence.json --format json\n\n"
            "Baysöz Labs <baysozlabs@proton.me> | https://github.com/baysozlabs\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=BANNER)

    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="Validate a policy file without sending requests")
    v.add_argument("policy", help="Path to YAML policy")
    v.add_argument("--format", choices=["text", "json"], default="text")

    r = sub.add_parser("run", help="Execute policy cases against the target")
    r.add_argument("policy", help="Path to YAML policy")
    r.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    r.add_argument("--output", "-o", help="Write report to file (default: stdout)")
    r.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request timeout seconds (default: 10)",
    )
    r.add_argument("--fail-fast", action="store_true", help="Stop on first failing case")
    r.add_argument("--only", action="append", default=[], help="Run only case IDs (repeatable)")
    r.add_argument(
        "--save-exchanges",
        help="Save raw request/response exchanges JSON for replay",
    )

    rp = sub.add_parser("replay", help="Evaluate saved evidence offline (no network)")
    rp.add_argument("policy", help="Path to YAML policy")
    rp.add_argument("evidence", help="Path to saved exchanges JSON (from --save-exchanges)")
    rp.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    rp.add_argument("--output", "-o", help="Write report to file (default: stdout)")
    rp.add_argument(
        "--only",
        action="append",
        default=[],
        help="Evaluate only case IDs (repeatable)",
    )

    return p


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _format_text(report_dict: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(BANNER)
    lines.append(f"Policy: {report_dict['policy_name']}")
    lines.append(f"Target: {report_dict['target']}")
    lines.append(
        f"Summary: total={report_dict['total']} pass={report_dict['passed']} "
        f"fail={report_dict['failed']} inconclusive={report_dict['inconclusive']} "
        f"skipped={report_dict['skipped']} duration_ms={report_dict['duration_ms']}"
    )
    lines.append("")
    marks = {
        "pass": "[PASS]",
        "fail": "[FAIL]",
        "inconclusive": "[INCONCLUSIVE]",
        "skip": "[SKIP]",
    }
    for f in report_dict["findings"]:
        mark = marks.get(f["verdict"], "[?]")
        lines.append(
            f"{mark} {f['case_id']} {f['kind']} {f['method']} {f['endpoint']} "
            f"actor={f['actor']} status={f['observed_status']} - {f['message']}"
        )
    verdict = "PASS" if report_dict["failed"] == 0 and report_dict["inconclusive"] == 0 else "FAIL"
    lines.append("")
    lines.append(f"Verdict: {verdict}")
    return "\n".join(lines)


def _load_evidence(path: str) -> dict[str, dict[str, Any]]:
    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "exchanges" in raw:
        items = raw["exchanges"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("evidence must be a list or a report containing 'exchanges'")
    out: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or "case_id" not in item:
            raise ValueError("each exchange must be an object with case_id")
        out[str(item["case_id"])] = item
    return out


def _report_payload(report: Any, fmt: str) -> str:
    rd = report_to_dict(report)
    if fmt == "json":
        return json.dumps(rd, indent=2, ensure_ascii=False)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), indent=2, ensure_ascii=False)
    return _format_text(rd)


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        msg = {
            "ok": False,
            "error": str(exc),
            "tool": "baysoz-authzgate",
            "vendor": __author__,
            "contact": __email__,
        }
        if args.format == "json":
            _emit(json.dumps(msg, indent=2), None)
        else:
            _emit(f"{BANNER}\n[INVALID] {exc}", None)
        return 2
    payload = {
        "ok": True,
        "tool": "baysoz-authzgate",
        "version": __version__,
        "vendor": __author__,
        "contact": __email__,
        "policy": policy.name,
        "base_url": policy.base_url,
        "actors": list(policy.actors.keys()),
        "cases": len(policy.cases),
    }
    if args.format == "json":
        _emit(json.dumps(payload, indent=2), None)
    else:
        lines = [
            BANNER,
            f"[VALID] {policy.name}",
            f"Target: {policy.base_url}",
            f"Actors: {', '.join(payload['actors'])}",
            f"Cases: {payload['cases']}",
        ]
        _emit("\n".join(lines), None)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        _emit(f"{BANNER}\n[POLICY ERROR] {exc}", args.output)
        return 2
    case_filter = set(args.only) if args.only else None
    transport = UrllibTransport()
    report = run_policy(
        policy,
        transport,
        timeout=args.timeout,
        fail_fast=args.fail_fast,
        case_filter=case_filter,
    )

    if args.save_exchanges:
        evidence = {
            "tool": "baysoz-authzgate",
            "version": __version__,
            "vendor": __author__,
            "contact": __email__,
            "policy": policy.name,
            "target": policy.base_url,
            "exchanges": report_to_dict(report)["exchanges"],
        }
        Path(args.save_exchanges).write_text(
            json.dumps(evidence, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    _emit(_report_payload(report, args.format), args.output)
    return 1 if (report.failed > 0 or report.inconclusive > 0) else 0


def cmd_replay(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
        exchanges = _load_evidence(args.evidence)
    except (PolicyError, ValueError, OSError, json.JSONDecodeError) as exc:
        _emit(f"{BANNER}\n[REPLAY ERROR] {exc}", args.output)
        return 2
    case_filter = set(args.only) if args.only else None
    transport = ReplayTransport(exchanges)
    report = run_policy(policy, transport, timeout=0.1, fail_fast=False, case_filter=case_filter)
    _emit(_report_payload(report, args.format), args.output)
    return 1 if (report.failed > 0 or report.inconclusive > 0) else 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return cmd_validate(args)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "replay":
        return cmd_replay(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
