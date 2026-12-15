"""Command line for audit-gap checks, sample evaluation, and artifact generation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kerberos_telemetry_map import AUTHORIZED_USE, __version__
from kerberos_telemetry_map.artifacts import check_artifacts, write_artifacts
from kerberos_telemetry_map.auditpol import AuditPolError, coverage_for, parse_auditpol
from kerberos_telemetry_map.catalog import SUBCATEGORIES, TECHNIQUES
from kerberos_telemetry_map.ingest import IngestError
from kerberos_telemetry_map.public_data import (
    PublicDataError,
    build_report,
    render_report,
    reports_match,
)
from kerberos_telemetry_map.report import CaseError, load_cases, render_metrics, score_cases


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kerberos-telemetry-map",
        description=(
            "Map Kerberos techniques to Windows telemetry, check an auditpol export "
            "for coverage gaps, and score original analytics on labelled local samples."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    gaps = commands.add_parser(
        "audit-gaps",
        help="Compare an auditpol /get export with the technique prerequisites",
        description=(
            "Read an auditpol /get /category:* text export, or the CSV from /r, "
            "and report techniques whose required subcategories are missing, "
            "set to No Auditing, or missing Success or Failure."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    gaps.add_argument("--policy", type=Path, required=True, help="Path to the auditpol export")
    gaps.add_argument("--format", choices=("text", "json"), default="text")

    evaluate = commands.add_parser(
        "evaluate",
        help="Score analytics against a labelled sample file",
        description=(
            "Evaluate each case independently. The printed score uses alert analytics only. "
            "Visibility and the optional pass-the-ticket address check are not in that score."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    evaluate.add_argument("--samples", type=Path, required=True, help="Labelled cases JSON")

    for name, help_text in (
        ("generate-sigma", "Write sigma/rules from the catalog"),
        ("generate-matrix", "Write docs/coverage-matrix.md from the catalog"),
        ("generate", "Write the JSON map, coverage matrix, and Sigma rules"),
    ):
        command = commands.add_parser(
            name,
            help=help_text,
            epilog=AUTHORIZED_USE,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        command.add_argument(
            "--root",
            type=Path,
            default=Path.cwd(),
            help="Repository root to write into (default: current directory)",
        )
        command.add_argument(
            "--check",
            action="store_true",
            help="Exit 1 if a generated file is missing or differs. Write nothing.",
        )

    public = commands.add_parser(
        "validate-public",
        help="Score pinned public datasets and compare the aggregate",
        description=(
            "Download the pinned EVTX-ATTACK-SAMPLES and OTRF Security-Datasets "
            "files into a local cache, score each file as one case, and print "
            "counts and analytic ids. Host names from those files are not printed. "
            "With --check, exit 1 when the aggregate differs from the committed file."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    public.add_argument(
        "--cache",
        type=Path,
        default=Path(".cache/public-datasets"),
        help="Directory for downloaded files (default: .cache/public-datasets)",
    )
    public.add_argument(
        "--expected",
        type=Path,
        default=Path("validation/public-expected.json"),
        help="Committed aggregate to compare when --check is set",
    )
    public.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 if the score differs from --expected. Write nothing.",
    )
    public.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _audit_gaps(policy: Path, output_format: str) -> int:
    text = policy.read_text(encoding="utf-8")
    settings = parse_auditpol(text, SUBCATEGORIES)
    coverage = coverage_for(TECHNIQUES, settings, SUBCATEGORIES)
    gaps = [item for item in coverage if item.state == "gap"]
    if output_format == "json":
        payload = [
            {
                "technique_id": item.technique_id,
                "technique_name": item.technique_name,
                "state": item.state,
                "note": item.note,
                "gaps": [
                    {
                        "subcategory": gap.subcategory_name,
                        "category": gap.category,
                        "scope": gap.scope,
                        "problem": gap.problem,
                    }
                    for gap in item.gaps
                ],
            }
            for item in coverage
        ]
        print(json.dumps(payload, indent=2))
    else:
        for item in coverage:
            if item.state == "not_applicable":
                print(f"{item.technique_id}: not applicable ({item.note})")
                continue
            if item.state == "covered":
                print(f"{item.technique_id}: covered")
                continue
            print(f"{item.technique_id}: gap")
            for gap in item.gaps:
                print(f"  {gap.scope} / {gap.category} / {gap.subcategory_name}: {gap.problem}")
    return 1 if gaps else 0


def _evaluate(samples: Path) -> int:
    cases = load_cases(samples)
    score = score_cases(cases)
    print(render_metrics(score), end="")
    return 0


def _generate(root: Path, check: bool, command: str) -> int:
    kind = {"generate": "all", "generate-sigma": "sigma", "generate-matrix": "matrix"}[command]
    if check:
        problems = check_artifacts(root, kind)
        if problems:
            for problem in problems:
                print(problem, file=sys.stderr)
            return 1
        print(f"{kind} artifacts match {root}")
        return 0
    written = write_artifacts(root, kind)
    for path in written:
        print(path.relative_to(root).as_posix())
    return 0


def _validate_public(cache: Path, expected: Path, check: bool, output_format: str) -> int:
    report = build_report(cache)
    if check:
        if not expected.is_file():
            print(f"error: missing expected file {expected}", file=sys.stderr)
            return 1
        try:
            committed = json.loads(expected.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"error: expected file is not JSON: {exc}", file=sys.stderr)
            return 2
        if not reports_match(report, committed):
            print("public dataset score differs from the committed aggregate", file=sys.stderr)
            print(render_report(report), end="")
            return 1
        print(f"public dataset score matches {expected}")
        return 0
    if output_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    print(render_report(report), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Returns a process exit code."""

    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "audit-gaps":
            return _audit_gaps(args.policy, args.format)
        if args.command == "evaluate":
            return _evaluate(args.samples)
        if args.command == "validate-public":
            return _validate_public(args.cache, args.expected, args.check, args.format)
        return _generate(args.root, args.check, args.command)
    except (AuditPolError, CaseError, IngestError, PublicDataError, OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
