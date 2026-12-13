from __future__ import annotations

import argparse
import os
import sys
import urllib.error
from pathlib import Path

from . import __version__
from .checks import CHECKS, run_checks
from .collect import collect
from .remediation import PLATFORMS, render_fix
from .reporters import RENDERERS, render_text
from .scoring import grade, score
from .snapshot import Snapshot


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secgrade", description="Grade the security posture of your own site or API (A+ to F) and get copy-paste fixes.")
    p.add_argument("target", nargs="?", help="URL or hostname, e.g. https://example.com")
    p.add_argument("--snapshot", help="grade a saved snapshot JSON instead of fetching (offline / deterministic)")
    p.add_argument("--save-snapshot", metavar="FILE", help="save what was collected for later offline grading")
    p.add_argument("--no-tls", action="store_true", help="skip the TLS certificate check")
    p.add_argument("--no-dns", action="store_true", help="skip SPF / DMARC / CAA lookups")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--fix", choices=PLATFORMS, help="print copy-paste remediation for this platform")
    p.add_argument("-f", "--format", choices=["text", "json", "markdown", "html", "sarif"], default="text")
    p.add_argument("-o", "--output")
    p.add_argument("--min-score", type=int, help="exit 1 when the score is below this value (CI gate)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--list-checks", action="store_true")
    p.add_argument("--version", action="version", version=f"secgrade {__version__}")
    return p


def build_report(snap: Snapshot, fix_platform: str | None = None, min_score: int | None = None) -> dict:
    findings = run_checks(snap)
    sc = score(findings)
    return {"snapshot": snap, "findings": findings, "score": sc, "grade": grade(sc, findings), "min_score": min_score,
            "fix_platform": fix_platform, "fix": render_fix(findings, fix_platform) if fix_platform else None}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    if args.list_checks:
        for c in CHECKS.values():
            print(f"{c.id:<26} {c.severity:<8} {c.category:<8} {c.title}")
        return 0
    if args.snapshot:
        if not Path(args.snapshot).is_file():
            print(f"secgrade: snapshot not found: {args.snapshot}", file=sys.stderr)
            return 2
        snap = Snapshot.load(args.snapshot)
    elif args.target:
        try:
            snap = collect(args.target, timeout=args.timeout, tls=not args.no_tls, dns=not args.no_dns)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"secgrade: could not reach {args.target}: {exc}", file=sys.stderr)
            return 2
    else:
        parser.print_usage(sys.stderr)
        print("secgrade: a target URL or --snapshot is required", file=sys.stderr)
        return 2
    if args.save_snapshot:
        Path(args.save_snapshot).write_text(snap.to_json(), encoding="utf-8")
    report = build_report(snap, args.fix, args.min_score)
    if args.format == "text":
        force = bool(os.environ.get("FORCE_COLOR"))
        color = not args.no_color and not args.output and (force or (sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        out = render_text(report, color=color)
    else:
        out = RENDERERS[args.format](report)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"secgrade: grade {report['grade']} ({report['score']}/100) written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    if args.min_score is not None and report["score"] < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
