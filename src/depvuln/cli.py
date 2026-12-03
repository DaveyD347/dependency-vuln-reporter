"""Command line interface: `depvuln scan`, `depvuln list` and `depvuln db download`."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .ignore import load_ignore_file
from .model import ECOSYSTEMS, Severity
from .osv import API_URL, OfflineDatabase, OsvApi, OsvError, download_database
from .report import render, render_text
from .scanner import collect_packages, scan

DEFAULT_IGNORE = ".depvuln-ignore.toml"
FAIL_LEVELS = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MODERATE,
    "low": Severity.LOW,
    "any": Severity.UNKNOWN,
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="depvuln",
        description="Scan npm, Python and Go lockfiles for known vulnerabilities (OSV.dev) and write a report.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan lockfiles and write reports")
    s.add_argument("paths", nargs="*", type=Path, default=[Path(".")], help="files or directories (default: .)")
    s.add_argument("--html", type=Path, metavar="FILE", help="write the HTML report here")
    s.add_argument("--json", type=Path, metavar="FILE", help="write a JSON report")
    s.add_argument("--markdown", "--md", type=Path, metavar="FILE", help="write a Markdown report")
    s.add_argument("--sarif", type=Path, metavar="FILE", help="write SARIF 2.1.0 (GitHub code scanning)")
    s.add_argument("--title", help="report title")
    s.add_argument("--offline", type=Path, metavar="DIR", help="match against OSV exports in DIR, not the API")
    s.add_argument("--api-url", default=os.environ.get("DEPVULN_OSV_API", API_URL), help=argparse.SUPPRESS)
    s.add_argument("--cache-dir", type=Path, metavar="DIR", help="cache fetched OSV records here")
    s.add_argument("--no-dev", action="store_true", help="skip development-only dependencies")
    s.add_argument("--no-go-stdlib", action="store_true", help="do not check the Go standard library version")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths")
    s.add_argument("--ignore-file", type=Path, metavar="FILE", help=f"ignore rules (default: ./{DEFAULT_IGNORE})")
    s.add_argument(
        "--fail-on",
        choices=[*FAIL_LEVELS, "none"],
        default="none",
        help="exit 1 when a finding at or above this severity remains (default: none)",
    )
    s.add_argument("--no-color", action="store_true", help="plain terminal output")
    s.add_argument("-q", "--quiet", action="store_true", help="only print errors")

    ls = sub.add_parser("list", help="print the packages found in lockfiles (no lookups)")
    ls.add_argument("paths", nargs="*", type=Path, default=[Path(".")])
    ls.add_argument("--exclude", action="append", default=[], metavar="GLOB")

    db = sub.add_parser("db", help="manage offline OSV data")
    dbsub = db.add_subparsers(dest="db_command", required=True)
    dl = dbsub.add_parser("download", help="download OSV exports for offline scans")
    dl.add_argument("directory", type=Path)
    dl.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS, help="limit to one ecosystem (repeatable)")
    return p


def _cmd_scan(args: argparse.Namespace) -> int:
    rules = []
    ignore_path = args.ignore_file or (Path(DEFAULT_IGNORE) if Path(DEFAULT_IGNORE).is_file() else None)
    if ignore_path:
        try:
            rules = load_ignore_file(ignore_path)
        except (OSError, ValueError) as exc:
            print(f"depvuln: cannot read ignore file: {exc}", file=sys.stderr)
            return 2

    source = OfflineDatabase(args.offline) if args.offline else OsvApi(args.api_url, cache_dir=args.cache_dir)
    result = scan(
        args.paths,
        source,
        exclude=args.exclude,
        include_dev=not args.no_dev,
        go_stdlib=not args.no_go_stdlib,
        ignore_rules=rules,
    )

    outputs = {"html": args.html, "json": args.json, "markdown": args.markdown, "sarif": args.sarif}
    if not any(outputs.values()):
        outputs["html"] = Path("depvuln-report.html")
    for fmt, path in outputs.items():
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render(result, fmt, args.title), encoding="utf-8")

    if not args.quiet:
        color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render_text(result, color=color))
        for fmt, path in outputs.items():
            if path:
                print(f"{fmt} report: {path}")
    if not result.lockfiles:
        print("depvuln: no supported lockfiles found", file=sys.stderr)

    if args.fail_on != "none":
        threshold = FAIL_LEVELS[args.fail_on]
        if any(f.severity >= threshold for f in result.active_findings):
            return 1
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    lockfiles, packages, warnings = collect_packages(args.paths, args.exclude)
    for p in sorted(packages, key=lambda p: (p.source, p.ecosystem, p.name.lower(), p.version)):
        flags = ",".join(x for x in ("direct" if p.direct else "", "dev" if p.dev else "") if x)
        print(f"{p.source}\t{p.ecosystem}\t{p.name}\t{p.version}\t{flags}")
    for w in warnings:
        print(f"note: {w}", file=sys.stderr)
    return 0 if lockfiles else 2


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "list":
            return _cmd_list(args)
        if args.command == "db":
            written = download_database(
                args.directory, args.ecosystem or ECOSYSTEMS, progress=lambda m: print(m, file=sys.stderr)
            )
            for w in written:
                print(f"saved {w} ({w.stat().st_size / 1_000_000:.1f} MB)")
            return 0
    except OsvError as exc:
        print(f"depvuln: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 2
