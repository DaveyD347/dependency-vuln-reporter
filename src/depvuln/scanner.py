"""Glue: discover lockfiles, parse them, look the packages up in OSV and build a ScanResult."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Protocol

from .ignore import IgnoreRule, apply_ignores
from .model import GO, Advisory, Finding, Package, ScanResult
from .osv import affects, to_advisory
from .parsers import discover, parse_file
from .parsers.golang import STDLIB
from .versions import sort_versions


class Source(Protocol):
    description: str

    def lookup(self, packages: list[Package]) -> dict[tuple[str, str, str], list[dict]]: ...


def _display(path: Path, root: Path) -> str:
    try:
        base = root if root.is_dir() else root.parent
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


# Which id to show when several databases describe the same vulnerability.
_ID_PRIORITY = ("GHSA-", "GO-", "PYSEC-", "CVE-", "MAL-")


def _id_rank(vuln_id: str) -> int:
    for i, prefix in enumerate(_ID_PRIORITY):
        if vuln_id.startswith(prefix):
            return i
    return len(_ID_PRIORITY)


def group_aliases(records: list[dict]) -> list[list[dict]]:
    """Group records that describe the same vulnerability (GHSA, PYSEC, GO, CVE ids linked through aliases)."""
    parent = list(range(len(records)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, r in enumerate(records):
        for ident in [r["id"], *(r.get("aliases") or [])]:
            if ident in owner:
                parent[find(i)] = find(owner[ident])
            else:
                owner[ident] = i
    groups: dict[int, list[dict]] = {}
    for i, r in enumerate(records):
        groups.setdefault(find(i), []).append(r)
    return list(groups.values())


def merge_advisories(advisories: list[Advisory]) -> Advisory:
    if len(advisories) == 1:
        return advisories[0]
    best = min(advisories, key=lambda a: (a.cvss_score is None, a.severity == 0, _id_rank(a.id), a.id))
    ids = {a.id for a in advisories} | {x for a in advisories for x in a.aliases}
    scored = [a for a in advisories if a.cvss_score is not None]
    src = best if best.cvss_score is not None or not scored else scored[0]
    refs: dict[str, dict] = {}
    for a in advisories:
        for r in a.references:
            refs.setdefault(r["url"], r)
    return Advisory(
        id=best.id,
        summary=best.summary if best.summary != best.id else next((a.summary for a in advisories), best.summary),
        details=best.details or next((a.details for a in advisories if a.details), ""),
        aliases=sorted(ids - {best.id}, key=lambda x: (_id_rank(x), x)),
        severity=max(a.severity for a in advisories),
        cvss_score=src.cvss_score,
        cvss_vector=src.cvss_vector or next((a.cvss_vector for a in advisories if a.cvss_vector), None),
        published=min((a.published for a in advisories if a.published), default=None),
        modified=max((a.modified for a in advisories if a.modified), default=None),
        references=list(refs.values()),
        cwes=sorted({c for a in advisories for c in a.cwes}),
        raw=best.raw,
    )


def collect_packages(
    targets: list[Path],
    exclude: list[str] | None = None,
    include_dev: bool = True,
    go_stdlib: bool = True,
) -> tuple[list[str], list[Package], list[str]]:
    lockfiles: list[str] = []
    packages: list[Package] = []
    warnings: list[str] = []
    for target in targets:
        if not target.exists():
            warnings.append(f"{target}: not found")
            continue
        for lf in discover(target, exclude):
            display = _display(lf, target)
            try:
                parsed = parse_file(lf, display)
            except Exception as exc:  # a broken lockfile should not stop the whole scan
                warnings.append(f"{display}: could not parse ({type(exc).__name__}: {exc})")
                continue
            lockfiles.append(display)
            warnings.extend(parsed.warnings)
            for p in parsed.packages:
                if not include_dev and p.dev:
                    continue
                if not go_stdlib and p.name == STDLIB:
                    continue
                packages.append(p)
    return lockfiles, packages, warnings


def scan(
    targets: list[Path],
    source: Source,
    *,
    exclude: list[str] | None = None,
    include_dev: bool = True,
    go_stdlib: bool = True,
    ignore_rules: list[IgnoreRule] | None = None,
    now: dt.datetime | None = None,
) -> ScanResult:
    lockfiles, packages, warnings = collect_packages(targets, exclude, include_dev, go_stdlib)
    records = source.lookup(packages) if packages else {}

    findings: list[Finding] = []
    merged_cache: dict[tuple[str, ...], Advisory] = {}
    for pkg in packages:
        live = [r for r in records.get(pkg.key, []) if not r.get("withdrawn")]
        for group in group_aliases(live):
            fixes: list[str] = []
            for record in group:
                fixes.extend(affects(record, pkg)[1])
            if pkg.ecosystem == GO:
                fixes = [v if v.startswith("v") else f"v{v}" for v in fixes]  # match go.mod spelling
            cache_key = tuple(sorted(r["id"] for r in group))
            if cache_key not in merged_cache:
                merged_cache[cache_key] = merge_advisories([to_advisory(r) for r in group])
            findings.append(
                Finding(
                    package=pkg,
                    advisory=merged_cache[cache_key],
                    fixed_versions=sort_versions(pkg.ecosystem, list(dict.fromkeys(fixes))),
                )
            )
    apply_ignores(findings, ignore_rules or [], (now or dt.datetime.now(dt.UTC)).date())

    findings.sort(
        key=lambda f: (-f.severity, -(f.advisory.cvss_score or 0), f.package.ecosystem, f.package.name, f.advisory.id)
    )
    root = targets[0].as_posix() if len(targets) == 1 else ", ".join(t.as_posix() for t in targets)
    return ScanResult(
        root=root,
        lockfiles=lockfiles,
        packages=packages,
        findings=findings,
        source=source.description,
        generated_at=(now or dt.datetime.now(dt.UTC)).strftime("%Y-%m-%d %H:%M UTC"),
        errors=warnings,
    )


def upgrade_plan(result: ScanResult) -> list[dict]:
    """One row per vulnerable package: the smallest version that fixes every active advisory, when one exists."""
    from .versions import compare

    plan: dict[tuple, dict] = {}
    for f in result.active_findings:
        k = (f.package.ecosystem, f.package.name, f.package.version, f.package.source)
        row = plan.setdefault(
            k,
            {
                "package": f.package,
                "advisories": [],
                "worst": f.severity,
                "target": None,
                "unfixed": [],
            },
        )
        row["advisories"].append(f.advisory.id)
        row["worst"] = max(row["worst"], f.severity)
        if not f.fixed_versions:
            row["unfixed"].append(f.advisory.id)
            continue
        lowest_fix = f.fixed_versions[0]
        if row["target"] is None or compare(f.package.ecosystem, lowest_fix, row["target"]) > 0:
            row["target"] = lowest_fix
    rows = list(plan.values())
    rows.sort(key=lambda r: (-r["worst"], -len(r["advisories"]), r["package"].name))
    return rows
