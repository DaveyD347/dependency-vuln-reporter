"""Report writers: HTML (default), JSON, Markdown, SARIF 2.1.0 and a terminal summary."""

from __future__ import annotations

import json
from collections import Counter

from .. import __version__
from ..model import Finding, ScanResult, Severity
from ..scanner import upgrade_plan
from .html import SEV_ORDER, render_html

__all__ = ["render", "render_html", "render_json", "render_markdown", "render_sarif", "render_text", "FORMATS"]

FORMATS = ("html", "json", "markdown", "sarif")


def _finding_dict(f: Finding) -> dict:
    p, a = f.package, f.advisory
    return {
        "id": a.id,
        "aliases": a.aliases,
        "summary": a.summary,
        "severity": a.severity.name.lower(),
        "cvss_score": a.cvss_score,
        "cvss_vector": a.cvss_vector,
        "cwes": a.cwes,
        "published": a.published,
        "url": a.url,
        "package": {
            "ecosystem": p.ecosystem,
            "name": p.name,
            "version": p.version,
            "purl": p.purl,
            "lockfile": p.source,
            "direct": p.direct,
            "dev": p.dev,
            "paths": [list(x) for x in p.paths],
        },
        "fixed_versions": f.fixed_versions,
        "ignored": f.ignored,
        "ignore_reason": f.ignore_reason,
    }


def render_json(result: ScanResult) -> str:
    counts = result.counts()
    doc = {
        "tool": {"name": "dependency-vuln-reporter", "version": __version__},
        "generated_at": result.generated_at,
        "target": result.root,
        "data_source": result.source,
        "lockfiles": result.lockfiles,
        "summary": {
            "packages": len({p.key for p in result.packages}),
            "vulnerable_packages": len(result.vulnerable_packages),
            "findings": len(result.active_findings),
            "ignored": len(result.findings) - len(result.active_findings),
            "by_severity": {s.name.lower(): counts[s] for s in SEV_ORDER},
        },
        "upgrade_plan": [
            {
                "ecosystem": r["package"].ecosystem,
                "name": r["package"].name,
                "version": r["package"].version,
                "lockfile": r["package"].source,
                "worst_severity": r["worst"].name.lower(),
                "advisories": r["advisories"],
                "fixed_in": r["target"],
                "unfixed_advisories": r["unfixed"],
            }
            for r in upgrade_plan(result)
        ],
        "findings": [_finding_dict(f) for f in result.findings],
        "notes": result.errors,
    }
    return json.dumps(doc, indent=2) + "\n"


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(result: ScanResult, title: str | None = None) -> str:
    active = result.active_findings
    counts = Counter(f.severity for f in active)
    lines = [
        f"# {title or 'Dependency vulnerability report'}",
        "",
        f"Target `{result.root}` · {result.generated_at} · data from {result.source}",
        "",
        "| Critical | High | Moderate | Low | Unrated | Packages scanned | Vulnerable packages |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {counts[Severity.CRITICAL]} | {counts[Severity.HIGH]} | {counts[Severity.MODERATE]} | "
        f"{counts[Severity.LOW]} | {counts[Severity.UNKNOWN]} | {len({p.key for p in result.packages})} | "
        f"{len(result.vulnerable_packages)} |",
        "",
        "**Lockfiles:** " + (", ".join(f"`{lf}`" for lf in result.lockfiles) or "none found"),
        "",
    ]
    plan = upgrade_plan(result)
    if plan:
        lines += [
            "## Fix first",
            "",
            "| Worst | Package | Version | Scope | Advisories | Action | Lockfile |",
            "|---|---|---|---|---:|---|---|",
        ]
        for r in plan:
            p = r["package"]
            if r["target"]:
                action = f"upgrade to `{r['target']}`"
                if r["unfixed"]:
                    action += f" ({len(r['unfixed'])} unfixed)"
            else:
                action = "no fix published"
            scope = "direct" if p.direct else ("transitive" if p.direct is False else "")
            if p.dev:
                scope = (scope + ", dev").lstrip(", ")
            lines.append(
                f"| {r['worst'].label} | {p.ecosystem} `{p.name}` | `{p.version}` | {scope} | "
                f"{len(r['advisories'])} | {action} | `{p.source}` |"
            )
        lines += [
            "",
            "## Findings",
            "",
            "| Severity | CVSS | Package | Advisory | Summary | Fixed in |",
            "|---|---:|---|---|---|---|",
        ]
        for f in active:
            a = f.advisory
            cve = f" ({a.cve})" if a.cve and a.cve != a.id else ""
            cvss = f"{a.cvss_score:.1f}" if a.cvss_score is not None else "–"
            fixed = f"`{f.fixed_versions[0]}`" if f.fixed_versions else "–"
            lines.append(
                f"| {f.severity.label} | {cvss} | `{f.package.name}@{f.package.version}` | "
                f"[{a.id}]({a.url}){cve} | {_md(a.summary)} | {fixed} |"
            )
    else:
        lines += ["No known vulnerabilities were found.", ""]
    ignored = [f for f in result.findings if f.ignored]
    if ignored:
        lines += ["", "## Ignored", ""]
        lines += [f"- `{f.package.name}@{f.package.version}` {f.advisory.id}: {f.ignore_reason}" for f in ignored]
    if result.errors:
        lines += ["", "## Scan notes", ""] + [f"- {_md(w)}" for w in result.errors]
    lines.append("")
    return "\n".join(lines)


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MODERATE: "warning",
    Severity.LOW: "note",
    Severity.UNKNOWN: "warning",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MODERATE: "5.5",
    Severity.LOW: "2.0",
    Severity.UNKNOWN: "5.0",
}


def render_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in result.active_findings:
        a = f.advisory
        if a.id not in rules:
            rules[a.id] = {
                "id": a.id,
                "name": a.id,
                "shortDescription": {"text": a.summary[:1000] or a.id},
                "fullDescription": {"text": (a.details or a.summary)[:4000]},
                "helpUri": a.url,
                "properties": {
                    "tags": ["security", "vulnerability", "dependency", *a.cwes],
                    "security-severity": f"{a.cvss_score:.1f}" if a.cvss_score else _SECURITY_SEVERITY[a.severity],
                },
            }
        fix = f"Upgrade to {f.fixed_versions[0]}." if f.fixed_versions else "No fixed version is published yet."
        results.append(
            {
                "ruleId": a.id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"{f.package.name}@{f.package.version} ({f.package.ecosystem}) is affected by {a.id}"
                    f"{' / ' + a.cve if a.cve and a.cve != a.id else ''}: {a.summary}. {fix}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.package.source},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"packageAdvisory": f"{f.package.purl}|{a.id}"},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dependency-vuln-reporter",
                        "version": __version__,
                        "informationUri": "https://github.com/DaveyD347/dependency-vuln-reporter",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


_ANSI = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MODERATE: "\033[33m",
    Severity.LOW: "\033[32m",
    Severity.UNKNOWN: "\033[90m",
}


def render_text(result: ScanResult, color: bool = False, limit: int = 15) -> str:
    def c(sev: Severity, s: str) -> str:
        return f"{_ANSI[sev]}{s}\033[0m" if color else s

    counts = result.counts()
    out = [
        f"Scanned {len({p.key for p in result.packages})} packages in {len(result.lockfiles)} lockfile(s) "
        f"using {result.source}.",
    ]
    if not result.active_findings:
        out.append("No known vulnerabilities found.")
    else:
        parts = [c(s, f"{counts[s]} {s.label.lower()}") for s in SEV_ORDER if counts[s]]
        out.append(
            f"Found {len(result.active_findings)} vulnerabilities in {len(result.vulnerable_packages)} packages: "
            + ", ".join(parts)
        )
        out.append("")
        plan = upgrade_plan(result)
        width = max(len(f"{r['package'].name}@{r['package'].version}") for r in plan[:limit])
        for r in plan[:limit]:
            p = r["package"]
            name = f"{p.name}@{p.version}".ljust(width)
            action = f"-> {r['target']}" if r["target"] else "no fix yet"
            out.append(f"  {c(r['worst'], r['worst'].label.ljust(8))} {name}  {len(r['advisories']):>3} adv  {action}")
        if len(plan) > limit:
            out.append(f"  … and {len(plan) - limit} more packages (see the report)")
    for w in result.errors:
        out.append(f"note: {w}")
    return "\n".join(out) + "\n"


def render(result: ScanResult, fmt: str, title: str | None = None) -> str:
    if fmt == "html":
        return render_html(result, title)
    if fmt == "json":
        return render_json(result)
    if fmt == "markdown":
        return render_markdown(result, title)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unknown format {fmt}")
