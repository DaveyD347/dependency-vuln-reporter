"""Self-contained HTML report: one file, no external requests, works offline and under a strict CSP."""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from importlib import resources
from urllib.parse import urlsplit

from .. import __version__
from ..model import Finding, ScanResult, Severity
from ..scanner import upgrade_plan

SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MODERATE, Severity.LOW, Severity.UNKNOWN]
ECO_LABEL = {"npm": "npm", "PyPI": "PyPI", "Go": "Go"}


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _asset(name: str) -> str:
    return resources.files("depvuln.report").joinpath(name).read_text(encoding="utf-8")


def _sev_badge(sev: Severity) -> str:
    return f'<span class="sev sev-{sev.name.lower()}">{e(sev.label)}</span>'


def _ref_links(finding: Finding) -> str:
    adv = finding.advisory
    links = [f'<a href="{e(adv.url)}" rel="noopener noreferrer" target="_blank">OSV</a>']
    seen = {adv.url}
    preferred = sorted(
        adv.references,
        key=lambda r: ({"ADVISORY": 0, "FIX": 1, "PACKAGE": 3, "WEB": 2}.get(r.get("type", ""), 4), r["url"]),
    )
    for ref in preferred:
        url = ref["url"]
        if url in seen or not url.startswith(("https://", "http://")):
            continue
        seen.add(url)
        host = urlsplit(url).hostname or "link"
        label = host.removeprefix("www.")
        links.append(f'<a href="{e(url)}" rel="noopener noreferrer" target="_blank">{e(label)}</a>')
        if len(links) >= 6:
            break
    return " · ".join(links)


def _details_text(text: str, limit: int = 1200) -> str:
    text = text.strip()
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + " …"
    paras = [p.strip() for p in text.split("\n\n") if p.strip()]
    return "".join(f"<p>{e(p)}</p>" for p in paras)


def _finding_row(f: Finding) -> str:
    adv = f.advisory
    pkg = f.package
    ids = [adv.id] + [a for a in adv.aliases if a.startswith(("CVE-", "GHSA-", "GO-", "PYSEC-"))][:3]
    fix = (
        f'<span class="fix">{e(f.fixed_versions[0])}</span>'
        if f.fixed_versions
        else '<span class="nofix">no fix yet</span>'
    )
    cvss = f"{adv.cvss_score:.1f}" if adv.cvss_score is not None else "–"
    paths = ""
    if pkg.paths:
        items = "".join(f"<li><code>{e(' → '.join(p))}</code></li>" for p in pkg.paths)
        paths = f"<h4>Introduced through</h4><ul class='paths'>{items}</ul>"
    vector = f"<p class='muted'>CVSS vector: <code>{e(adv.cvss_vector)}</code></p>" if adv.cvss_vector else ""
    cwes = f"<p class='muted'>Weakness: {e(', '.join(adv.cwes))}</p>" if adv.cwes else ""
    ignored = f"<p class='ignored-note'>Ignored: {e(f.ignore_reason)}</p>" if f.ignored and f.ignore_reason else ""
    all_fixes = ", ".join(f.fixed_versions) if f.fixed_versions else "none published"
    search = " ".join([pkg.name, pkg.version, adv.id, *adv.aliases, adv.summary]).lower()
    attrs = {
        "data-sev": f.severity.name.lower(),
        "data-eco": pkg.ecosystem,
        "data-dev": "1" if pkg.dev else "0",
        "data-ignored": "1" if f.ignored else "0",
        "data-search": search,
    }
    attr_s = " ".join(f'{k}="{e(v)}"' for k, v in attrs.items())
    scope = []
    if pkg.direct is True:
        scope.append('<span class="tag">direct</span>')
    elif pkg.direct is False:
        scope.append('<span class="tag tag-muted">transitive</span>')
    if pkg.dev:
        scope.append('<span class="tag tag-muted">dev</span>')
    if f.ignored:
        scope.append('<span class="tag tag-ignored">ignored</span>')
    eco_label = ECO_LABEL.get(pkg.ecosystem, pkg.ecosystem)
    return f"""
<details class="finding" {attr_s}>
  <summary>
    {_sev_badge(f.severity)}
    <span class="cvss" title="CVSS base score">{cvss}</span>
    <span class="pkg"><span class="eco eco-{e(pkg.ecosystem.lower())}">{e(eco_label)}</span>
      <strong>{e(pkg.name)}</strong> <code>{e(pkg.version)}</code> {"".join(scope)}</span>
    <span class="title">{e(adv.summary)}</span>
    <span class="ids">{" ".join(f"<code>{e(i)}</code>" for i in ids)}</span>
    <span class="fixcol">{fix}</span>
  </summary>
  <div class="body">
    {ignored}
    {_details_text(adv.details or adv.summary)}
    <p><strong>Fixed in:</strong> {e(all_fixes)} &nbsp; <strong>Lockfile:</strong> <code>{e(pkg.source)}</code>
    {f"&nbsp; <strong>Published:</strong> {e(adv.published[:10])}" if adv.published else ""}</p>
    {vector}{cwes}{paths}
    <p class="links">{_ref_links(f)}</p>
  </div>
</details>"""


def _bar(counts: Counter, total: int) -> str:
    if not total:
        return '<div class="bar"><span class="seg seg-none" style="flex:1">No known vulnerabilities</span></div>'
    segs = []
    for sev in SEV_ORDER:
        n = counts.get(sev, 0)
        if n:
            segs.append(
                f'<span class="seg seg-{sev.name.lower()}" style="flex:{n}" title="{e(sev.label)}: {n}">{n}</span>'
            )
    return f'<div class="bar" role="img" aria-label="Findings by severity">{"".join(segs)}</div>'


def render_html(result: ScanResult, title: str | None = None) -> str:
    active = result.active_findings
    counts = Counter(f.severity for f in active)
    eco_pkgs = Counter(p.ecosystem for p in {(p.ecosystem, p.name, p.version): p for p in result.packages}.values())
    eco_vuln = Counter(p.ecosystem for p in result.vulnerable_packages)
    plan = upgrade_plan(result)
    fixable = sum(1 for r in plan if r["target"] and not r["unfixed"])
    title = title or "Dependency vulnerability report"

    cards = "".join(
        f'<div class="card card-{s.name.lower()}"><div class="num">{counts.get(s, 0)}</div>'
        f'<div class="lbl">{e(s.label)}</div></div>'
        for s in SEV_ORDER
    )

    eco_rows = "".join(
        f"<tr><td><span class='eco eco-{e(eco.lower())}'>{e(eco)}</span></td><td>{eco_pkgs[eco]}</td>"
        f"<td>{eco_vuln.get(eco, 0)}</td></tr>"
        for eco in sorted(eco_pkgs)
    )

    plan_rows = []
    for r in plan:
        p = r["package"]
        if r["target"] and not r["unfixed"]:
            action = f"Upgrade to <strong>{e(r['target'])}</strong>"
        elif r["target"]:
            action = f"Upgrade to <strong>{e(r['target'])}</strong>; {len(r['unfixed'])} advisory(ies) have no fix yet"
        else:
            action = '<span class="nofix">No fixed version published: consider replacing</span>'
        direct = "direct" if p.direct else ("transitive" if p.direct is False else "")
        plan_rows.append(
            f"<tr><td>{_sev_badge(r['worst'])}</td><td><span class='eco eco-{e(p.ecosystem.lower())}'>"
            f"{e(p.ecosystem)}</span> <strong>{e(p.name)}</strong> <code>{e(p.version)}</code></td>"
            f"<td>{e(direct)}</td><td>{len(r['advisories'])}</td><td>{action}</td>"
            f"<td><code>{e(p.source)}</code></td></tr>"
        )
    plan_html = (
        "<table class='plan'><thead><tr><th>Worst</th><th>Package</th><th>Scope</th><th>Advisories</th>"
        f"<th>Recommended action</th><th>Lockfile</th></tr></thead><tbody>{''.join(plan_rows)}</tbody></table>"
        if plan_rows
        else "<p class='ok'>Nothing to upgrade. No known vulnerabilities were found.</p>"
    )

    # Findings grouped by lockfile so large monorepos stay readable.
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        by_file[f.package.source].append(f)
    groups = []
    for source in sorted(by_file):
        rows = "".join(_finding_row(f) for f in by_file[source])
        groups.append(
            f"<section class='group' data-group><h3><code>{e(source)}</code> "
            f"<span class='muted count' data-count>{len(by_file[source])}</span></h3>{rows}</section>"
        )
    findings_html = "".join(groups) or "<p class='ok'>No known vulnerabilities in the scanned dependencies.</p>"

    warnings = ""
    if result.errors:
        items = "".join(f"<li>{e(w)}</li>" for w in result.errors)
        warnings = f"<section><h2>Scan notes</h2><ul class='warnings'>{items}</ul></section>"

    lockfiles = "".join(f"<li><code>{e(lf)}</code></li>" for lf in result.lockfiles) or "<li>none found</li>"
    ignored_n = len(result.findings) - len(active)
    eco_buttons = "".join(
        f'<label><input type="checkbox" data-filter-eco value="{e(eco)}" checked> {e(eco)}</label>'
        for eco in sorted({f.package.ecosystem for f in result.findings})
    )
    sev_buttons = "".join(
        f'<label class="chip chip-{s.name.lower()}"><input type="checkbox" data-filter-sev '
        f'value="{s.name.lower()}" checked> {e(s.label)}</label>'
        for s in SEV_ORDER
        if any(f.severity == s for f in result.findings)
    )
    meta = {
        "tool": "dependency-vuln-reporter",
        "version": __version__,
        "generated": result.generated_at,
        "findings": len(active),
    }

    meta_json = json.dumps(meta).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="dependency-vuln-reporter {e(__version__)}">
<title>{e(title)}</title>
<style>{_asset("report.css")}</style>
</head>
<body>
<header>
  <div class="wrap">
    <h1>{e(title)}</h1>
    <p class="sub">Target <code>{e(result.root)}</code> · {e(result.generated_at)} · data from {e(result.source)}</p>
  </div>
</header>
<main class="wrap">
  <section class="summary">
    <div class="cards">{cards}</div>
    {_bar(counts, len(active))}
    <div class="facts">
      <div><span class="big">{len({p.key for p in result.packages})}</span> packages scanned</div>
      <div><span class="big">{len(result.vulnerable_packages)}</span> vulnerable packages</div>
      <div><span class="big">{fixable}</span> fixable by upgrading</div>
      <div><span class="big">{len(result.lockfiles)}</span> lockfiles</div>
      {f'<div><span class="big">{ignored_n}</span> ignored</div>' if ignored_n else ""}
    </div>
  </section>

  <div class="two">
    <section>
      <h2>Ecosystems</h2>
      <table class="eco-table"><thead><tr><th>Ecosystem</th><th>Packages</th><th>Vulnerable</th></tr></thead>
      <tbody>{eco_rows}</tbody></table>
    </section>
    <section>
      <h2>Lockfiles</h2>
      <ul class="lockfiles">{lockfiles}</ul>
    </section>
  </div>

  <section>
    <h2>Fix first</h2>
    <p class="muted">One row per vulnerable package. The target is the lowest version that fixes every advisory
    listed for it, so check its changelog before a major-version jump.</p>
    <div class="scroll">{plan_html}</div>
  </section>

  <section>
    <h2>Findings</h2>
    <div class="filters" role="group" aria-label="Filters">
      <input type="search" id="q" placeholder="Filter by package, CVE, GHSA…" aria-label="Filter findings">
      <div class="chips">{sev_buttons}</div>
      <div class="chips">{eco_buttons}
        <label><input type="checkbox" id="show-dev" checked> dev deps</label>
        {'<label><input type="checkbox" id="show-ignored"> ignored</label>' if ignored_n else ""}
      </div>
      <button type="button" id="toggle-all">Expand all</button>
    </div>
    <p class="muted" id="shown"></p>
    {findings_html}
  </section>
  {warnings}
</main>
<footer class="wrap muted">Generated by dependency-vuln-reporter {e(__version__)}. Advisory data © their
respective sources via <a href="https://osv.dev" rel="noopener noreferrer">OSV.dev</a> (CC-BY 4.0).</footer>
<script type="application/json" id="meta">{meta_json}</script>
<script>{_asset("report.js")}</script>
</body>
</html>
"""
