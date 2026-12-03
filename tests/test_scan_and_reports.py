import datetime as dt
import json
import re
from html.parser import HTMLParser

import pytest

from conftest import record, write
from depvuln.ignore import IgnoreRule, apply_ignores, load_ignore_file
from depvuln.model import Severity
from depvuln.osv import OfflineDatabase
from depvuln.report import render, render_json, render_markdown, render_sarif, render_text
from depvuln.scanner import scan, upgrade_plan

NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.UTC)


@pytest.fixture(scope="module")
def result():
    from conftest import DEMO, OSV_FIXTURES

    return scan([DEMO], OfflineDatabase(OSV_FIXTURES), now=NOW)


class StaticSource:
    description = "test data"

    def __init__(self, records):
        self.records = records

    def lookup(self, packages):
        from depvuln.osv import affects

        out = {}
        for p in packages:
            hits = [r for r in self.records if affects(r, p)[0]]
            if hits:
                out[p.key] = hits
        return out


def test_demo_scan_finds_known_advisories(result):
    assert result.lockfiles == ["api/requirements.txt", "web/package-lock.json", "worker/go.mod"]
    ids = {(f.package.name, f.advisory.id) for f in result.findings}
    assert ("lodash", "GHSA-35jh-r3h4-6jhm") in ids
    assert ("minimist", "GHSA-xvch-5gv4-984h") in ids
    assert ("github.com/dgrijalva/jwt-go", "GHSA-w73w-5m7g-f7qc") in ids
    # PYSEC and GHSA records for the same PyYAML CVE are merged into one finding.
    pyyaml = [f for f in result.findings if f.package.name == "pyyaml"]
    assert len(pyyaml) == 1 and "PYSEC-2021-142" in pyyaml[0].advisory.aliases
    assert pyyaml[0].severity is Severity.CRITICAL and pyyaml[0].fixed_versions[0] == "5.4"
    # Go fixes are written the way go.mod spells versions.
    gin = [f for f in result.findings if f.package.name == "github.com/gin-gonic/gin"]
    assert gin and all(v.startswith("v") for f in gin for v in f.fixed_versions)
    # Ordered worst first.
    sevs = [f.severity for f in result.findings]
    assert sevs == sorted(sevs, reverse=True)


def test_upgrade_plan(result):
    plan = {r["package"].name: r for r in upgrade_plan(result)}
    assert plan["lodash"]["target"] is not None
    assert plan["minimist"]["target"] == "1.2.6"
    jwt = plan["github.com/dgrijalva/jwt-go"]
    assert jwt["target"] is None and jwt["unfixed"]


def test_plan_target_is_highest_minimum_fix(demo_dir):
    events = [{"introduced": "0"}, {"fixed": "4.17.19"}]
    recs = [
        record("A", "npm", "lodash", events, database_specific={"severity": "LOW"}),
        record(
            "B", "npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}], database_specific={"severity": "HIGH"}
        ),
        record("C", "npm", "lodash", [{"introduced": "0"}]),
    ]
    res = scan([demo_dir / "web" / "package-lock.json"], StaticSource(recs), now=NOW)
    (row,) = upgrade_plan(res)
    assert row["target"] == "4.17.21" and row["unfixed"] == ["C"] and row["worst"] is Severity.HIGH
    assert res.root.endswith("package-lock.json") and res.lockfiles == ["package-lock.json"]


def test_dev_and_stdlib_filters(demo_dir):
    res = scan([demo_dir], StaticSource([]), include_dev=False, go_stdlib=False, now=NOW)
    names = {p.name for p in res.packages}
    assert "minimist" not in names and "stdlib" not in names and "lodash" in names


def test_broken_lockfile_is_reported_not_fatal(tmp_path):
    write(tmp_path / "package-lock.json", "{not json")
    write(tmp_path / "go.mod", "module x\n\nrequire github.com/a/a v1.0.0\n")
    res = scan([tmp_path, tmp_path / "nope"], StaticSource([]), now=NOW)
    assert res.lockfiles == ["go.mod"]
    assert any("package-lock.json: could not parse" in e for e in res.errors)
    assert any("not found" in e for e in res.errors)


def test_ignore_rules(tmp_path, result):
    path = write(
        tmp_path / ".depvuln-ignore.toml",
        """
[[ignore]]
id = "CVE-2021-23337"
package = "lodash"
reason = "template() never sees user input"

[[ignore]]
id = "GHSA-xvch-5gv4-984h"
reason = "expired"
expires = 2026-01-01
""",
    )
    rules = load_ignore_file(path)
    assert rules[1].expires == dt.date(2026, 1, 1)
    findings = [f for f in result.findings]
    for f in findings:
        f.ignored, f.ignore_reason = False, None
    apply_ignores(findings, rules, today=dt.date(2026, 12, 1))
    by_id = {f.advisory.id: f for f in findings}
    assert by_id["GHSA-35jh-r3h4-6jhm"].ignored
    assert by_id["GHSA-35jh-r3h4-6jhm"].ignore_reason == "template() never sees user input"
    assert not by_id["GHSA-xvch-5gv4-984h"].ignored  # expired rule
    assert IgnoreRule("X", "r", package="other").matches(by_id["GHSA-35jh-r3h4-6jhm"], dt.date.today()) is False
    for f in findings:
        f.ignored, f.ignore_reason = False, None


def test_ignore_file_requires_id(tmp_path):
    with pytest.raises(ValueError):
        load_ignore_file(write(tmp_path / "i.toml", '[[ignore]]\nreason = "x"\n'))


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self.scripts += 1
            if a.get("src"):
                self.external.append(a["src"])
        if tag in ("link", "img", "iframe") and (a.get("href") or a.get("src")):
            self.external.append(a.get("href") or a.get("src"))


def test_html_is_self_contained_and_escaped(demo_dir):
    evil = record(
        "GHSA-evil",
        "npm",
        "lodash",
        [{"introduced": "0"}],
        summary='<script>alert("x")</script>',
        details="<img src=x onerror=alert(1)>",
        references=[{"type": "WEB", "url": "javascript:alert(1)"}, {"type": "WEB", "url": "https://ok.example/a"}],
    )
    res = scan([demo_dir / "web"], StaticSource([evil]), now=NOW)
    html = render(res, "html", title="T & <b>")
    c = _Collector()
    c.feed(html)
    assert c.external == []
    assert c.scripts == 2  # metadata JSON + inline filter script
    assert "<script>alert" not in html and "&lt;script&gt;alert" in html
    assert "<img src=x" not in html
    assert "javascript:alert" not in html
    assert 'href="https://ok.example/a"' in html
    assert "<title>T &amp; &lt;b&gt;</title>" in html


def test_html_empty_result(tmp_path):
    write(tmp_path / "go.mod", "module x\n")
    html = render(scan([tmp_path], StaticSource([]), now=NOW), "html")
    assert "No known vulnerabilities" in html


def test_json_report(result):
    doc = json.loads(render_json(result))
    assert doc["summary"]["findings"] == len(result.findings)
    assert set(doc["summary"]["by_severity"]) == {"critical", "high", "moderate", "low", "unknown"}
    f = next(x for x in doc["findings"] if x["id"] == "GHSA-35jh-r3h4-6jhm")
    assert f["package"]["purl"] == "pkg:npm/lodash@4.17.15" and f["package"]["direct"] is True
    assert doc["upgrade_plan"][0]["worst_severity"] in ("critical", "high")


def test_sarif_report(result):
    doc = json.loads(render_sarif(result))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    lodash = next(r for r in run["results"] if r["ruleId"] == "GHSA-35jh-r3h4-6jhm")
    assert lodash["level"] == "error"
    assert lodash["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "web/package-lock.json"
    for rule in run["tool"]["driver"]["rules"]:
        assert re.fullmatch(r"\d+\.\d", rule["properties"]["security-severity"])


def test_markdown_and_text(result):
    md = render_markdown(result, "Demo")
    assert md.startswith("# Demo")
    assert "## Fix first" in md and "[GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm)" in md
    text = render_text(result)
    assert "vulnerabilities in" in text and "\033[" not in text
    assert "\033[" in render_text(result, color=True)
