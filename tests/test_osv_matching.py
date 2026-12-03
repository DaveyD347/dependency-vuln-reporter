from conftest import record
from depvuln.model import Advisory, Package, Severity
from depvuln.osv import affects, to_advisory
from depvuln.scanner import group_aliases, merge_advisories


def pkg(name="lib", version="1.0.0", eco="npm"):
    return Package(ecosystem=eco, name=name, version=version, source="lock")


def test_introduced_and_fixed():
    r = record("X-1", "npm", "lib", [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}])
    assert affects(r, pkg(version="1.1.9")) == (True, ["1.2.0"])
    assert affects(r, pkg(version="1.0.0"))[0]
    assert not affects(r, pkg(version="1.2.0"))[0]
    assert not affects(r, pkg(version="0.9.0"))[0]


def test_introduced_zero_and_last_affected():
    r = record("X-2", "npm", "lib", [{"introduced": "0"}, {"last_affected": "2.3.4"}])
    assert affects(r, pkg(version="0.0.1")) == (True, [])
    assert affects(r, pkg(version="2.3.4"))[0]
    assert not affects(r, pkg(version="2.3.5"))[0]


def test_limit_event():
    r = record("X-3", "npm", "lib", [{"introduced": "0"}, {"limit": "3.0.0"}])
    assert affects(r, pkg(version="2.9.9"))[0]
    assert not affects(r, pkg(version="3.0.0"))[0]


def test_multiple_intervals_in_one_range_are_sorted():
    events = [{"fixed": "2.4.1"}, {"introduced": "2.0.0"}, {"fixed": "1.9.3"}, {"introduced": "0"}]
    r = record("X-4", "npm", "lib", events)
    assert affects(r, pkg(version="1.5.0")) == (True, ["1.9.3"])
    assert not affects(r, pkg(version="1.9.5"))[0]
    assert affects(r, pkg(version="2.2.0")) == (True, ["2.4.1"])
    assert not affects(r, pkg(version="2.4.1"))[0]


def test_explicit_versions_list_and_git_ranges_ignored():
    r = record("X-5", "npm", "lib", [{"introduced": "0"}, {"fixed": "abc123"}], range_type="GIT", versions=["0.3.0"])
    assert affects(r, pkg(version="0.3.0"))[0]
    assert not affects(r, pkg(version="0.4.0"))[0]


def test_listed_version_outside_range_still_gets_fix_candidates():
    r = record("X-6", "PyPI", "pillow", [{"introduced": "9.2.0"}, {"fixed": "9.3.0"}], versions=["8.1.0", "9.2.0"])
    assert affects(r, pkg("pillow", "8.1.0", "PyPI")) == (True, ["9.3.0"])


def test_withdrawn_records_never_match():
    r = record("X-7", "npm", "lib", [{"introduced": "0"}], withdrawn="2024-01-01T00:00:00Z")
    assert affects(r, pkg()) == (False, [])


def test_package_identity():
    r = record("X-8", "PyPI", "PyYAML", [{"introduced": "0"}, {"fixed": "5.4"}])
    assert affects(r, pkg("pyyaml", "5.3.1", "PyPI"))[0]
    assert affects(r, pkg("py_yaml", "5.3.1", "PyPI"))[0] is False  # different normalised name
    assert affects(r, pkg("PyYAML", "5.3.1", "npm"))[0] is False  # wrong ecosystem
    npm = record("X-9", "npm", "Lodash", [{"introduced": "0"}])
    assert affects(npm, pkg("lodash"))[0] is False  # npm names are case-sensitive


def test_go_versions_compare_without_v_prefix():
    r = record("GO-1", "Go", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.7.0"}])
    p = pkg("golang.org/x/net", "v0.0.0-20210226172049-e18ecbb05110", "Go")
    assert affects(r, p) == (True, ["0.7.0"])
    assert not affects(r, pkg("golang.org/x/net", "v0.7.0", "Go"))[0]


def test_unparseable_installed_version_is_not_matched():
    r = record("X-10", "npm", "lib", [{"introduced": "0"}])
    assert affects(r, pkg(version="github:user/repo"))[0] is False


def test_to_advisory_prefers_cvss_v3_score():
    r = record(
        "GHSA-a",
        "npm",
        "lib",
        [{"introduced": "0"}],
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        database_specific={"severity": "MODERATE", "cwe_ids": ["CWE-79"]},
        aliases=["CVE-2020-1"],
    )
    adv = to_advisory(r)
    assert adv.cvss_score == 9.8 and adv.severity is Severity.CRITICAL
    assert adv.cve == "CVE-2020-1" and adv.cwes == ["CWE-79"]
    assert adv.url == "https://osv.dev/vulnerability/GHSA-a"


def test_to_advisory_falls_back_to_database_label_for_cvss4():
    r = record(
        "GHSA-b",
        "npm",
        "lib",
        [{"introduced": "0"}],
        severity=[{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}],
        database_specific={"severity": "HIGH"},
    )
    adv = to_advisory(r)
    assert adv.severity is Severity.HIGH and adv.cvss_score is None
    assert adv.cvss_vector.startswith("CVSS:4.0")


def test_to_advisory_malicious_package_and_summary_fallback():
    r = record("MAL-2024-1", "npm", "evil", [{"introduced": "0"}], summary="")
    r["details"] = "This package steals tokens.\nMore text."
    adv = to_advisory(r)
    assert adv.severity is Severity.CRITICAL
    assert adv.summary == "This package steals tokens."


def test_alias_grouping_and_merge():
    recs = [
        {"id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-x"]},
        {"id": "GHSA-x", "aliases": ["CVE-1"]},
        {"id": "GHSA-y", "aliases": ["CVE-2"]},
        {"id": "BIT-1", "aliases": ["CVE-2"]},
        {"id": "GHSA-z"},
    ]
    groups = sorted(sorted(r["id"] for r in g) for g in group_aliases(recs))
    assert groups == [["BIT-1", "GHSA-y"], ["GHSA-x", "PYSEC-1"], ["GHSA-z"]]

    a = Advisory(id="PYSEC-1", summary="PYSEC-1", aliases=["CVE-1"], references=[{"url": "https://a"}])
    b = Advisory(
        id="GHSA-x",
        summary="Real title",
        aliases=["CVE-1"],
        severity=Severity.HIGH,
        cvss_score=7.5,
        references=[{"url": "https://a"}, {"url": "https://b"}],
        cwes=["CWE-20"],
    )
    m = merge_advisories([a, b])
    assert m.id == "GHSA-x" and m.summary == "Real title" and m.severity is Severity.HIGH
    assert m.aliases == ["PYSEC-1", "CVE-1"]
    assert [r["url"] for r in m.references] == ["https://a", "https://b"]
