import io
import json
import zipfile

import pytest

from conftest import record
from depvuln.model import Package
from depvuln.osv import OfflineDatabase, OsvApi, OsvError, download_database


def P(name, version, eco="npm"):
    return Package(ecosystem=eco, name=name, version=version, source="lock")


class FakeApi:
    """Stands in for api.osv.dev: answers querybatch from a list of records, with optional paging."""

    def __init__(self, records, page_size=None):
        self.records = {r["id"]: r for r in records}
        self.page_size = page_size
        self.calls = []

    def __call__(self, method, url, body):
        self.calls.append((method, url, body))
        if url.endswith("/v1/querybatch"):
            from depvuln.osv import affects

            results = []
            for q in body["queries"]:
                pkg = Package(q["package"]["ecosystem"], q["package"]["name"], q["version"], "x")
                hits = sorted(i for i, r in self.records.items() if affects(r, pkg)[0])
                start = int(q.get("page_token", 0))
                if self.page_size:
                    page = hits[start : start + self.page_size]
                    res = {"vulns": [{"id": i} for i in page]}
                    if start + self.page_size < len(hits):
                        res["next_page_token"] = str(start + self.page_size)
                else:
                    res = {"vulns": [{"id": i} for i in hits]} if hits else {}
                results.append(res)
            return {"results": results}
        vid = url.rsplit("/", 1)[-1]
        return self.records[vid]


def test_api_lookup_with_paging_and_dedup():
    recs = [record(f"GHSA-{i}", "npm", "lib", [{"introduced": "0"}, {"fixed": "2.0.0"}]) for i in range(5)]
    recs.append(record("GHSA-other", "npm", "other", [{"introduced": "0"}]))
    fake = FakeApi(recs, page_size=2)
    api = OsvApi("https://osv.test", transport=fake)
    out = api.lookup([P("lib", "1.0.0"), P("lib", "1.0.0"), P("lib", "3.0.0"), P("other", "1.0.0")])
    assert [r["id"] for r in out[("npm", "lib", "1.0.0")]] == [f"GHSA-{i}" for i in range(5)]
    assert ("npm", "lib", "3.0.0") not in out
    batch_calls = [c for c in fake.calls if c[1].endswith("querybatch")]
    assert len(batch_calls) == 3  # first page + two follow-up pages for "lib"
    assert len(batch_calls[0][2]["queries"]) == 3  # duplicates removed before querying
    fetched = [c[1] for c in fake.calls if c[0] == "GET"]
    assert len(fetched) == 6 and len(set(fetched)) == 6


def test_api_query_shapes_for_go_and_pypi():
    fake = FakeApi([])
    OsvApi(transport=fake).lookup([P("golang.org/x/net", "v0.1.0", "Go"), P("PyYAML", "5.3.1", "PyPI")])
    queries = fake.calls[0][2]["queries"]
    assert queries[0] == {"package": {"name": "golang.org/x/net", "ecosystem": "Go"}, "version": "0.1.0"}
    assert queries[1]["package"]["name"] == "pyyaml"


def test_api_batches_over_1000_queries():
    fake = FakeApi([])
    OsvApi(transport=fake).lookup([P(f"p{i}", "1.0.0") for i in range(1500)])
    sizes = [len(c[2]["queries"]) for c in fake.calls]
    assert sizes == [1000, 500]


def test_api_mismatched_response_is_an_error():
    api = OsvApi(transport=lambda m, u, b: {"results": []})
    with pytest.raises(OsvError):
        api.lookup([P("a", "1.0.0")])


def test_api_cache(tmp_path):
    rec = record("GHSA-c", "npm", "lib", [{"introduced": "0"}])
    fake = FakeApi([rec])
    OsvApi(transport=fake, cache_dir=tmp_path).lookup([P("lib", "1.0.0")])
    OsvApi(transport=fake, cache_dir=tmp_path).lookup([P("lib", "1.0.0")])
    assert sum(1 for c in fake.calls if c[0] == "GET") == 1
    assert len(list(tmp_path.glob("GHSA-c.*.json"))) == 1


def test_offline_loose_json(osv_dir):
    db = OfflineDatabase(osv_dir)
    assert db.available() == ["npm", "PyPI", "Go"]
    out = db.lookup([P("lodash", "4.17.15"), P("lodash", "4.17.21"), P("PyYAML", "5.3.1", "PyPI")])
    lodash = {r["id"] for r in out[("npm", "lodash", "4.17.15")]}
    assert "GHSA-35jh-r3h4-6jhm" in lodash  # CVE-2021-23337, fixed in 4.17.21
    assert "GHSA-35jh-r3h4-6jhm" not in {r["id"] for r in out.get(("npm", "lodash", "4.17.21"), [])}
    assert {"GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"} <= {r["id"] for r in out[("PyPI", "PyYAML", "5.3.1")]}


def test_offline_zip_layouts(tmp_path):
    rec = record("GO-2020-0001", "Go", "github.com/gin-gonic/gin", [{"introduced": "0"}, {"fixed": "1.6.0"}])
    with zipfile.ZipFile(tmp_path / "Go.zip", "w") as zf:
        zf.writestr("GO-2020-0001.json", json.dumps(rec))
        zf.writestr("README.txt", "ignored")
    out = OfflineDatabase(tmp_path).lookup([P("github.com/gin-gonic/gin", "v1.5.0", "Go")])
    assert [r["id"] for r in out[("Go", "github.com/gin-gonic/gin", "v1.5.0")]] == ["GO-2020-0001"]


def test_offline_errors(tmp_path):
    with pytest.raises(OsvError):
        OfflineDatabase(tmp_path / "missing")
    with pytest.raises(OsvError, match="no offline OSV data for npm"):
        OfflineDatabase(tmp_path).lookup([P("a", "1.0.0")])


def test_download_database(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("X.json", "{}")
    payload = buf.getvalue()
    urls = []

    def opener(url):
        urls.append(url)
        return io.BytesIO(payload)

    written = download_database(tmp_path, ["npm", "Go"], opener=opener)
    assert urls == [
        "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
        "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
    ]
    assert [w.relative_to(tmp_path).as_posix() for w in written] == ["npm/all.zip", "Go/all.zip"]
    assert OfflineDatabase(tmp_path).available() == ["npm", "Go"]
