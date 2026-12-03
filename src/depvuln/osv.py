"""OSV.dev integration: record parsing, version-range matching, the live API client and an offline database.

Two sources implement the same interface (`lookup(packages) -> {package key: [record, ...]}`):

* `OsvApi` talks to https://api.osv.dev (querybatch + per-id record fetches, with an optional disk cache).
* `OfflineDatabase` reads the per-ecosystem `all.zip` exports from the public OSV bucket, so scans work
  in air-gapped CI or behind proxies that block the API. Matching is then done locally by `affects()`.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .cvss import base_score_v3
from .model import ECOSYSTEMS, GO, PYPI, Advisory, Package, Severity
from .versions import InvalidVersion, key_for, normalize_pypi_name

API_URL = "https://api.osv.dev"
BUCKET_URL = "https://osv-vulnerabilities.storage.googleapis.com"
BATCH_SIZE = 1000
USER_AGENT = f"dependency-vuln-reporter/{__version__}"

# transport(method, url, json_body_or_None) -> parsed JSON response
Transport = Callable[[str, str, dict | None], dict]


class OsvError(RuntimeError):
    pass


# --------------------------------------------------------------------------- matching


def osv_name(pkg: Package) -> str:
    return normalize_pypi_name(pkg.name) if pkg.ecosystem == PYPI else pkg.name


def osv_version(pkg: Package) -> str:
    # OSV stores Go versions without the leading "v".
    return pkg.version.removeprefix("v") if pkg.ecosystem == GO else pkg.version


def _same_package(affected: dict, pkg: Package) -> bool:
    p = affected.get("package") or {}
    if p.get("ecosystem", "").split(":")[0] != pkg.ecosystem:
        return False
    name = p.get("name", "")
    if pkg.ecosystem == PYPI:
        return normalize_pypi_name(name) == normalize_pypi_name(pkg.name)
    return name == pkg.name


def affects(record: dict, pkg: Package) -> tuple[bool, list[str]]:
    """Does this OSV record affect `pkg`? Returns (affected, fixed versions newer than the installed one)."""
    if record.get("withdrawn"):
        return False, []
    key = key_for(pkg.ecosystem)
    version = osv_version(pkg)
    try:
        current = key(version)
    except InvalidVersion:
        return False, []
    hit = False
    fixes: list[str] = []
    for affected in record.get("affected", []):
        if not _same_package(affected, pkg):
            continue
        listed = (
            {v.removeprefix("v") for v in affected.get("versions", [])}
            if pkg.ecosystem == GO
            else set(affected.get("versions", []))
        )
        listed_hit = version in listed
        in_any_range = False
        all_fixes: list[str] = []
        for rng in affected.get("ranges", []):
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            in_range, range_fixes = _eval_range(rng.get("events", []), current, key)
            all_fixes.extend(ev["fixed"] for ev in rng.get("events", []) if "fixed" in ev)
            if in_range:
                in_any_range = True
                fixes.extend(range_fixes)
        if listed_hit and not in_any_range:
            # Explicitly listed but outside the ranges (sloppy records): any later fix is a candidate.
            fixes.extend(all_fixes)
        hit = hit or listed_hit or in_any_range
    newer = []
    for f in dict.fromkeys(fixes):
        try:
            if key(f) > current:
                newer.append(f)
        except InvalidVersion:
            continue
    return hit, newer


def _eval_range(events: list[dict], current, key) -> tuple[bool, list[str]]:
    def sort_key(ev: dict):
        kind, value = next(iter(ev.items()))
        if value == "0":
            return (0, ())
        try:
            return (1, key(value))
        except InvalidVersion:
            return (2, ())

    affected = False
    fixes: list[str] = []
    parsed = [ev for ev in events if ev and sort_key(ev)[0] < 2]
    for ev in sorted(parsed, key=sort_key):
        kind, value = next(iter(ev.items()))
        if kind == "introduced":
            if value == "0" or current >= key(value):
                affected = True
        elif kind == "fixed":
            if current >= key(value):
                affected = False
            elif affected:
                fixes.append(value)
                break
        elif kind == "last_affected":
            if current > key(value):
                affected = False
        elif kind == "limit":
            if current >= key(value):
                affected = False
    return affected, fixes


# --------------------------------------------------------------------------- record -> Advisory


def to_advisory(record: dict) -> Advisory:
    score = vector = None
    severity = Severity.UNKNOWN
    for sev in record.get("severity", []) or []:
        if sev.get("type") in ("CVSS_V3", "CVSS_V2") and str(sev.get("score", "")).startswith("CVSS:3"):
            try:
                score = base_score_v3(sev["score"])
                vector = sev["score"]
                break
            except ValueError:
                continue
        elif sev.get("type") == "CVSS_V4" and vector is None:
            vector = sev.get("score")
    if score is not None:
        severity = Severity.from_score(score)
    db = record.get("database_specific") or {}
    label = Severity.parse(db.get("severity") if isinstance(db.get("severity"), str) else None)
    if label is Severity.UNKNOWN:
        for aff in record.get("affected", []):
            es = aff.get("ecosystem_specific") or {}
            if isinstance(es.get("severity"), str):
                label = Severity.parse(es["severity"])
                break
    if severity is Severity.UNKNOWN:
        severity = label
    if record.get("id", "").startswith("MAL-"):
        severity = Severity.CRITICAL  # a published malicious package is always worst-case
    summary = record.get("summary") or ""
    if not summary:
        details = (record.get("details") or "").strip()
        summary = details.split("\n", 1)[0][:160] if details else record.get("id", "")
    return Advisory(
        id=record["id"],
        summary=summary,
        details=record.get("details", "") or "",
        aliases=list(record.get("aliases", []) or []),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        published=record.get("published"),
        modified=record.get("modified"),
        references=[r for r in record.get("references", []) or [] if r.get("url")],
        cwes=list(db.get("cwe_ids", []) or []),
        withdrawn=record.get("withdrawn"),
        raw=record,
    )


# --------------------------------------------------------------------------- live API


def _urllib_transport(timeout: float = 30.0) -> Transport:
    def transport(method: str, url: str, body: dict | None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", USER_AGENT)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        last: Exception | None = None
        for _attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429:
                    raise OsvError(f"{method} {url} failed: HTTP {exc.code}") from exc
                last = exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last = exc
        raise OsvError(f"{method} {url} failed after retries: {last}")

    return transport


class OsvApi:
    description = "OSV.dev API"

    def __init__(
        self,
        base_url: str = API_URL,
        transport: Transport | None = None,
        cache_dir: Path | None = None,
        workers: int = 8,
    ):
        self.base_url = base_url.rstrip("/")
        self.transport = transport or _urllib_transport()
        self.cache_dir = cache_dir
        self.workers = workers

    def _query_batch(self, pkgs: list[Package]) -> list[set[str]]:
        ids: list[set[str]] = [set() for _ in pkgs]
        pending = [
            (i, {"package": {"name": osv_name(p), "ecosystem": p.ecosystem}, "version": osv_version(p)})
            for i, p in enumerate(pkgs)
        ]
        while pending:
            chunk, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
            resp = self.transport("POST", f"{self.base_url}/v1/querybatch", {"queries": [q for _, q in chunk]})
            results = resp.get("results", [])
            if len(results) != len(chunk):
                raise OsvError("OSV querybatch returned a different number of results than queries")
            for (i, query), res in zip(chunk, results, strict=True):
                ids[i].update(v["id"] for v in res.get("vulns", []) or [])
                if res.get("next_page_token"):
                    pending.append((i, {**query, "page_token": res["next_page_token"]}))
        return ids

    def _cache_path(self, vuln_id: str, modified: str | None) -> Path | None:
        if not self.cache_dir:
            return None
        tag = hashlib.sha256(f"{vuln_id}|{modified}".encode()).hexdigest()[:16]
        return self.cache_dir / f"{vuln_id}.{tag}.json"

    def _fetch(self, vuln_id: str) -> dict:
        cached = self._cache_path(vuln_id, None)
        if cached and cached.is_file():
            return json.loads(cached.read_text(encoding="utf-8"))
        record = self.transport("GET", f"{self.base_url}/v1/vulns/{vuln_id}", None)
        if cached:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(json.dumps(record), encoding="utf-8")
        return record

    def lookup(self, packages: list[Package]) -> dict[tuple[str, str, str], list[dict]]:
        unique = list({p.key: p for p in packages}.values())
        hits = self._query_batch(unique)
        all_ids = sorted({i for s in hits for i in s})
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            records = dict(zip(all_ids, pool.map(self._fetch, all_ids), strict=True))
        return {p.key: [records[i] for i in sorted(ids)] for p, ids in zip(unique, hits, strict=True) if ids}


# --------------------------------------------------------------------------- offline database


class OfflineDatabase:
    """OSV exports on disk: <dir>/<Ecosystem>/all.zip (what `depvuln db download` writes),
    <dir>/<Ecosystem>.zip, or folders of loose <id>.json records."""

    def __init__(self, directory: Path):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise OsvError(f"offline database directory not found: {self.directory}")
        self.description = f"offline OSV data ({self.directory.as_posix()})"

    def _sources(self, ecosystem: str) -> list[Path]:
        candidates = [
            self.directory / ecosystem / "all.zip",
            self.directory / f"{ecosystem}.zip",
            self.directory / ecosystem,
        ]
        return [c for c in candidates if c.exists()]

    def _records(self, ecosystem: str) -> Iterable[dict]:
        for src in self._sources(ecosystem):
            if src.is_file():
                with zipfile.ZipFile(src) as zf:
                    for info in zf.infolist():
                        if info.filename.endswith(".json"):
                            yield json.loads(zf.read(info))
            else:
                for f in sorted(src.glob("*.json")):
                    yield json.loads(f.read_text(encoding="utf-8"))

    def available(self) -> list[str]:
        return [e for e in ECOSYSTEMS if self._sources(e)]

    def lookup(self, packages: list[Package]) -> dict[tuple[str, str, str], list[dict]]:
        by_eco: dict[str, dict[str, list[Package]]] = {}
        for p in {p.key: p for p in packages}.values():
            by_eco.setdefault(p.ecosystem, {}).setdefault(osv_name(p), []).append(p)
        out: dict[tuple[str, str, str], list[dict]] = {}
        for eco, wanted in by_eco.items():
            if not self._sources(eco):
                raise OsvError(
                    f"no offline OSV data for {eco} in {self.directory} (run: depvuln db download {self.directory})"
                )
            for record in self._records(eco):
                names = set()
                for aff in record.get("affected", []):
                    pkg = aff.get("package") or {}
                    if pkg.get("ecosystem", "").split(":")[0] == eco:
                        n = pkg.get("name", "")
                        names.add(normalize_pypi_name(n) if eco == PYPI else n)
                for n in names & wanted.keys():
                    for p in wanted[n]:
                        if affects(record, p)[0]:
                            out.setdefault(p.key, []).append(record)
        for recs in out.values():
            recs.sort(key=lambda r: r["id"])
        return out


def download_database(
    directory: Path,
    ecosystems: Iterable[str] = ECOSYSTEMS,
    opener: Callable[[str], io.BufferedIOBase] | None = None,
    progress: Callable[[str], None] | None = None,
) -> list[Path]:
    """Download the per-ecosystem OSV exports (all.zip) into `directory`."""
    opener = opener or (
        lambda url: urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=300)
    )
    written = []
    for eco in ecosystems:
        url = f"{BUCKET_URL}/{eco}/all.zip"
        target = Path(directory) / eco / "all.zip"
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".zip.part")
        if progress:
            progress(f"downloading {url}")
        with opener(url) as resp, open(tmp, "wb") as fh:
            while chunk := resp.read(1 << 20):
                fh.write(chunk)
        zipfile.ZipFile(tmp).testzip()
        os.replace(tmp, target)
        written.append(target)
    return written
