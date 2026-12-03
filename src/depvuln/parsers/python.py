"""Python lockfiles: requirements.txt (incl. pip-compile output), poetry.lock, uv.lock and Pipfile.lock."""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from pathlib import Path

from ..model import PYPI, Package
from ..versions import normalize_pypi_name
from .base import ParseResult

MAX_PATHS = 3

_REQ_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*?)\s*(?:;.*)?$",
)
_PINNED = re.compile(r"^===?\s*(?P<v>[^\s,*]+)$")
_VIA_INLINE = re.compile(r"^\s*#\s+via\s+(?P<who>.+)$")
_VIA_ITEM = re.compile(r"^\s*#\s+(?P<who>\S.*)$")


def _is_dev_file(path: Path) -> bool:
    stem = path.name.lower()
    return any(tag in stem for tag in ("dev", "test", "lint", "docs"))


def _logical_lines(text: str) -> list[str]:
    out, buf = [], ""
    for line in text.splitlines():
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        out.append(buf + line)
        buf = ""
    if buf:
        out.append(buf)
    return out


def parse_requirements(path: Path, display: str, _seen: set[Path] | None = None) -> ParseResult:
    """Parse pinned requirements. Unpinned lines are reported as warnings, `-r` includes are followed,
    and pip-compile `# via` annotations are used to tell direct dependencies from transitive ones."""
    seen = _seen if _seen is not None else set()
    seen.add(path.resolve())
    result = ParseResult()
    dev = _is_dev_file(path)
    lines = _logical_lines(path.read_text(encoding="utf-8"))

    # First pass: collect pip-compile "via" annotations (they follow the requirement line).
    pins: list[tuple[str, str]] = []
    via: dict[str, list[str]] = {}
    current = None
    collecting = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            collecting = False
            continue
        if stripped.startswith("#"):
            if current is None:
                continue
            if stripped in ("# via", "#via"):
                collecting = True  # multi-line form: one parent per following comment line
                via.setdefault(current, [])
            elif m := _VIA_INLINE.match(line):
                via.setdefault(current, []).append(m["who"].strip())
                collecting = False
            elif collecting and (m := _VIA_ITEM.match(line)):
                via[current].append(m["who"].strip())
            continue
        collecting = False
        if stripped.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            target = stripped.split(None, 1)[1].strip()
            inc = (path.parent / target).resolve()
            if inc in seen:
                continue
            if inc.is_file():
                sub = parse_requirements(inc, str(Path(display).parent / target), seen)
                result.packages.extend(sub.packages)
                result.warnings.extend(sub.warnings)
            else:
                result.warnings.append(f"{display}: included file {target} not found")
            current = None
            continue
        if stripped.startswith("-") or "://" in stripped.split(" ")[0] or stripped.startswith((".", "/")):
            current = None
            continue  # options, URLs and local paths cannot be looked up by version
        req = stripped.split(" --hash", 1)[0].split(" #", 1)[0].strip()
        m = _REQ_LINE.match(req)
        if not m:
            current = None
            continue
        name = normalize_pypi_name(m["name"])
        spec = m["spec"].strip()
        if "@" in spec and "://" in spec:
            current = None
            continue
        pm = _PINNED.match(spec)
        if not pm:
            result.warnings.append(
                f"{display}: '{req}' is not pinned with == so it was skipped (lock it with pip-compile or uv)"
            )
            current = None
            continue
        pins.append((name, pm["v"]))
        current = name

    has_annotations = bool(via)
    versions = dict(pins)
    parents: dict[str, list[str]] = {}
    direct_set: set[str] = set()
    for name, sources in via.items():
        for s in sources:
            for item in re.split(r",\s*", s):
                item = item.strip()
                if not item:
                    continue
                if item.startswith(("-r ", "-c ")) or item.endswith((".in", ".txt", ".toml", ".cfg", ".py")):
                    direct_set.add(name)
                else:
                    parents.setdefault(name, []).append(normalize_pypi_name(item.split()[0]))

    def chains_for(name: str) -> tuple[tuple[str, ...], ...]:
        if not has_annotations:
            return ()
        found: list[tuple[str, ...]] = []
        queue: deque[tuple[str, ...]] = deque([(name,)])
        while queue and len(found) < MAX_PATHS:
            chain = queue.popleft()
            head = chain[0]
            if head in direct_set or not parents.get(head):
                if len(chain) > 1 or head in direct_set:
                    found.append(tuple(f"{n}@{versions.get(n, '?')}" for n in chain))
                continue
            if len(chain) >= 10:
                continue
            for p in parents[head]:
                if p not in chain:
                    queue.append((p, *chain))
        return tuple(found)

    for name, ver in pins:
        result.packages.append(
            Package(
                ecosystem=PYPI,
                name=name,
                version=ver,
                source=display,
                direct=(name in direct_set) if has_annotations else None,
                dev=dev,
                paths=chains_for(name),
            )
        )
    return result


# --------------------------------------------------------------------------- poetry.lock


def _pyproject_declared(lockfile: Path) -> tuple[set[str], set[str]] | None:
    """(all declared, dev-only declared) names from a sibling pyproject.toml."""
    pp = lockfile.with_name("pyproject.toml")
    if not pp.is_file():
        return None
    try:
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    main: set[str] = set()
    dev: set[str] = set()

    def add_pep508(target: set[str], reqs) -> None:
        for r in reqs or []:
            if isinstance(r, str) and (m := re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", r)):
                target.add(normalize_pypi_name(m[1]))

    project = data.get("project", {})
    add_pep508(main, project.get("dependencies"))
    for group in (project.get("optional-dependencies") or {}).values():
        add_pep508(main, group)
    for group in (data.get("dependency-groups") or {}).values():
        add_pep508(dev, group)
    poetry = data.get("tool", {}).get("poetry", {})
    main.update(normalize_pypi_name(n) for n in (poetry.get("dependencies") or {}) if n.lower() != "python")
    dev.update(normalize_pypi_name(n) for n in (poetry.get("dev-dependencies") or {}))
    for group in (poetry.get("group") or {}).values():
        dev.update(normalize_pypi_name(n) for n in (group.get("dependencies") or {}))
    add_pep508(dev, (data.get("tool", {}).get("uv", {}) or {}).get("dev-dependencies"))
    return main | dev, dev - main


def _graph_chains(
    roots: set[str], edges: dict[str, list[str]], versions: dict[str, str]
) -> dict[str, list[tuple[str, ...]]]:
    chains: dict[str, list[tuple[str, ...]]] = {}
    queue: deque[tuple[str, ...]] = deque()
    for r in sorted(roots):
        if r in versions:
            chains[r] = [(f"{r}@{versions[r]}",)]
            queue.append((r,))
    while queue:
        chain = queue.popleft()
        for child in edges.get(chain[-1], []):
            if child in chain or child not in versions:
                continue
            new = (*chain, child)
            bucket = chains.setdefault(child, [])
            if len(bucket) < MAX_PATHS and len(new) < 10:
                bucket.append(tuple(f"{n}@{versions[n]}" for n in new))
                queue.append(new)
    return chains


def parse_poetry_lock(path: Path, display: str) -> ParseResult:
    result = ParseResult()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    declared = _pyproject_declared(path)
    pkgs = data.get("package", [])
    versions: dict[str, str] = {}
    edges: dict[str, list[str]] = {}
    for p in pkgs:
        name = normalize_pypi_name(p["name"])
        versions[name] = p["version"]
        edges[name] = [normalize_pypi_name(d) for d in (p.get("dependencies") or {})]
    chains = _graph_chains(declared[0], edges, versions) if declared else {}
    for p in pkgs:
        if (p.get("source") or {}).get("type") in ("directory", "file", "url"):
            continue
        name = normalize_pypi_name(p["name"])
        if p.get("category") is not None:  # Poetry < 1.5
            dev = p["category"] == "dev"
        elif "groups" in p:
            dev = "main" not in p["groups"]
        else:
            dev = bool(declared and name in declared[1])
        result.packages.append(
            Package(
                ecosystem=PYPI,
                name=name,
                version=p["version"],
                source=display,
                direct=None if declared is None else name in declared[0],
                dev=dev,
                paths=tuple(chains.get(name, ())),
            )
        )
    return result


# --------------------------------------------------------------------------- uv.lock


def parse_uv_lock(path: Path, display: str) -> ParseResult:
    result = ParseResult()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    pkgs = data.get("package", [])
    versions: dict[str, str] = {}
    edges: dict[str, list[str]] = {}
    roots: set[str] = set()
    dev_roots: set[str] = set()
    project_names: set[str] = set()
    for p in pkgs:
        name = normalize_pypi_name(p["name"])
        src = p.get("source") or {}
        deps = [normalize_pypi_name(d["name"]) for d in p.get("dependencies", [])]
        opt = [normalize_pypi_name(d["name"]) for g in (p.get("optional-dependencies") or {}).values() for d in g]
        devd = [normalize_pypi_name(d["name"]) for g in (p.get("dev-dependencies") or {}).values() for d in g]
        if "editable" in src or "virtual" in src:
            project_names.add(name)
            roots.update(deps + opt + devd)
            dev_roots.update(devd)
            continue
        if "version" in p:
            versions[name] = p["version"]
        edges[name] = deps + opt
    chains = _graph_chains(roots, edges, versions)
    prod_reachable = {c.split("@")[0] for r in roots - dev_roots for chain in chains.get(r, []) for c in chain}
    prod_reachable |= {n for n, cs in chains.items() if any(c[0].split("@")[0] not in dev_roots for c in cs)}
    for p in pkgs:
        name = normalize_pypi_name(p["name"])
        src = p.get("source") or {}
        if name in project_names or "version" not in p or "path" in src or "directory" in src:
            continue
        result.packages.append(
            Package(
                ecosystem=PYPI,
                name=name,
                version=p["version"],
                source=display,
                direct=name in roots if roots else None,
                dev=bool(roots) and name not in prod_reachable,
                paths=tuple(chains.get(name, ())),
            )
        )
    return result


# --------------------------------------------------------------------------- Pipfile.lock


def parse_pipfile_lock(path: Path, display: str) -> ParseResult:
    result = ParseResult()
    data = json.loads(path.read_text(encoding="utf-8"))
    declared: set[str] | None = None
    pipfile = path.with_name("Pipfile")
    if pipfile.is_file():
        try:
            pf = tomllib.loads(pipfile.read_text(encoding="utf-8"))
            declared = {normalize_pypi_name(n) for sec in ("packages", "dev-packages") for n in pf.get(sec, {})}
        except tomllib.TOMLDecodeError:
            declared = None
    for section, dev in (("default", False), ("develop", True)):
        for raw_name, entry in (data.get(section) or {}).items():
            ver = (entry or {}).get("version", "")
            if not ver.startswith("=="):
                continue  # editable / VCS / path entries carry no version
            name = normalize_pypi_name(raw_name)
            result.packages.append(
                Package(
                    ecosystem=PYPI,
                    name=name,
                    version=ver.lstrip("="),
                    source=display,
                    direct=None if declared is None else name in declared,
                    dev=dev,
                )
            )
    return result
