"""npm ecosystem lockfiles: package-lock.json / npm-shrinkwrap.json (v1-v3), yarn.lock (classic and Berry)
and pnpm-lock.yaml (v5-v9)."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path

from ..model import NPM, Package
from .base import ParseResult, sibling_package_json_deps

MAX_PATHS = 3


# --------------------------------------------------------------------------- package-lock.json


def _name_from_location(location: str) -> str:
    # "node_modules/a/node_modules/@scope/b" -> "@scope/b"
    tail = location.rsplit("node_modules/", 1)[-1]
    return tail


def _resolve(packages: dict, from_location: str, dep: str) -> str | None:
    """Node's resolution algorithm: walk up from `from_location` looking for node_modules/<dep>."""
    base = from_location
    while True:
        candidate = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
        if candidate in packages:
            return candidate
        if not base:
            return None
        idx = base.rfind("/node_modules/")
        if idx == -1:
            # `base` is a top-level node_modules entry or a workspace folder; next stop is the root.
            base = ""
        else:
            base = base[:idx]


def parse_package_lock(path: Path, display: str) -> ParseResult:
    data = json.loads(path.read_text(encoding="utf-8"))
    result = ParseResult()
    version = data.get("lockfileVersion", 1)
    if version >= 2 and isinstance(data.get("packages"), dict):
        _parse_lock_v2(data["packages"], display, result)
    elif isinstance(data.get("dependencies"), dict):
        _parse_lock_v1(data, path, display, result)
    else:
        result.warnings.append(f"{display}: no packages found (unrecognised lockfile layout)")
    return result


def _deps_of(entry: dict, include_dev: bool) -> list[str]:
    names: list[str] = []
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        names.extend((entry.get(field) or {}).keys())
    if include_dev:
        names.extend((entry.get("devDependencies") or {}).keys())
    return names


def _parse_lock_v2(packages: dict, display: str, result: ParseResult) -> None:
    root = packages.get("", {})
    direct_names = set(_deps_of(root, include_dev=True))

    # Breadth-first walk from the root (and workspace folders) to record example dependency chains.
    chains: dict[str, list[tuple[str, ...]]] = {}
    roots = [""] + [loc for loc in packages if loc and "node_modules/" not in loc]
    queue: deque[tuple[str, tuple[str, ...]]] = deque((r, ()) for r in roots)
    seen_edges: set[tuple[str, str]] = set()
    while queue:
        loc, chain = queue.popleft()
        entry = packages.get(loc, {})
        for dep in _deps_of(entry, include_dev=(loc in roots)):
            target = _resolve(packages, loc, dep)
            if target is None or (loc, target) in seen_edges:
                continue
            seen_edges.add((loc, target))
            target_entry = packages[target]
            name = target_entry.get("name") or _name_from_location(target)
            new_chain = (*chain, f"{name}@{target_entry.get('version', '?')}")
            bucket = chains.setdefault(target, [])
            if len(bucket) < MAX_PATHS and new_chain not in bucket:
                bucket.append(new_chain)
                if len(new_chain) < 12:
                    queue.append((target, new_chain))

    for loc, entry in packages.items():
        if not loc or "node_modules/" not in loc:
            continue  # root project or a workspace folder
        if entry.get("link"):
            continue
        ver = entry.get("version")
        if not ver:
            continue
        name = entry.get("name") or _name_from_location(loc)
        is_top = loc == f"node_modules/{_name_from_location(loc)}"
        result.packages.append(
            Package(
                ecosystem=NPM,
                name=name,
                version=ver,
                source=display,
                direct=is_top and _name_from_location(loc) in direct_names,
                dev=bool(entry.get("dev") or entry.get("devOptional")),
                paths=tuple(chains.get(loc, ())),
            )
        )


def _parse_lock_v1(data: dict, path: Path, display: str, result: ParseResult) -> None:
    declared = sibling_package_json_deps(path)

    def walk(deps: dict, chain: tuple[str, ...]) -> None:
        for name, entry in deps.items():
            ver = entry.get("version", "")
            if not ver or ver.startswith(("file:", "link:", "git", "http")):
                continue
            real_name, real_ver = name, ver
            if ver.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
                real_name, _, real_ver = ver[4:].rpartition("@")
            new_chain = (*chain, f"{real_name}@{real_ver}")
            result.packages.append(
                Package(
                    ecosystem=NPM,
                    name=real_name,
                    version=real_ver,
                    source=display,
                    direct=(name in declared) if (declared is not None and not chain) else (False if chain else None),
                    dev=bool(entry.get("dev")),
                    paths=(new_chain,),
                )
            )
            if isinstance(entry.get("dependencies"), dict):
                walk(entry["dependencies"], new_chain)

    walk(data["dependencies"], ())


# --------------------------------------------------------------------------- yarn.lock

_YARN_HEADER = re.compile(r"^(?P<specs>\S.*):\s*$")
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?(?P<v>[^"\s]+)"?\s*$')
_YARN_RESOLUTION = re.compile(r'^\s+resolution:\s+"?(?P<r>[^"]+)"?\s*$')
_YARN_DEP = re.compile(r'^\s{4}"?(?P<n>[^"\s:]+)"?:?\s+"?(?P<r>[^"]+)"?\s*$')


def _split_descriptor(desc: str) -> tuple[str, str]:
    desc = desc.strip().strip('"')
    at = desc.find("@", 1)  # skip the leading @ of a scoped name
    if at == -1:
        return desc, ""
    return desc[:at], desc[at + 1 :]


def parse_yarn_lock(path: Path, display: str) -> ParseResult:
    result = ParseResult()
    entries: list[dict] = []
    current: dict | None = None
    section = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            m = _YARN_HEADER.match(raw)
            current = None
            if m and not raw.startswith("__metadata"):
                current = {"descriptors": [d.strip().strip('"') for d in m["specs"].split(",")], "deps": {}}
                entries.append(current)
            section = None
            continue
        if current is None:
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent == 2:
            section = None
            stripped = raw.strip()
            if stripped.rstrip(":") in ("dependencies", "optionalDependencies", "peerDependencies"):
                section = stripped.rstrip(":")
                continue
            if m := _YARN_VERSION.match(raw):
                current["version"] = m["v"]
            elif m := _YARN_RESOLUTION.match(raw):
                current["resolution"] = m["r"]
        elif indent >= 4 and section in ("dependencies", "optionalDependencies"):
            if m := _YARN_DEP.match(raw):
                current["deps"][m["n"]] = m["r"]

    by_descriptor: dict[str, dict] = {}
    for e in entries:
        for d in e["descriptors"]:
            by_descriptor[d] = e
        name, _ = _split_descriptor(e["descriptors"][0])
        res = e.get("resolution", "")
        if "@npm:" in res:  # Berry resolutions name the real package (handles aliases)
            name = res[: res.find("@npm:", 1)]
        e["name"] = name

    declared = sibling_package_json_deps(path)
    dev_declared = sibling_package_json_deps(path, dev_only=True) or set()

    # Chains from the declared (direct) dependencies.
    chains: dict[int, list[tuple[str, ...]]] = {}
    if declared:
        queue: deque[tuple[dict, tuple[str, ...]]] = deque()
        for e in entries:
            if any(_split_descriptor(d)[0] in declared for d in e["descriptors"]):
                c = (f"{e['name']}@{e.get('version', '?')}",)
                chains.setdefault(id(e), []).append(c)
                queue.append((e, c))
        while queue:
            e, chain = queue.popleft()
            for dep_name, rng in e["deps"].items():
                child = by_descriptor.get(f"{dep_name}@{rng}") or by_descriptor.get(f"{dep_name}@npm:{rng}")
                if child is None:
                    continue
                c = (*chain, f"{child['name']}@{child.get('version', '?')}")
                bucket = chains.setdefault(id(child), [])
                if len(bucket) < MAX_PATHS and len(c) < 12:
                    bucket.append(c)
                    queue.append((child, c))

    for e in entries:
        res = e.get("resolution", "")
        ver = e.get("version")
        if not ver or "@workspace:" in res or "@link:" in res or "@portal:" in res or "@file:" in res:
            continue
        if any(_split_descriptor(d)[1].startswith(("file:", "link:", "workspace:")) for d in e["descriptors"]):
            continue
        names = {_split_descriptor(d)[0] for d in e["descriptors"]}
        direct = None if declared is None else bool(names & declared)
        result.packages.append(
            Package(
                ecosystem=NPM,
                name=e["name"],
                version=ver,
                source=display,
                direct=direct,
                dev=bool(direct and names & dev_declared and not names & (declared - dev_declared)),
                paths=tuple(chains.get(id(e), ())),
            )
        )
    return result


# --------------------------------------------------------------------------- pnpm-lock.yaml

_PNPM_KEY = re.compile(r"^  ['\"]?(?P<key>/?[^'\":]+?(?:\([^)]*\))*)['\"]?:\s*$")


_PNPM_V5_KEY = re.compile(r"^(?P<name>(?:@[^/@]+/)?[^/@]+)/(?P<ver>\d[^/_]*)(?:_.*)?$")


def _parse_pnpm_key(key: str) -> tuple[str, str] | None:
    key = key.lstrip("/")
    if m := _PNPM_V5_KEY.match(key):  # v5: /name/1.0.0 or /@scope/name/1.0.0_peer@1.0.0
        name, ver = m["name"], m["ver"]
    else:
        key = re.sub(r"\(.*\)$", "", key)  # v6+ peer suffix: name@1.0.0(react@18.0.0)
        at = key.rfind("@")
        if at <= 0:
            return None
        name, ver = key[:at], key[at + 1 :]
    if not name or not ver or ver[0].isalpha() and not ver.startswith("v"):
        return None
    return name, ver


def parse_pnpm_lock(path: Path, display: str) -> ParseResult:
    result = ParseResult()
    declared = sibling_package_json_deps(path)
    dev_flags: dict[tuple[str, str], bool] = {}
    in_packages = False
    current: tuple[str, str] | None = None
    seen: set[tuple[str, str]] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw and not raw.startswith(" "):
            in_packages = raw.rstrip() in ("packages:", "snapshots:")
            current = None
            continue
        if not in_packages:
            continue
        if m := _PNPM_KEY.match(raw):
            parsed = _parse_pnpm_key(m["key"])
            current = parsed
            if parsed and parsed not in seen:
                seen.add(parsed)
                dev_flags.setdefault(parsed, False)
            continue
        if current and raw.strip() == "dev: true":
            dev_flags[current] = True
    for name, ver in seen:
        result.packages.append(
            Package(
                ecosystem=NPM,
                name=name,
                version=ver,
                source=display,
                direct=None if declared is None else name in declared,
                dev=dev_flags.get((name, ver), False),
            )
        )
    result.packages.sort(key=lambda p: (p.name, p.version))
    return result
