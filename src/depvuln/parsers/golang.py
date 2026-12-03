"""Go modules: go.mod (preferred; it lists the selected version of every module since Go 1.17) and go.sum."""

from __future__ import annotations

import re
from pathlib import Path

from ..model import GO, Package
from .base import ParseResult

_REQUIRE = re.compile(r"^(?P<mod>\S+)\s+(?P<ver>v\S+)(?P<rest>.*)$")
_REPLACE = re.compile(r"^(?P<old>\S+)(?:\s+(?P<oldver>v\S+))?\s*=>\s*(?P<new>\S+)(?:\s+(?P<newver>v\S+))?\s*$")
_GO_DIRECTIVE = re.compile(r"^go\s+(?P<v>\d+\.\d+(?:\.\d+)?)\s*$")
_TOOLCHAIN = re.compile(r"^toolchain\s+go(?P<v>\d+\.\d+(?:\.\d+)?)\S*\s*$")

STDLIB = "stdlib"


def _strip_comment(line: str) -> tuple[str, str]:
    code, _, comment = line.partition("//")
    return code.strip(), comment.strip()


def parse_go_mod(path: Path, display: str, include_stdlib: bool = True) -> ParseResult:
    result = ParseResult()
    requires: list[tuple[str, str, bool]] = []
    replaces: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    go_version = toolchain = None
    block = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        code, comment = _strip_comment(raw)
        if not code:
            continue
        if block:
            if code == ")":
                block = None
                continue
            line = code
            kind = block
        else:
            head, _, rest = code.partition(" ")
            rest = rest.strip()
            if rest == "(":
                block = head
                continue
            kind, line = head, rest
            if m := _GO_DIRECTIVE.match(code):
                go_version = m["v"]
            elif m := _TOOLCHAIN.match(code):
                toolchain = m["v"]
        if kind == "require" and (m := _REQUIRE.match(line)):
            requires.append((m["mod"], m["ver"], "indirect" not in comment))
        elif kind == "replace" and (m := _REPLACE.match(line)):
            replaces[(m["old"], m["oldver"])] = (m["new"], m["newver"])

    for mod, ver, direct in requires:
        target = replaces.get((mod, ver)) or replaces.get((mod, None))
        if target:
            new_mod, new_ver = target
            if new_ver is None:  # replaced by a local directory: nothing to look up
                result.warnings.append(f"{display}: {mod} is replaced by local path {new_mod}; skipped")
                continue
            mod, ver = new_mod, new_ver
        result.packages.append(Package(ecosystem=GO, name=mod, version=ver, source=display, direct=direct))

    if include_stdlib and (toolchain or go_version):
        v = toolchain or go_version
        if v.count(".") == 1:
            v += ".0"
        result.packages.append(
            Package(ecosystem=GO, name=STDLIB, version=v, source=display, direct=True, paths=((f"go {v}",),))
        )
    return result


def parse_go_sum(path: Path, display: str) -> ParseResult:
    """Fallback when there is no go.mod: go.sum can list several versions of a module, so keep the highest."""
    from ..versions import InvalidVersion, semver_key

    result = ParseResult()
    best: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        mod, ver = parts[0], parts[1].removesuffix("/go.mod")
        try:
            if mod not in best or semver_key(ver) > semver_key(best[mod]):
                best[mod] = ver
        except InvalidVersion:
            continue
    for mod, ver in sorted(best.items()):
        result.packages.append(Package(ecosystem=GO, name=mod, version=ver, source=display))
    return result
