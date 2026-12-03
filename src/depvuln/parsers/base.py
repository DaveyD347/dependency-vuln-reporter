from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..model import Package


@dataclass
class ParseResult:
    packages: list[Package] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def sibling_package_json_deps(lockfile: Path, dev_only: bool = False) -> set[str] | None:
    """Names declared in the package.json next to a lockfile, or None when there is none."""
    pkg = lockfile.with_name("package.json")
    if not pkg.is_file():
        return None
    try:
        data = json.loads(pkg.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    fields = (
        ("devDependencies",)
        if dev_only
        else (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        )
    )
    names: set[str] = set()
    for f in fields:
        if isinstance(data.get(f), dict):
            names.update(data[f])
    return names
