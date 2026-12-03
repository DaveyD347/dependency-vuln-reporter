"""Lockfile discovery and dispatch."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Callable
from pathlib import Path

from .base import ParseResult
from .golang import parse_go_mod, parse_go_sum
from .npm import parse_package_lock, parse_pnpm_lock, parse_yarn_lock
from .python import parse_pipfile_lock, parse_poetry_lock, parse_requirements, parse_uv_lock

__all__ = ["ParseResult", "discover", "parse_file", "SUPPORTED"]

Parser = Callable[[Path, str], ParseResult]

# (glob pattern on the file name, ecosystem label, parser)
SUPPORTED: list[tuple[str, str, Parser]] = [
    ("package-lock.json", "npm", parse_package_lock),
    ("npm-shrinkwrap.json", "npm", parse_package_lock),
    ("yarn.lock", "npm", parse_yarn_lock),
    ("pnpm-lock.yaml", "npm", parse_pnpm_lock),
    ("requirements*.txt", "PyPI", parse_requirements),
    ("poetry.lock", "PyPI", parse_poetry_lock),
    ("uv.lock", "PyPI", parse_uv_lock),
    ("Pipfile.lock", "PyPI", parse_pipfile_lock),
    ("go.mod", "Go", parse_go_mod),
    ("go.sum", "Go", parse_go_sum),
]

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    "site-packages",
    "dist",
    "build",
    ".next",
    ".terraform",
}


def parser_for(path: Path) -> Parser | None:
    for pattern, _, parser in SUPPORTED:
        if fnmatch.fnmatch(path.name, pattern):
            return parser
    return None


def discover(root: Path, exclude: list[str] | None = None) -> list[Path]:
    """Find supported lockfiles under `root` (a file is returned as-is)."""
    if root.is_file():
        return [root]
    exclude = exclude or []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS and not any(fnmatch.fnmatch(f"{rel_dir}/{d}".lstrip("./"), e) for e in exclude)
        )
        names = set(filenames)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, e) for e in exclude):
                continue
            if name == "go.sum" and "go.mod" in names:
                continue  # go.mod already has the selected versions
            if parser_for(p):
                found.append(p)
    return found


def parse_file(path: Path, display: str | None = None) -> ParseResult:
    parser = parser_for(path)
    if parser is None:
        raise ValueError(f"unsupported lockfile: {path.name}")
    return parser(path, display or path.as_posix())
