from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEMO = ROOT / "examples" / "demo-app"
OSV_FIXTURES = FIXTURES / "osv"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def record(vid: str, ecosystem: str, name: str, events: list[dict], **extra) -> dict:
    """A minimal OSV record with one affected package and one range."""
    rtype = extra.pop("range_type", "ECOSYSTEM" if ecosystem == "PyPI" else "SEMVER")
    affected = {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": rtype, "events": events}]}
    if "versions" in extra:
        affected["versions"] = extra.pop("versions")
    return {"id": vid, "summary": extra.pop("summary", f"{vid} summary"), "affected": [affected], **extra}


@pytest.fixture
def demo_dir() -> Path:
    return DEMO


@pytest.fixture
def osv_dir() -> Path:
    return OSV_FIXTURES
