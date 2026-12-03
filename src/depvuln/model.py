"""Core data types shared by parsers, the OSV layer and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

# OSV ecosystem names (https://ossf.github.io/osv-schema/#affectedpackage-field)
NPM = "npm"
PYPI = "PyPI"
GO = "Go"
ECOSYSTEMS = (NPM, PYPI, GO)


class Severity(IntEnum):
    UNKNOWN = 0
    LOW = 1
    MODERATE = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return "Unrated" if self is Severity.UNKNOWN else self.name.capitalize()

    @classmethod
    def parse(cls, value: str | None) -> Severity:
        if not value:
            return cls.UNKNOWN
        v = value.strip().upper()
        if v == "MEDIUM":
            return cls.MODERATE
        try:
            return cls[v]
        except KeyError:
            return cls.UNKNOWN

    @classmethod
    def from_score(cls, score: float | None) -> Severity:
        """Map a CVSS base score to a qualitative rating (CVSS v3/v4 scale)."""
        if score is None:
            return cls.UNKNOWN
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MODERATE
        if score > 0.0:
            return cls.LOW
        return cls.UNKNOWN


@dataclass(frozen=True)
class Package:
    """One resolved dependency taken from a lockfile."""

    ecosystem: str
    name: str
    version: str
    source: str  # lockfile path, relative to the scan root when possible
    direct: bool | None = None  # None means the lockfile does not tell us
    dev: bool = False
    paths: tuple[tuple[str, ...], ...] = ()  # example dependency chains (root first)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)

    @property
    def purl(self) -> str:
        if self.ecosystem == NPM:
            name = self.name.replace("@", "%40", 1) if self.name.startswith("@") else self.name
            return f"pkg:npm/{name}@{self.version}"
        if self.ecosystem == PYPI:
            return f"pkg:pypi/{self.name.lower()}@{self.version}"
        if self.ecosystem == GO:
            return f"pkg:golang/{self.name}@{self.version}"
        return f"pkg:generic/{self.name}@{self.version}"


@dataclass
class Advisory:
    """The parts of an OSV record that the report needs."""

    id: str
    summary: str
    details: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str | None = None
    published: str | None = None
    modified: str | None = None
    references: list[dict[str, str]] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    withdrawn: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def cve(self) -> str | None:
        for alias in [self.id, *self.aliases]:
            if alias.startswith("CVE-"):
                return alias
        return None

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"


@dataclass
class Finding:
    package: Package
    advisory: Advisory
    fixed_versions: list[str] = field(default_factory=list)  # fixes in this package's own range(s)
    ignored: bool = False
    ignore_reason: str | None = None

    @property
    def severity(self) -> Severity:
        return self.advisory.severity


@dataclass
class ScanResult:
    root: str
    lockfiles: list[str]
    packages: list[Package]
    findings: list[Finding]
    source: str  # "osv.dev API" or "offline OSV data (<dir>)"
    generated_at: str
    errors: list[str] = field(default_factory=list)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.ignored]

    @property
    def vulnerable_packages(self) -> list[Package]:
        seen: dict[tuple[str, str, str, str], Package] = {}
        for f in self.active_findings:
            seen.setdefault((*f.package.key, f.package.source), f.package)
        return list(seen.values())

    def counts(self) -> dict[Severity, int]:
        out = {s: 0 for s in Severity}
        for f in self.active_findings:
            out[f.severity] += 1
        return out
