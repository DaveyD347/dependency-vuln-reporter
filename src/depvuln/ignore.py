"""Ignore rules (.depvuln-ignore.toml): accept a known risk with a reason and an optional expiry date.

[[ignore]]
id = "GHSA-xxxx-xxxx-xxxx"        # advisory id or any alias (CVE-...)
package = "lodash"                # optional: only for this package
reason = "template() is never called with user input"
expires = 2027-03-01              # optional: the ignore stops applying after this date
"""

from __future__ import annotations

import datetime as dt
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .model import Finding


@dataclass
class IgnoreRule:
    id: str
    reason: str
    package: str | None = None
    expires: dt.date | None = None

    def matches(self, finding: Finding, today: dt.date) -> bool:
        if self.expires and today > self.expires:
            return False
        if self.package and self.package != finding.package.name:
            return False
        ids = {finding.advisory.id, *finding.advisory.aliases}
        return self.id in ids


def load_ignore_file(path: Path) -> list[IgnoreRule]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rules = []
    for i, entry in enumerate(data.get("ignore", []), 1):
        if "id" not in entry:
            raise ValueError(f"{path}: ignore entry #{i} has no id")
        expires = entry.get("expires")
        if isinstance(expires, str):
            expires = dt.date.fromisoformat(expires)
        elif isinstance(expires, dt.datetime):
            expires = expires.date()
        rules.append(
            IgnoreRule(
                id=entry["id"],
                reason=entry.get("reason", "no reason given"),
                package=entry.get("package"),
                expires=expires,
            )
        )
    return rules


def apply_ignores(findings: list[Finding], rules: list[IgnoreRule], today: dt.date | None = None) -> None:
    today = today or dt.date.today()
    for f in findings:
        for rule in rules:
            if rule.matches(f, today):
                f.ignored = True
                f.ignore_reason = rule.reason
                break
