"""CVSS v3.0 / v3.1 base score calculator.

OSV records carry CVSS vectors, not scores, so we compute the base score
ourselves (FIRST CVSS v3.1 specification, section 7). CVSS v4 vectors are kept
for display; their severity comes from the advisory's own rating instead,
because a v4 score needs the full macro-vector lookup table.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup(value: float) -> float:
    """Round up to one decimal place, using the integer arithmetic from the v3.1 spec."""
    i = round(value * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:3"):
        raise ValueError(f"not a CVSS v3 vector: {vector!r}")
    metrics = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"malformed metric {part!r} in {vector!r}")
        k, v = part.split(":", 1)
        metrics[k] = v
    missing = [m for m in _REQUIRED if m not in metrics]
    if missing:
        raise ValueError(f"vector {vector!r} is missing {', '.join(missing)}")
    return metrics


def base_score_v3(vector: str) -> float:
    m = parse_vector(vector)
    try:
        changed = {"U": False, "C": True}[m["S"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (_PR_C if changed else _PR_U)[m["PR"]]
        exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except KeyError as exc:
        raise ValueError(f"unknown metric value in {vector!r}: {exc}") from None
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))
