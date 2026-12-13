from __future__ import annotations

from .checks import SEVERITY_RANK

PENALTY = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
GRADES = [(95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D"), (0, "F")]


def score(findings) -> int:
    value = 100 - sum(PENALTY[f.severity] for f in findings)
    if any(f.severity == "critical" for f in findings):
        value = min(value, 39)
    return max(0, value)


def grade(value: int, findings=()) -> str:
    g = next(letter for threshold, letter in GRADES if value >= threshold)
    if g == "A+" and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK["medium"] for f in findings):
        g = "A"
    return g
