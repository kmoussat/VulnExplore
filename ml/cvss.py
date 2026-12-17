"""CVSS v3.x base metrics: parsing and the official v3.1 base-score formula (FIRST CVSS v3.1 specification, section 7)."""
import math
import re

METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
VALUES = {
    "AV": ["N", "A", "L", "P"],
    "AC": ["L", "H"],
    "PR": ["N", "L", "H"],
    "UI": ["N", "R"],
    "S": ["U", "C"],
    "C": ["H", "L", "N"],
    "I": ["H", "L", "N"],
    "A": ["H", "L", "N"],
}
_VEC = re.compile(r"^CVSS:3\.[01]/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([HLN])/I:([HLN])/A:([HLN])$")

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vec: str) -> dict[str, str] | None:
    """Base metrics of a CVSS:3.0/3.1 vector string, or None if it is not a complete v3 base vector."""
    m = _VEC.match(vec or "")
    return dict(zip(METRICS, m.groups())) if m else None


def roundup(x: float) -> float:
    """Spec's Roundup: smallest number with one decimal that is >= x, robust to float error."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(m: dict[str, str]) -> float:
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * (_PR_C if changed else _PR_U)[m["PR"]] * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    return roundup(min(1.08 * (impact + expl), 10)) if changed else roundup(min(impact + expl, 10))


def severity(score: float) -> str:
    if score == 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"


BANDS = ["none", "low", "medium", "high", "critical"]
