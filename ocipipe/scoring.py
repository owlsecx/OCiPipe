from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .ansi_colour_system import C, color
from .severity_model import _SEV_PENALTY

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    pen = 0.0
    seen: Dict[str, int] = {}
    for f in findings:
        n = seen.get(f["rule"], 0)
        seen[f["rule"]] = n + 1
        base = _SEV_PENALTY.get(f["severity"], 0)
        pen += base if n == 0 else base * (0.4 if n < 5 else 0.1)
    score = max(0, int(round(100 - pen)))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    g = "F"
    for floor, letter in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (55, "D"), (40, "E")):
        if score >= floor:
            g = letter
            break
    order = ["A+", "A", "B", "C", "D", "E", "F"]
    if crit and order.index(g) < order.index("D"):
        g = "D"
    if high >= 3 and order.index(g) < order.index("C"):
        g = "C"
    return score, g


def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)


def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 55 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)
