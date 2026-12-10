from __future__ import annotations

from typing import Any, Dict

from .ansi_colour_system import C, color
from .scoring import grade_color, score_bar
from .severity_model import PLATFORMS, SEVERITIES, _SEV_COLOR, sev_label
from .ui_primitives import err, ok, section, table, wrap_print

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    print(f"  │ Target    : {color(rep['target'], C.CYAN)}")
    print(f"  │ Files     : {len(rep.get('files', []))}   Platforms: "
          + ", ".join(PLATFORMS.get(p, p) for p in rep.get("platforms", [])) )
    c = rep.get("counts", {})
    print("  │ Findings  : " + "  ".join(color(f"{s}:{c.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES)
          + color(f"   suppressed:{rep.get('suppressed', 0)}", C.DIM))
    g = rep.get("grade", "?")
    print(f"  │ Score     : {score_bar(rep.get('score', 0))} {rep.get('score', 0):>3}/100   "
          f"Grade {color(g, grade_color(g))}")


def render_files(rep: Dict[str, Any]) -> None:
    if not rep.get("files"):
        return
    section("Pipeline files")
    rows = []
    for f in rep["files"]:
        rows.append([f["path"], PLATFORMS.get(f["platform"], f["platform"]),
                     str(f.get("findings", 0)), str(f.get("suppressed", 0)), f.get("error", "")])
    table(["File", "Platform", "Findings", "Suppr.", "Note"], rows, max_col=56)


def render_findings(rep: Dict[str, Any], verbose: bool = True) -> None:
    fs = rep.get("findings", [])
    section(f"Findings ({len(fs)})")
    if not fs:
        ok("No findings at or above the selected severity.")
        return
    cur = None
    for f in fs:
        if f["file"] != cur:
            cur = f["file"]
            print()
            print(color(f"  ▸ {cur}", C.BOLD + C.WHITE))
        loc = f":{f['line']}" if f.get("line") else ""
        job = color(f" [{f['job']}]", C.DIM) if f.get("job") else ""
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)} {f['title']}{color(loc, C.DIM)}{job}")
        if verbose:
            if f.get("evidence"):
                print("      " + color("› " + f["evidence"][:160], C.MAGENTA))
            if f.get("detail"):
                wrap_print(f["detail"], 6)
            meta = " │ ".join(x for x in (f.get("cwe", ""), f.get("cicd", ""), f.get("mitre", "")) if x)
            if meta:
                print("      " + color(meta, C.BLUE))
            if f.get("fix"):
                wrap_print("Fix: " + f["fix"], 6, C.GREEN)


def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    if rep.get("error"):
        err(rep["error"])
    render_files(rep)
    render_findings(rep, verbose)
    render_summary(rep)
