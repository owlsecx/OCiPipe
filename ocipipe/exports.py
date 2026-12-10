from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from . import __version__, __website__
from .ansi_colour_system import C, color
from .rule_registry import RULES
from .save_clipboard import offer_clipboard, offer_save
from .severity_model import PLATFORMS, SEVERITIES, _SARIF_LEVEL
from .ui_primitives import stamp

def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w(f"OCiPipe v{__version__} — CI/CD Pipeline Security Report\n")
    w(f"Target   : {rep['target']}\nGenerated: {rep.get('started', stamp())}\n")
    w(f"Score    : {rep.get('score')}/100  Grade: {rep.get('grade')}\n")
    c = rep.get("counts", {})
    w("Counts   : " + ", ".join(f"{s}={c.get(s, 0)}" for s in SEVERITIES) +
      f", suppressed={rep.get('suppressed', 0)}\n")
    w("=" * 72 + "\nFiles\n")
    for f in rep.get("files", []):
        w(f"  {f['path']}  [{f['platform']}]  findings={f.get('findings', 0)}\n")
    w("=" * 72 + "\nFindings\n")
    for f in rep.get("findings", []):
        w(f"\n[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        w(f"  Location : {f['file']}:{f['line']}" + (f"  job={f['job']}" if f.get("job") else "") + "\n")
        if f.get("evidence"):
            w(f"  Evidence : {f['evidence']}\n")
        if f.get("detail"):
            w(f"  Detail   : {f['detail']}\n")
        w(f"  Mapping  : {f.get('cwe', '')} | {f.get('cicd', '')} | {f.get('mitre', '')}\n")
        if f.get("fix"):
            w(f"  Fix      : {f['fix']}\n")
    return out.getvalue()


def _md_cell(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(rep: Dict[str, Any]) -> str:
    lines = [f"# OCiPipe Report — `{rep['target']}`", "",
             f"*OCiPipe v{__version__} · {rep.get('started', stamp())} · {__website__}*", "",
             f"**Score:** {rep.get('score')}/100 · **Grade:** {rep.get('grade')}", "",
             "| Severity | Count |", "|---|---|"]
    c = rep.get("counts", {})
    for s in SEVERITIES:
        lines.append(f"| {s} | {c.get(s, 0)} |")
    lines += ["", "## Files", "", "| File | Platform | Findings |", "|---|---|---|"]
    for f in rep.get("files", []):
        lines.append(f"| `{_md_cell(f['path'])}` | {PLATFORMS.get(f['platform'], f['platform'])} | {f.get('findings', 0)} |")
    lines += ["", "## Findings", "", "| Sev | Rule | Title | Location | OWASP | CWE |", "|---|---|---|---|---|---|"]
    for f in rep.get("findings", []):
        loc = f"{f['file']}:{f['line']}"
        lines.append(f"| {f['severity']} | {f['rule']} | {_md_cell(f['title'])} | `{_md_cell(loc)}` | "
                     f"{f.get('cicd', '')} | {f.get('cwe', '')} |")
    lines += ["", "## Details", ""]
    for f in rep.get("findings", []):
        lines.append(f"### {f['rule']} — {f['title']}")
        lines.append(f"- **Severity:** {f['severity']}  ")
        lines.append(f"- **Location:** `{f['file']}:{f['line']}`" + (f" (job `{f['job']}`)" if f.get("job") else ""))
        if f.get("evidence"):
            lines.append(f"- **Evidence:** `{_md_cell(f['evidence'])}`")
        if f.get("detail"):
            lines.append(f"- **Detail:** {_md_cell(f['detail'])}")
        lines.append(f"- **Mapping:** {f.get('cwe', '')} · {f.get('cicd', '')} · MITRE {f.get('mitre', '')}")
        lines.append(f"- **Fix:** {_md_cell(f.get('fix', ''))}")
        lines.append("")
    return "\n".join(lines) + "\n"


def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=False, default=str)


def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "rule", "title", "platform", "file", "line", "job",
                 "evidence", "cwe", "owasp_cicd", "mitre", "fix"])
    for f in rep.get("findings", []):
        wr.writerow([f["severity"], f["rule"], f["title"], f["platform"], f["file"], f["line"],
                     f.get("job", ""), f.get("evidence", ""), f.get("cwe", ""), f.get("cicd", ""),
                     f.get("mitre", ""), f.get("fix", "")])
    return buf.getvalue()


def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep.get("findings", []) if f["rule"] in RULES})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:64],
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.fix, "markdown": f"**Remediation:** {r.fix}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {"tags": ["security", "ci-cd", r.cicd, r.cwe, r.mitre],
                           "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                 "low": "3.0", "info": "1.0"}[r.severity]},
        })
    results = []
    for f in rep.get("findings", []):
        if f["rule"] not in RULES:
            continue
        results.append({
            "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['title']}. {f.get('detail', '')}".strip()},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"].replace("\\", "/")},
                "region": {"startLine": max(1, int(f.get("line") or 1))}}}],
            "partialFingerprints": {"ocipipe/v1": hashlib.sha256(
                f"{f['rule']}|{f['file']}|{f.get('evidence', '')}".encode()).hexdigest()[:32]},
            "properties": {"severity": f["severity"], "job": f.get("job", ""), "platform": f["platform"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OCiPipe", "version": __version__,
                                      "informationUri": f"https://{__website__}", "rules": rules}},
                  "results": results}],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json,
             "csv": report_to_csv, "sarif": report_to_sarif}


_EXT = {"txt": ".txt", "md": ".md", "json": ".json", "csv": ".csv", "sarif": ".sarif"}


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", Path(s).name or "scan")[:40] or "scan"


def offer_export(rep: Dict[str, Any]) -> None:
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    for i, k in enumerate(["txt", "md", "json", "csv", "sarif"], 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    fmt = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif"}.get(ch, "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    data = EXPORTERS[fmt](rep)
    offer_save(data, f"ocipipe-{_safe_name(rep['target'])}-{ts}{_EXT[fmt]}", ask_first=False)
    offer_clipboard(data)
