from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, __website__
from .configuration import CONFIG
from .exports import EXPORTERS
from .platform_detection_scan_orchestration import disabled_set, scan_path
from .rendering import render_report
from .rule_catalogue import explain_rule, render_rules
from .self_test_demo_weak_vs_hardened_repositories import run_demo
from .severity_model import PLATFORMS, SEVERITIES, sev_at_least

_EPILOG = """examples:
  OCiPipe --path .                              scan repo (auto-detect platforms)
  OCiPipe --path .github/workflows/ci.yml       scan one file
  OCiPipe --path . --platform gitlab --scan     force platform
  OCiPipe --path . --min-severity high          hide medium/low/info
  OCiPipe --path . --fail-on high               exit 2 on high/critical (CI gate)
  OCiPipe --path . --format sarif -o oci.sarif  SARIF for code-scanning
  OCiPipe --path . --score                      score & grade only
  OCiPipe --path . --disable GHA-026,GEN-005    disable rules
  OCiPipe --list-rules | --explain GHA-001 | --demo

exit codes: 0 ok, 1 error, 2 --fail-on threshold reached, 3 self-test failed
suppression: '# ocipipe: ignore RULE-ID' (line) / '# ocipipe: ignore-file RULE-ID'
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="OCiPipe",
        description="OCiPipe — offline CI/CD pipeline security linter (GitHub Actions, GitLab CI, "
                    "Bitbucket Pipelines, Azure Pipelines, Drone).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", "--path", help="pipeline file or repository directory")
    ap.add_argument("--platform", default="auto", choices=["auto"] + list(PLATFORMS),
                    help="force platform (default: auto-detect)")
    ap.add_argument("--scan", action="store_true", help="run a full scan (default when --path given)")
    ap.add_argument("--min-severity", choices=SEVERITIES, default=None, help="minimum severity to report")
    ap.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                    help="exit 2 if any finding at/above this severity")
    ap.add_argument("-f", "--format", choices=list(EXPORTERS) + ["console"], default="console",
                    help="output format")
    ap.add_argument("-o", "--output", help="write report to file")
    ap.add_argument("--list-rules", action="store_true", help="list all rules")
    ap.add_argument("--explain", metavar="RULE", help="explain a rule")
    ap.add_argument("--disable", default="", metavar="IDS", help="comma-separated rule IDs to disable")
    ap.add_argument("--score", action="store_true", help="print only score and grade")
    ap.add_argument("--demo", action="store_true", help="run built-in self-test")
    ap.add_argument("--brief", action="store_true", help="console: omit details")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("--version", action="version", version=f"OCiPipe {__version__} — {__website__}")
    a = ap.parse_args(argv)
    if a.no_color:
        set_no_color(True)
    if a.list_rules:
        render_rules(a.platform if a.platform in PLATFORMS else "")
        return 0
    if a.explain:
        return 0 if explain_rule(a.explain) else 1
    if a.demo:
        return run_demo(verbose=True)
    if not a.path:
        ap.print_help()
        return 1
    sev = a.min_severity or str(CONFIG.get("min_severity", "info"))
    if sev not in SEVERITIES:
        sev = "info"
    rep = scan_path(a.path, a.platform, disabled_set(a.disable), sev)
    if rep.get("error"):
        print(f"[ERROR] {rep['error']}", file=sys.stderr)
        return 1
    if not rep["files"]:
        print("[!] no CI/CD pipeline definitions found", file=sys.stderr)
    rc = 0
    if a.score:
        if a.format == "json":
            rc = _emit(json.dumps({"target": rep["target"], "score": rep["score"], "grade": rep["grade"],
                                   "counts": rep["counts"]}, indent=2), a.output)
        else:
            rc = _emit(f"{rep['target']}: score {rep['score']}/100 grade {rep['grade']} "
                       + " ".join(f"{k}={v}" for k, v in rep["counts"].items()), a.output)
    elif a.format == "console" and not a.output:
        render_report(rep, verbose=not a.brief)
    else:
        fmt = "txt" if a.format == "console" else a.format
        rc = _emit(EXPORTERS[fmt](rep), a.output)
    fail = a.fail_on or str(CONFIG.get("fail_on", "none"))
    if fail in SEVERITIES:
        if any(sev_at_least(s, fail) and n for s, n in rep["counts"].items()):
            print(f"[FAIL] findings at or above '{fail}' present", file=sys.stderr)
            rc = 2
    return rc
