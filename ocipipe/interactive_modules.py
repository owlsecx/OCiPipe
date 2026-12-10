from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .exports import offer_export
from .platform_detection_scan_orchestration import detect_platform, disabled_set, finalize, scan_path, scan_text
from .rendering import render_files, render_report, render_summary
from .rule_catalogue import explain_rule, render_rules
from .rule_registry import RULES
from .self_test_demo_weak_vs_hardened_repositories import run_demo
from .severity_model import CICD_SEC, PLATFORMS, SEVERITIES
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, stamp, warn

_LAST: Dict[str, Any] = {}


def _ask_platform() -> str:
    v = ask("Platform (auto/github/gitlab/bitbucket/azure/drone)", "auto").lower()
    return v if v in PLATFORMS or v == "auto" else "auto"


def _ask_sev(default: str = "") -> str:
    v = ask("Minimum severity (critical/high/medium/low/info)",
            default or str(CONFIG.get("min_severity", "info"))).lower()
    return v if v in SEVERITIES else "info"


def module_scan() -> None:
    print_header("Scan repository / directory / file")
    target = ask("Path to repo, directory or pipeline file", str(Path.cwd()))
    plat = _ask_platform()
    sev = _ask_sev()
    rep = spinner_run(lambda: scan_path(target, plat, disabled_set(), sev), "scanning")
    _LAST["report"] = rep
    render_report(rep, verbose=True)
    offer_export(rep)


def module_quick() -> None:
    print_header("Quick score & grade")
    target = ask("Path", str(Path.cwd()))
    rep = spinner_run(lambda: scan_path(target, "auto", disabled_set(), "info"), "scoring")
    _LAST["report"] = rep
    render_files(rep)
    render_summary(rep)


def module_paste() -> None:
    print_header("Analyze pasted pipeline YAML")
    info("Paste YAML, then a line containing only EOF.")
    buf: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        buf.append(ln)
    text = "\n".join(buf)
    if not text.strip():
        warn("Nothing pasted.")
        return
    plat = _ask_platform()
    if plat == "auto":
        plat = detect_platform(Path("pasted.yml"), text) or "github"
        info(f"Detected platform: {PLATFORMS[plat]}")
    ctx = scan_text(text, "<pasted>", plat, disabled_set())
    rep = finalize({"tool": "OCiPipe", "version": __version__, "target": "<pasted>",
                    "started": stamp(), "files": [{"path": "<pasted>", "platform": plat,
                                                   "findings": len(ctx.findings)}],
                    "findings": ctx.findings, "suppressed": len(ctx.suppressed)})
    _LAST["report"] = rep
    render_report(rep)
    offer_export(rep)


def module_rules() -> None:
    print_header("Rule catalogue")
    plat = ask("Filter by platform (blank = all)", "").lower()
    render_rules(plat if plat in PLATFORMS else "")


def module_explain() -> None:
    rid = ask("Rule ID (e.g. GHA-001)")
    if rid:
        explain_rule(rid)


def module_export_last() -> None:
    print_header("Export last report")
    rep = _LAST.get("report")
    if not rep:
        warn("No scan has been run in this session yet.")
        return
    render_summary(rep)
    offer_export(rep)


def module_demo() -> None:
    rc = run_demo(verbose=True)
    (ok if rc == 0 else err)(f"Self-test exit code {rc}")


def module_settings() -> None:
    print_header("Settings")
    keys = list(_DEFAULT_CONFIG.keys())
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k:<16} = {color(str(CONFIG.get(k)), C.CYAN)}")
    print(f"  {color('[R]', C.ORANGE)}  Reset to defaults")
    ch = ask("Select setting to change (blank = back)", "").upper()
    if not ch:
        return
    if ch == "R":
        CONFIG.clear()
        CONFIG.update(_DEFAULT_CONFIG)
        if save_config(CONFIG):
            ok("Defaults restored.")
        return
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice.")
        return
    k = keys[int(ch) - 1]
    cur = CONFIG.get(k)
    val = ask(f"New value for {k}", str(cur))
    try:
        if isinstance(_DEFAULT_CONFIG[k], bool):
            nv: Any = val.lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(_DEFAULT_CONFIG[k], int):
            nv = int(val)
        else:
            nv = val
    except ValueError:
        err("Invalid value.")
        return
    if k in ("min_severity",) and nv not in SEVERITIES:
        err("Invalid severity."); return
    if k == "fail_on" and nv not in SEVERITIES + ["none"]:
        err("Invalid severity."); return
    CONFIG[k] = nv
    if save_config(CONFIG):
        ok(f"{k} = {nv}  (saved to {_CONFIG_FILE})")


def module_about() -> None:
    print_header("About OCiPipe")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("OWASP Top 10 CI/CD Security Risks coverage")
    for k, v in CICD_SEC.items():
        n = sum(1 for r in RULES.values() if r.cicd == k)
        print(f"  │ {k:<12} {v:<48} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Read-only: OCiPipe never executes, modifies or uploads pipeline files.")
    hint("Secrets in evidence are redacted before display and export.")
    hint("Complements OGitSec (git history secrets) and OJenkinsX (Jenkins servers).")
