from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__
from .azure_pipelines_engine import analyze_azure
from .bitbucket_pipelines_engine import analyze_bitbucket
from .configuration import CONFIG
from .drone_ci_engine import analyze_drone
from .findings_suppressions_file_context import FileContext
from .github_actions_engine import analyze_github
from .gitlab_ci_engine import analyze_gitlab
from .scoring import compute_score
from .severity_model import SEVERITIES, _SEV_RANK, sev_at_least
from .ui_primitives import stamp
from .yaml_lite_parser_stdlib_line_tracking import YamlError, parse_yaml

ANALYZERS = {
    "github": analyze_github, "gitlab": analyze_gitlab, "bitbucket": analyze_bitbucket,
    "azure": analyze_azure, "drone": analyze_drone,
}


_SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox",
              "dist", "build", ".terraform", ".idea", ".cache", "target"}


def detect_platform(path: Path, text: str = "") -> Optional[str]:
    p = str(path).replace("\\", "/")
    name = path.name.lower()
    if "/.github/workflows/" in p or p.startswith(".github/workflows/"):
        return "github"
    if name in ("action.yml", "action.yaml") and re.search(r"(?m)^runs:", text):
        return "github"
    if name.endswith(".gitlab-ci.yml") or name == ".gitlab-ci.yaml" or "/.gitlab/ci/" in p:
        return "gitlab"
    if name in ("bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"):
        return "bitbucket"
    if name.startswith("azure-pipelines") or "/.azure-pipelines/" in p or "/.azuredevops/" in p:
        return "azure"
    if name in (".drone.yml", ".drone.yaml"):
        return "drone"
    if not text:
        return None
    if re.search(r"(?m)^kind:\s*pipeline\b", text):
        return "drone"
    if re.search(r"(?m)^pipelines:\s*$", text) and re.search(r"(?m)^\s+(?:default|branches|pull-requests):", text):
        return "bitbucket"
    if re.search(r"(?m)^(?:\"?on\"?|true):", text) and re.search(r"(?m)^jobs:", text) and "runs-on" in text:
        return "github"
    if re.search(r"(?m)^(?:pool|trigger|pr|extends):", text) and re.search(r"(?m)^\s*-?\s*(?:task|script|bash|pwsh|stage|job):", text):
        return "azure"
    if re.search(r"(?m)^stages:", text) and re.search(r"(?m)^\s+script:", text):
        return "gitlab"
    if re.search(r"(?m)^[\w.\-]+:\s*$", text) and re.search(r"(?m)^\s+script:", text) and \
            re.search(r"(?m)^\s+(?:stage|image|rules|only):", text):
        return "gitlab"
    return None


def discover(root: Path, platform: str = "auto") -> List[Tuple[Path, str]]:
    root = root.expanduser()
    out: List[Tuple[Path, str]] = []
    maxf = int(CONFIG.get("max_files", 2000))
    if root.is_file():
        text = _read_text(root)
        plat = platform if platform != "auto" else (detect_platform(root, text or "") or "")
        if plat:
            out.append((root, plat))
        return out
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _SKIP_DIRS and (CONFIG.get("follow_hidden", True)
                                                              or not d.startswith(".") or d in (".github", ".gitlab", ".azure-pipelines"))]
        for fn in sorted(fns):
            if not fn.lower().endswith((".yml", ".yaml")):
                continue
            fp = Path(dp) / fn
            rel = "/" + str(fp.relative_to(root)).replace("\\", "/")
            text = ""
            plat = detect_platform(Path(rel), "")
            if not plat:
                text = _read_text(fp) or ""
                plat = detect_platform(Path(rel), text)
                # content-only detection is limited to likely CI locations
                if plat and not re.search(r"(?i)(ci|pipeline|workflow|build|deploy|drone|azure|gitlab)", rel):
                    plat = None
            if platform != "auto":
                plat = platform if plat else None
            if plat:
                out.append((fp, plat))
            if len(out) >= maxf:
                return out
    return out


def _read_text(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > int(CONFIG.get("max_file_kb", 1024)) * 1024:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def scan_text(text: str, path: str, platform: str,
              disabled: Optional[Set[str]] = None) -> FileContext:
    ctx = FileContext(path, text, platform, disabled)
    try:
        docs = parse_yaml(text)
    except (YamlError, RecursionError, IndexError, ValueError) as e:
        ctx.findings.append({"rule": "PARSE", "severity": "info", "title": f"YAML parse error: {e}",
                             "platform": platform, "file": path, "line": 0, "job": "", "evidence": "",
                             "detail": "", "fix": "", "cwe": "", "cicd": "", "mitre": ""})
        return ctx
    fn = ANALYZERS.get(platform)
    for doc in docs:
        if fn and isinstance(doc, dict):
            fn(ctx, doc)
    ctx.findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["line"], f["rule"]))
    return ctx


def disabled_set(extra: str = "") -> Set[str]:
    raw = ",".join([str(CONFIG.get("disabled_rules", "")), extra or ""])
    return {x.strip().upper() for x in raw.split(",") if x.strip()}


def scan_path(target: str, platform: str = "auto", disabled: Optional[Set[str]] = None,
              min_severity: str = "info") -> Dict[str, Any]:
    root = Path(target).expanduser()
    t0 = time.time()
    report: Dict[str, Any] = {
        "tool": "OCiPipe", "version": __version__, "target": str(root),
        "started": stamp(), "files": [], "findings": [], "suppressed": 0,
    }
    if not root.exists():
        report["error"] = f"path not found: {root}"
        return finalize(report, min_severity)
    files = discover(root, platform)
    for fp, plat in files:
        text = _read_text(fp)
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        if text is None:
            report["files"].append({"path": rel, "platform": plat, "findings": 0, "error": "unreadable or too large"})
            continue
        ctx = scan_text(text, rel, plat, disabled)
        report["files"].append({"path": rel, "platform": plat, "findings": len(ctx.findings),
                                "suppressed": len(ctx.suppressed)})
        report["findings"].extend(ctx.findings)
        report["suppressed"] += len(ctx.suppressed)
    report["elapsed"] = round(time.time() - t0, 3)
    return finalize(report, min_severity)


def finalize(report: Dict[str, Any], min_severity: str = "info") -> Dict[str, Any]:
    allf = report.get("findings", [])
    sc, gr = compute_score(allf)
    report["score"] = sc
    report["grade"] = gr
    report["counts"] = {s: sum(1 for f in allf if f["severity"] == s) for s in SEVERITIES}
    report["findings"] = [f for f in allf if sev_at_least(f["severity"], min_severity)]
    report["min_severity"] = min_severity
    report["platforms"] = sorted({f["platform"] for f in report.get("files", [])})
    return report
