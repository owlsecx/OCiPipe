from __future__ import annotations

import re
from typing import Any, List, Tuple

from .findings_suppressions_file_context import FileContext, script_lines
from .generic_shell_analyzer import analyze_shell, image_unpinned, scan_literal_secrets, secret_literal_in_mapping, shell_var_unsafe
from .github_actions_engine import _BRANCH_REFS
from .secret_detection_redaction import is_secret_name, looks_like_secret_value
from .yaml_lite_parser_stdlib_line_tracking import LDict, as_list, line_of, truthy

_RX_AZ_MACRO = re.compile(
    r"\$\((Build\.SourceBranch(?:Name)?|Build\.SourceVersionMessage|System\.PullRequest\.SourceBranch|"
    r"System\.PullRequest\.SourceRepositoryURI|System\.PullRequest\.PullRequestTitle|"
    r"Build\.RequestedFor(?:Email)?|Build\.SourceVersionAuthor|System\.PullRequest\.SourceBranchName)\)", re.I)


_AZ_SCRIPT_KEYS = ("script", "bash", "pwsh", "powershell")


def _az_steps_of(node: Any, out: List[Tuple[str, Any]], job: str = "") -> None:
    if isinstance(node, dict):
        for st in as_list(node.get("steps")):
            out.append((job, st))
        for jb in as_list(node.get("jobs")):
            if isinstance(jb, dict):
                jn = str(jb.get("job", jb.get("deployment", job or "job")))
                _az_steps_of(jb, out, jn)
                strat = jb.get("strategy")
                if isinstance(strat, dict):
                    for _sk, sv in strat.items():
                        if isinstance(sv, dict):
                            for _ph, pv in sv.items():
                                if isinstance(pv, dict):
                                    _az_steps_of(pv, out, jn)
        for sg in as_list(node.get("stages")):
            if isinstance(sg, dict):
                _az_steps_of(sg, out, str(sg.get("stage", job)))


def _az_pools(node: Any, out: List[Any]) -> None:
    if isinstance(node, dict):
        if "pool" in node:
            out.append(node["pool"])
        for k in ("jobs", "stages"):
            for x in as_list(node.get(k)):
                _az_pools(x, out)


def _az_vars(ctx: FileContext, node: Any) -> None:
    if isinstance(node, dict):
        v = node.get("variables")
        if v is not None:
            secret_literal_in_mapping(ctx, v, "AZ-001", "")
            pairs: List[Tuple[str, Any, int]] = []
            if isinstance(v, dict):
                pairs = [(str(k), x, v.kline(k) if isinstance(v, LDict) else 0) for k, x in v.items()]
            else:
                pairs = [(str(i.get("name")), i.get("value"), line_of(i.get("value")))
                         for i in as_list(v) if isinstance(i, dict) and "name" in i]
            for k, x, ln in pairs:
                if k.lower() in ("system.debug", "agent.diagnostic") and truthy(x):
                    ctx.add("AZ-007", ln, f"{k}: {x}")
        for k in ("jobs", "stages"):
            for x in as_list(node.get(k)):
                _az_vars(ctx, x)


def analyze_azure(ctx: FileContext, doc: Any) -> None:
    if not isinstance(doc, dict):
        return
    _az_vars(ctx, doc)
    res = doc.get("resources") if isinstance(doc.get("resources"), dict) else {}
    for rp in as_list(res.get("repositories")):
        if isinstance(rp, dict) and str(rp.get("type", "")).lower() in ("github", "git", "bitbucket", "githubenterprise"):
            ref = str(rp.get("ref", ""))
            if not ref or ref.startswith("refs/heads/") or ref.lower() in _BRANCH_REFS:
                ctx.add("AZ-004", rp.line if isinstance(rp, LDict) else 0,
                        f"repository: {rp.get('repository')} ({rp.get('name')}) ref: {ref or '<default>'}")
    for ct in as_list(res.get("containers")):
        if isinstance(ct, dict) and isinstance(ct.get("image"), str):
            why = image_unpinned(ct["image"])
            if why and why != "tag without digest":
                ctx.add("AZ-003", line_of(ct["image"]), f"image: {ct['image']}", why + ".")
    def _job_containers(node: Any) -> None:
        if isinstance(node, dict):
            c = node.get("container")
            img = c.get("image") if isinstance(c, dict) else c
            if isinstance(img, str) and ":" in img or isinstance(img, str) and "/" in img:
                why = image_unpinned(img)
                if why and why != "tag without digest":
                    ctx.add("AZ-003", line_of(img), f"container: {img}", why + ".")
            for k in ("jobs", "stages"):
                for x in as_list(node.get(k)):
                    _job_containers(x)
    _job_containers(doc)
    pr = doc.get("pr")
    pr_enabled = pr is not None and not (isinstance(pr, str) and pr.strip().lower() == "none")
    if pr_enabled:
        pools: List[Any] = []
        _az_pools(doc, pools)
        for p in pools:
            if isinstance(p, str) and p.strip() and "azure pipelines" not in p.lower():
                ctx.add("AZ-006", line_of(p), f"pool: {p}", "PR builds run on a self-hosted pool.")
            elif isinstance(p, dict) and "vmImage" not in p and p.get("name") and \
                    "azure pipelines" not in str(p.get("name")).lower():
                ctx.add("AZ-006", line_of(p.get("name")), f"pool: {p.get('name')}",
                        "PR builds run on a self-hosted pool.")
    steps: List[Tuple[str, Any]] = []
    _az_steps_of(doc, steps)
    for job, st in steps:
        if not isinstance(st, dict):
            continue
        if "checkout" in st and truthy(st.get("persistCredentials")):
            ctx.add("AZ-005", st.kline("persistCredentials") if isinstance(st, LDict) else 0,
                    "persistCredentials: true", "", job)
        scripts: List[Any] = [st.get(k) for k in _AZ_SCRIPT_KEYS if isinstance(st.get(k), str)]
        inputs = st.get("inputs") if isinstance(st.get("inputs"), dict) else {}
        for k in ("script", "inlineScript", "Inline", "arguments"):
            if isinstance(inputs.get(k), str):
                scripts.append(inputs[k])
        for k, v in inputs.items():
            if is_secret_name(str(k)) and isinstance(v, str) and looks_like_secret_value(v):
                ctx.add("AZ-001", line_of(v), f"{k}: {v}", "Task input holds a literal credential.", job)
        secret_literal_in_mapping(ctx, st.get("env"), "AZ-001", job, "step env")
        lines = script_lines(scripts)
        analyze_shell(ctx, lines, job)
        for no, ln in lines:
            m = _RX_AZ_MACRO.search(ln)
            if m:
                ctx.add("AZ-002", no, ln.strip(), f"$({m.group(1)}) is expanded before the shell runs.", job)
            if "##vso[task.setvariable" in ln.lower() and (m or shell_var_unsafe(
                    ln.replace("echo", "eval"), ["BUILD_SOURCEBRANCH", "BUILD_SOURCEVERSIONMESSAGE",
                                                 "SYSTEM_PULLREQUEST_SOURCEBRANCH"])):
                ctx.add("AZ-008", no, ln.strip(), "Untrusted value feeds a logging command.", job)
    scan_literal_secrets(ctx, doc)
