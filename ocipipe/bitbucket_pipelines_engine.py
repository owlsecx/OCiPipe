from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .findings_suppressions_file_context import FileContext, script_lines
from .generic_shell_analyzer import analyze_shell, image_unpinned, scan_literal_secrets, secret_literal_in_mapping, shell_var_unsafe
from .gitlab_ci_engine import _deep_merge
from .yaml_lite_parser_stdlib_line_tracking import LDict, as_list, flat_strings, line_of, truthy

_BB_UNTRUSTED_VARS = ["BITBUCKET_BRANCH", "BITBUCKET_TAG", "BITBUCKET_BOOKMARK",
                      "BITBUCKET_PR_SOURCE_BRANCH"]


def _bb_collect_steps(node: Any, kind: str, out: List[Tuple[str, Dict[str, Any]]]) -> None:
    for it in as_list(node):
        if not isinstance(it, dict):
            continue
        if isinstance(it.get("step"), dict):
            out.append((kind, it["step"]))
        if "parallel" in it:
            par = it["parallel"]
            if isinstance(par, dict):
                par = par.get("steps")
            _bb_collect_steps(par, kind, out)
        if isinstance(it.get("stage"), dict):
            st = it["stage"]
            for s in as_list(st.get("steps")):
                if isinstance(s, dict) and isinstance(s.get("step"), dict):
                    step = _deep_merge(LDict(), s["step"])
                    if "deployment" in st and "deployment" not in step:
                        step["deployment"] = st["deployment"]
                    out.append((kind, step))


def _bb_image(ctx: FileContext, img: Any, job: str) -> None:
    name = img.get("name") if isinstance(img, dict) else img
    if isinstance(name, str) and name.strip():
        why = image_unpinned(name)
        if why and why != "tag without digest":
            ctx.add("BB-003", line_of(name), f"image: {name}", why + ".", job)


def analyze_bitbucket(ctx: FileContext, doc: Any) -> None:
    if not isinstance(doc, dict):
        return
    if "image" in doc:
        _bb_image(ctx, doc["image"], "")
    defs = doc.get("definitions") if isinstance(doc.get("definitions"), dict) else {}
    svcs = defs.get("services") if isinstance(defs.get("services"), dict) else {}
    for sn, sd in svcs.items():
        if not isinstance(sd, dict):
            continue
        if truthy(sd.get("privileged")):
            ctx.add("BB-001", sd.kline("privileged") if isinstance(sd, LDict) else 0,
                    f"services.{sn}.privileged: true", "", f"service:{sn}")
        if "image" in sd:
            _bb_image(ctx, sd["image"], f"service:{sn}")
        secret_literal_in_mapping(ctx, sd.get("variables"), "BB-002", f"service:{sn}")
    pipes = doc.get("pipelines") if isinstance(doc.get("pipelines"), dict) else {}
    steps: List[Tuple[str, Dict[str, Any]]] = []
    for kind, node in pipes.items():
        if kind == "default":
            _bb_collect_steps(node, "default", steps)
        elif isinstance(node, dict):
            for _pat, sub in node.items():
                _bb_collect_steps(sub, str(kind), steps)
    for kind, st in steps:
        name = str(st.get("name", "step"))
        sline = st.line if isinstance(st, LDict) else 0
        if "image" in st:
            _bb_image(ctx, st["image"], name)
        if truthy(st.get("privileged")):
            ctx.add("BB-001", st.kline("privileged") if isinstance(st, LDict) else sline,
                    "privileged: true", "", name)
        lines = script_lines([x for x in as_list(st.get("script")) if isinstance(x, str)]) + \
            script_lines([x for x in as_list(st.get("after-script")) if isinstance(x, str)])
        analyze_shell(ctx, lines, name)
        for no, ln in lines:
            bad = shell_var_unsafe(ln, _BB_UNTRUSTED_VARS)
            if bad:
                ctx.add("BB-004", no, ln.strip(), f"${bad} reaches an evaluating construct.", name)
        for it in as_list(st.get("script")) + as_list(st.get("after-script")):
            if isinstance(it, dict) and "pipe" in it:
                pipe = str(it.get("pipe", ""))
                pl = line_of(it.get("pipe"))
                if pipe.startswith("docker://"):
                    why = image_unpinned(pipe)
                    if why and why != "tag without digest":
                        ctx.add("BB-003", pl, f"pipe: {pipe}", why + ".", name)
                elif ":" not in pipe or pipe.endswith(":latest"):
                    ctx.add("BB-003", pl, f"pipe: {pipe}", "pipe without a fixed version.", name)
                secret_literal_in_mapping(ctx, it.get("variables"), "BB-002", name, "pipe variables")
        dep = str(st.get("deployment", "")).strip()
        if dep and kind == "pull-requests":
            ctx.add("BB-005", st.kline("deployment") if isinstance(st, LDict) else sline,
                    f"deployment: {dep}", "Deployment variables reachable from PR code.", name)
        ro = [str(x).lower() for x in flat_strings(st.get("runs-on"))]
        if kind == "pull-requests" and any("self.hosted" in x or "self-hosted" in x for x in ro):
            ctx.add("BB-006", st.kline("runs-on") if isinstance(st, LDict) else sline,
                    "runs-on: " + ", ".join(ro), "", name)
        if dep.lower() in ("production", "prod", "live") and str(st.get("trigger", "")).strip() != "manual":
            ctx.add("BB-007", st.kline("deployment") if isinstance(st, LDict) else sline,
                    f"deployment: {dep}", "", name)
    scan_literal_secrets(ctx, doc)
