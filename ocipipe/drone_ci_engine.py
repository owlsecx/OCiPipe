from __future__ import annotations

from typing import Any, Dict, Set, Tuple

from .findings_suppressions_file_context import FileContext, script_lines
from .generic_shell_analyzer import analyze_shell, image_unpinned, scan_literal_secrets, secret_literal_in_mapping, shell_var_unsafe
from .yaml_lite_parser_stdlib_line_tracking import LDict, as_list, flat_strings, line_of, truthy

_DRONE_UNTRUSTED = ["DRONE_COMMIT_MESSAGE", "DRONE_PULL_REQUEST_TITLE", "DRONE_BRANCH",
                    "DRONE_COMMIT_BRANCH", "DRONE_SOURCE_BRANCH", "DRONE_TAG",
                    "DRONE_COMMIT_AUTHOR", "DRONE_COMMIT_AUTHOR_NAME", "DRONE_COMMIT_AUTHOR_EMAIL",
                    "DRONE_COMMIT_REF", "CI_COMMIT_MESSAGE", "DRONE_PULL_REQUEST_TITLE"]


_DANGEROUS_HOST = ("/var/run/docker.sock", "/", "/etc", "/root", "/home", "/proc", "/sys", "/var/lib/docker")


def _drone_events(when: Any) -> Tuple[Set[str], Set[str]]:
    inc: Set[str] = set()
    exc: Set[str] = set()
    if not isinstance(when, dict):
        return inc, exc
    ev = when.get("event")
    if isinstance(ev, dict):
        inc.update(str(x) for x in flat_strings(ev.get("include")))
        exc.update(str(x) for x in flat_strings(ev.get("exclude")))
    else:
        inc.update(str(x) for x in flat_strings(ev))
    return inc, exc


def analyze_drone(ctx: FileContext, doc: Any) -> None:
    if not isinstance(doc, dict):
        return
    if str(doc.get("kind", "pipeline")) in ("secret", "signature", "template"):
        return
    host_vols: Dict[str, str] = {}
    for v in as_list(doc.get("volumes")):
        if isinstance(v, dict) and isinstance(v.get("host"), dict):
            host_vols[str(v.get("name"))] = str(v["host"].get("path", ""))
    t_inc, t_exc = _drone_events(doc.get("trigger"))
    for section_name in ("steps", "services"):
        for st in as_list(doc.get(section_name)):
            if not isinstance(st, dict):
                continue
            name = str(st.get("name", section_name))
            sl = st.line if isinstance(st, LDict) else 0
            img = st.get("image")
            if isinstance(img, str):
                why = image_unpinned(img)
                if why and why != "tag without digest":
                    ctx.add("DR-002", line_of(img), f"image: {img}", why + ".", name)
            if truthy(st.get("privileged")):
                ctx.add("DR-001", st.kline("privileged") if isinstance(st, LDict) else sl,
                        "privileged: true", "", name)
            for vol in as_list(st.get("volumes")):
                if isinstance(vol, dict) and str(vol.get("name")) in host_vols:
                    hp = host_vols[str(vol.get("name"))]
                    sev = None if hp.rstrip("/") in ("/var/run/docker.sock", "") or hp == "/" else "high"
                    if hp in _DANGEROUS_HOST or sev:
                        ctx.add("DR-004", line_of(vol.get("name"), sl), f"host path {hp} → {vol.get('path')}",
                                "", name, severity=sev)
            uses_secret = False
            for key in ("environment", "settings"):
                m = st.get(key)
                if isinstance(m, dict):
                    secret_literal_in_mapping(ctx, m, "DR-003", name, key)
                    if any(isinstance(x, dict) and "from_secret" in x for x in m.values()):
                        uses_secret = True
            lines = script_lines(st.get("commands"))
            analyze_shell(ctx, lines, name)
            for no, ln in lines:
                bad = shell_var_unsafe(ln, _DRONE_UNTRUSTED, dollar_brace_only=True)
                if bad:
                    ctx.add("DR-005", no, ln.strip(), f"${{{bad}}} is substituted before the shell parses it.", name)
            if uses_secret:
                s_inc, s_exc = _drone_events(st.get("when"))
                inc = s_inc or t_inc
                exc = s_exc | t_exc
                allows_pr = ("pull_request" in inc) or (not inc and "pull_request" not in exc)
                if allows_pr:
                    ctx.add("DR-006", sl, f"step {name} (from_secret)",
                            "Step with secrets is not excluded from pull_request events.", name)
    scan_literal_secrets(ctx, doc)
