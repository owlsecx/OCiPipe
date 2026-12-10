from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .findings_suppressions_file_context import FileContext, script_lines
from .generic_shell_analyzer import _RX_PRIVILEGED, analyze_shell, image_unpinned, scan_literal_secrets, secret_literal_in_mapping
from .rule_registry import GHA_COMPROMISED
from .yaml_lite_parser_stdlib_line_tracking import LDict, LStr, as_list, line_of, truthy

_GHA_UNTRUSTED = [
    r"github\.event\.issue\.(?:title|body)",
    r"github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)",
    r"github\.event\.(?:comment|review|review_comment)\.body", r"github\.event\.discussion\.(?:title|body)",
    r"github\.event\.pages\[?.*?\]?\.page_name",
    r"github\.event\.commits(?:\[[^\]]*\]|\.\*)?\.(?:message|author\.(?:email|name))",
    r"github\.event\.head_commit\.(?:message|author\.(?:email|name))",
    r"github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name)))",
    r"github\.event\.workflow_run\.pull_requests(?:\[[^\]]*\]|\.\*)?\.head\.ref",
    r"github\.event\.release\.(?:name|body)",
    r"github\.event\.(?:issue|pull_request)\.(?:labels(?:\[[^\]]*\]|\.\*)?\.name)", r"github\.head_ref",
    r"github\.event\.check_suite\.head_branch", r"github\.event\.merge_group\.head_commit\.message",
]


_RX_GHA_UNTRUSTED = re.compile(r"(?:" + "|".join(_GHA_UNTRUSTED) + r")")


_RX_GHA_INPUT = re.compile(r"\b(?:github\.event\.inputs|inputs)\.[\w\-]+")


_RX_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)


_RX_SECRET_EXPR = re.compile(r"\bsecrets\.([\w\-]+)|\bsecrets\[['\"]([\w\-]+)['\"]\]")


_RX_GITHUB_ENV = re.compile(r">>?\s*[\"']?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\b\}?|"
                            r"\$env:GITHUB_(?:ENV|PATH)|Out-File[^\n]*GITHUB_(?:ENV|PATH)")


_RX_GITHUB_OUTPUT = re.compile(r">>?\s*[\"']?\$\{?GITHUB_OUTPUT\b\}?|\$env:GITHUB_OUTPUT")


_RX_DEPRECATED_CMD = re.compile(r"::(set-output|save-state|set-env|add-path)\b")


_PRIV_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment", "issues",
                  "discussion", "discussion_comment", "pull_request_review_comment"}


_PUBLIC_PR_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment",
                       "pull_request_review", "pull_request_review_comment", "discussion",
                       "discussion_comment", "issues", "fork", "watch", "workflow_run"}


_BRANCH_REFS = {"main", "master", "dev", "develop", "trunk", "head", "latest", "next",
                "release", "stable", "nightly", "canary"}


def gha_triggers(doc: Dict[str, Any]) -> Tuple[Set[str], Dict[str, Any]]:
    on = doc.get("on", doc.get(True, doc.get("true")))
    out: Set[str] = set()
    cfg: Dict[str, Any] = {}
    if isinstance(on, str):
        out.add(on.strip())
    elif isinstance(on, list):
        out.update(str(x).strip() for x in on)
    elif isinstance(on, dict):
        for k, v in on.items():
            out.add(str(k))
            cfg[str(k)] = v
    return out, cfg


def _expr_untrusted(text: str) -> List[str]:
    hits: List[str] = []
    for m in _RX_EXPR.finditer(text):
        inner = m.group(1)
        if _RX_GHA_UNTRUSTED.search(inner):
            hits.append(m.group(0))
    return hits


def _env_names_referenced(text: str, names: Set[str]) -> Set[str]:
    out: Set[str] = set()
    for n in names:
        if re.search(r"\$\{?" + re.escape(n) + r"\b|\$env:" + re.escape(n) + r"\b|process\.env\." + re.escape(n), text):
            out.add(n)
    return out


def _merge_env(*envs: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for e in envs:
        if isinstance(e, dict):
            out.update(e)
    return out


def _tainted_env(env: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    """Return (untrusted env var names, secret-bearing env var names)."""
    unt: Set[str] = set()
    sec: Set[str] = set()
    for k, v in env.items():
        if not isinstance(v, str):
            continue
        if _expr_untrusted(v):
            unt.add(str(k))
        if _RX_SECRET_EXPR.search(v):
            sec.add(str(k))
    return unt, sec


def _runs_on_self_hosted(ro: Any) -> bool:
    if isinstance(ro, dict):
        if "group" in ro:
            return True
        ro = ro.get("labels", [])
    labels = [str(x).lower() for x in as_list(ro)]
    if any("self-hosted" in x or "self_hosted" in x for x in labels):
        return True
    gh_hosted = re.compile(r"^(ubuntu|windows|macos)-|^\$\{\{")
    return bool(labels) and not any(gh_hosted.match(x) for x in labels) and \
        any(x in ("linux", "x64", "arm64", "gpu") for x in labels)


def _uses_parts(uses: str) -> Tuple[str, str, str]:
    """Split owner/repo[/path]@ref into (action, path, ref)."""
    u = uses.strip()
    ref = ""
    if "@" in u:
        u, ref = u.rsplit("@", 1)
    parts = u.split("/")
    action = "/".join(parts[:2]).lower()
    path = "/".join(parts[2:])
    return action, path, ref


def _check_uses(ctx: FileContext, uses: LStr, job: str, trusted_orgs: Set[str],
                reusable: bool = False) -> None:
    u = str(uses).strip()
    ln = line_of(uses)
    if not u or u.startswith("./") or u.startswith(".\\"):
        return
    if u.startswith("docker://"):
        why = image_unpinned(u)
        if why:
            ctx.add("GHA-011", ln, f"uses: {u}", f"docker action image: {why}.", job)
        return
    action, path, ref = _uses_parts(u)
    owner = action.split("/")[0]
    is_sha = bool(re.fullmatch(r"[0-9a-fA-F]{40}", ref))
    if is_sha:
        return
    if action in GHA_COMPROMISED:
        ctx.add("GHA-023", ln, f"uses: {u}",
                f"{action} was compromised in a public supply-chain incident.", job)
        return
    if reusable or ".github/workflows/" in path:
        ctx.add("GHA-028", ln, f"uses: {u}", f"reusable workflow pinned to '{ref or '<none>'}'.", job)
        return
    if not ref or ref.lower() in _BRANCH_REFS or not re.search(r"\d", ref):
        ctx.add("GHA-010", ln, f"uses: {u}", f"ref '{ref or '<none>'}' is a moving branch.", job)
        return
    sev = "low" if owner in trusted_orgs else None
    ctx.add("GHA-009", ln, f"uses: {u}",
            f"ref '{ref}' is a mutable tag" + (" (first-party org)" if sev else " (third-party action)") + ".",
            job, severity=sev)


def _perm_has_write(p: Any) -> bool:
    if isinstance(p, str):
        return p.strip() in ("write-all", "write")
    if isinstance(p, dict):
        return any(isinstance(v, str) and v.strip() == "write" for v in p.values())
    return False


_RX_PR_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/|"
    r"pull_request\.merge_commit_sha|github\.event\.number|github\.event\.issue\.number|"
    r"head\.repo\.full_name|steps\.[\w\-]+\.outputs\.(?:head_?sha|head_?ref|sha|ref|pr)")


_RX_WR_HEAD_REF = re.compile(r"github\.event\.workflow_run\.head_(?:sha|branch)|workflow_run\.head_repository")


_RX_SHELL_PR_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/|"
                                   r"\bgit\s+checkout\b[^\n]*(?:\$\{\{[^}]*(?:head|pull_request)[^}]*\}\}|FETCH_HEAD|pr-)")


_RX_AUTH_GATE = re.compile(r"author_association|github\.actor\s*==|github\.triggering_actor\s*==|"
                           r"github\.event\.sender\.login\s*==|permission|is_collaborator|"
                           r"contains\(\s*github\.event\.(?:issue|pull_request)\.labels", re.I)


_RX_BUILDISH = re.compile(r"\b(?:npm|yarn|pnpm|make|mvn|gradle|pip|poetry|cargo|go\s+(?:build|test)|"
                          r"pytest|tox|bundle|rake|dotnet|composer|\./[\w\-]+\.sh)\b")


def analyze_github(ctx: FileContext, doc: Any) -> None:
    if not isinstance(doc, dict):
        return
    trusted_orgs = {x.strip().lower() for x in str(CONFIG.get("trusted_orgs", "")).split(",") if x.strip()}
    # composite action metadata (action.yml)
    runs = doc.get("runs")
    if isinstance(runs, dict) and "jobs" not in doc:
        steps = as_list(runs.get("steps"))
        if str(runs.get("using", "")).lower() == "composite":
            _gha_steps(ctx, steps, "composite", set(), {}, set(), {}, trusted_orgs, composite=True)
        img = runs.get("image")
        if isinstance(img, str) and img.startswith("docker://"):
            why = image_unpinned(img)
            if why:
                ctx.add("GHA-011", line_of(img), f"image: {img}", f"action image: {why}.", "action")
        scan_literal_secrets(ctx, doc)
        return
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return
    triggers, tcfg = gha_triggers(doc)
    priv = triggers & _PRIV_TRIGGERS
    on_line = doc.kline("on") if isinstance(doc, LDict) else 1
    top_perm = doc.get("permissions")
    top_env = doc.get("env") if isinstance(doc.get("env"), dict) else {}

    # ── workflow-level checks ─────────────────────────────
    if isinstance(top_perm, str) and top_perm.strip() == "write-all":
        ctx.add("GHA-006", doc.kline("permissions"), "permissions: write-all", "Workflow-wide write-all.")
    only_call = triggers and triggers <= {"workflow_call"}
    if top_perm is None and not only_call:
        missing = [j for j, jd in jobs.items() if isinstance(jd, dict) and "permissions" not in jd]
        if missing:
            ctx.add("GHA-007", on_line or 1, "permissions: <not set>",
                    f"No top-level permissions and {len(missing)} job(s) without permissions: "
                    + ", ".join(str(m) for m in missing[:6]))
    if priv and _perm_has_write(top_perm) and not (isinstance(top_perm, str) and top_perm.strip() == "write-all"):
        ctx.add("GHA-008", doc.kline("permissions"), "permissions: (write scopes)",
                "Untrusted trigger(s): " + ", ".join(sorted(priv)))
    for k, v in top_env.items():
        if str(k).upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and truthy(v):
            ctx.add("GHA-016", top_env.kline(k) if isinstance(top_env, LDict) else 0, f"{k}: {v}")
    secret_literal_in_mapping(ctx, top_env, "GEN-002", "", "workflow env")

    # ── taint propagation across jobs (two passes) ─────────
    tainted_job_outputs: Dict[str, Set[str]] = {}
    for _pass in range(2):
        for jname, jd in jobs.items():
            if not isinstance(jd, dict):
                continue
            touts = _gha_job_taint(jd, top_env, tainted_job_outputs)
            if touts:
                tainted_job_outputs.setdefault(str(jname), set()).update(touts)

    for jname, jd in jobs.items():
        if not isinstance(jd, dict):
            continue
        jn = str(jname)
        jline = jobs.kline(jname) if isinstance(jobs, LDict) else 0
        jperm = jd.get("permissions")
        if isinstance(jperm, str) and jperm.strip() == "write-all":
            ctx.add("GHA-006", jd.kline("permissions"), "permissions: write-all", "Job-level write-all.", jn)
        elif priv and _perm_has_write(jperm):
            ctx.add("GHA-008", jd.kline("permissions"), "permissions: (write scopes)",
                    "Untrusted trigger(s): " + ", ".join(sorted(priv)), jn)
        ro = jd.get("runs-on")
        if ro is not None and _runs_on_self_hosted(ro) and triggers & _PUBLIC_PR_TRIGGERS:
            ctx.add("GHA-012", jd.kline("runs-on"), "runs-on: " + ", ".join(str(x) for x in as_list(ro)),
                    "Triggers: " + ", ".join(sorted(triggers & _PUBLIC_PR_TRIGGERS)), jn)
        # reusable workflow call
        if "uses" in jd:
            _check_uses(ctx, jd["uses"], jn, trusted_orgs, reusable=True)
            sec = jd.get("secrets")
            if isinstance(sec, str) and sec.strip() == "inherit":
                ctx.add("GHA-015", jd.kline("secrets"), "secrets: inherit", "", jn)
            continue
        if "timeout-minutes" not in jd:
            ctx.add("GHA-026", jline, f"{jn}: (no timeout-minutes)", "", jn)
        cont = jd.get("container")
        img = cont.get("image") if isinstance(cont, dict) else cont
        if isinstance(img, str) and img.strip():
            why = image_unpinned(img)
            if why:
                ctx.add("GHA-011", line_of(img, jd.kline("container")), f"container: {img}", why + ".", jn)
        if isinstance(cont, dict):
            opts = str(cont.get("options", ""))
            if _RX_PRIVILEGED.search(opts):
                ctx.add("GEN-008", line_of(cont.get("options")), f"options: {opts}", "", jn)
        svcs = jd.get("services")
        if isinstance(svcs, dict):
            for sname, sd in svcs.items():
                simg = sd.get("image") if isinstance(sd, dict) else sd
                if isinstance(simg, str):
                    why = image_unpinned(simg)
                    if why:
                        ctx.add("GHA-011", line_of(simg), f"services.{sname}: {simg}", why + ".", jn)
        jenv = jd.get("env") if isinstance(jd.get("env"), dict) else {}
        for k, v in jenv.items():
            if str(k).upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and truthy(v):
                ctx.add("GHA-016", jenv.kline(k) if isinstance(jenv, LDict) else 0, f"{k}: {v}", "", jn)
        secret_literal_in_mapping(ctx, jenv, "GEN-002", jn, "job env")
        steps = as_list(jd.get("steps"))
        tainted_outs = _gha_step_output_taint(steps, _merge_env(top_env, jenv), tainted_job_outputs)
        _gha_steps(ctx, steps, jn, triggers, _merge_env(top_env, jenv), priv,
                   tainted_job_outputs, trusted_orgs, step_taint=tainted_outs,
                   job_if=str(jd.get("if", "")), job_line=jline)
    scan_literal_secrets(ctx, doc)


def _gha_step_output_taint(steps: List[Any], env: Dict[str, Any],
                           tjo: Dict[str, Set[str]]) -> Dict[str, Set[str]]:
    """Find step outputs written from untrusted data: {step_id: {output names}}."""
    out: Dict[str, Set[str]] = {}
    for st in steps:
        if not isinstance(st, dict):
            continue
        sid = str(st.get("id", ""))
        run = st.get("run")
        if not sid or not isinstance(run, str):
            continue
        senv = _merge_env(env, st.get("env") if isinstance(st.get("env"), dict) else {})
        unt, _ = _tainted_env(senv)
        for _no, ln in script_lines(run):
            dirty = bool(_expr_untrusted(ln)) or bool(_env_names_referenced(ln, unt)) or \
                _tainted_refs(ln, out, tjo, set())
            if not dirty:
                continue
            if _RX_GITHUB_OUTPUT.search(ln) or "::set-output" in ln:
                for m in re.finditer(r"(?:name=)?([A-Za-z_][\w\-]*)=", ln):
                    out.setdefault(sid, set()).add(m.group(1))
                m2 = re.search(r"::set-output name=([\w\-]+)::", ln)
                if m2:
                    out.setdefault(sid, set()).add(m2.group(1))
    return out


def _tainted_refs(text: str, step_taint: Dict[str, Set[str]], tjo: Dict[str, Set[str]],
                  tainted_env: Set[str]) -> List[str]:
    hits: List[str] = []
    for m in _RX_EXPR.finditer(text):
        inner = m.group(1)
        for sm in re.finditer(r"steps\.([\w\-]+)\.outputs\.([\w\-]+)", inner):
            if sm.group(2) in step_taint.get(sm.group(1), set()):
                hits.append(m.group(0))
        for nm in re.finditer(r"needs\.([\w\-]+)\.outputs\.([\w\-]+)", inner):
            if nm.group(2) in tjo.get(nm.group(1), set()):
                hits.append(m.group(0))
        for em in re.finditer(r"\benv\.([\w\-]+)", inner):
            if em.group(1) in tainted_env:
                hits.append(m.group(0))
    return hits


def _gha_job_taint(jd: Dict[str, Any], top_env: Dict[str, Any],
                   tjo: Dict[str, Set[str]]) -> Set[str]:
    outs = jd.get("outputs")
    if not isinstance(outs, dict):
        return set()
    jenv = _merge_env(top_env, jd.get("env") if isinstance(jd.get("env"), dict) else {})
    st = _gha_step_output_taint(as_list(jd.get("steps")), jenv, tjo)
    res: Set[str] = set()
    for k, v in outs.items():
        if isinstance(v, str) and (_expr_untrusted(v) or _tainted_refs(v, st, tjo, set())):
            res.add(str(k))
    return res


def _gha_steps(ctx: FileContext, steps: List[Any], job: str, triggers: Set[str],
               env: Dict[str, Any], priv: Set[str], tjo: Dict[str, Set[str]],
               trusted_orgs: Set[str], step_taint: Optional[Dict[str, Set[str]]] = None,
               composite: bool = False, job_if: str = "", job_line: int = 0) -> None:
    step_taint = step_taint or {}
    checkout_untrusted = False
    has_secret_use = False
    has_build = False
    checkout_persist: List[int] = []
    upload_ws = False
    for st in steps:
        if not isinstance(st, dict):
            continue
        senv_raw = st.get("env") if isinstance(st.get("env"), dict) else {}
        senv = _merge_env(env, senv_raw)
        unt_env, sec_env = _tainted_env(senv)
        for k, v in senv_raw.items():
            if str(k).upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and truthy(v):
                ctx.add("GHA-016", senv_raw.kline(k) if isinstance(senv_raw, LDict) else 0, f"{k}: {v}", "", job)
        secret_literal_in_mapping(ctx, senv_raw, "GEN-002", job, "step env")
        if sec_env or any(isinstance(v, str) and _RX_SECRET_EXPR.search(v)
                          for v in (st.get("with") or {}).values() if isinstance(st.get("with"), dict)):
            has_secret_use = True
        uses = st.get("uses")
        withs = st.get("with") if isinstance(st.get("with"), dict) else {}
        sif = str(st.get("if", "")) + " " + job_if
        if isinstance(uses, str):
            _check_uses(ctx, uses, job, trusted_orgs)
            action, _p, _ref = _uses_parts(str(uses))
            uline = line_of(uses)
            if action == "actions/checkout":
                ref = str(withs.get("ref", "")) + " " + str(withs.get("repository", ""))
                if "pull_request_target" in triggers and _RX_PR_HEAD_REF.search(ref):
                    checkout_untrusted = True
                    ctx.add("GHA-001", line_of(withs.get("ref") or withs.get("repository"), uline),
                            f"ref: {withs.get('ref', withs.get('repository', ''))}",
                            "PR head code runs in a privileged pull_request_target context.", job)
                if "workflow_run" in triggers and _RX_WR_HEAD_REF.search(ref):
                    checkout_untrusted = True
                    ctx.add("GHA-025", line_of(withs.get("ref") or withs.get("repository"), uline),
                            f"ref: {withs.get('ref', '')}", "", job)
                if triggers & {"issue_comment", "issues"} and _RX_PR_HEAD_REF.search(ref) \
                        and not _RX_AUTH_GATE.search(sif):
                    checkout_untrusted = True
                    ctx.add("GHA-021", uline, f"ref: {withs.get('ref', '')}",
                            "No author_association / actor gate on the job or step.", job)
                pc = withs.get("persist-credentials")
                if not (isinstance(pc, str) and pc.strip().lower() == "false"):
                    checkout_persist.append(uline)
            elif action in ("actions/download-artifact", "dawidd6/action-download-artifact",
                            "bettermarks/action-artifact-download") and "workflow_run" in triggers:
                if action != "actions/download-artifact" or "run-id" in withs or "github-token" in withs:
                    ctx.add("GHA-003", uline, f"uses: {uses}",
                            "Artifact from the triggering (possibly fork) run is consumed with privileges.", job)
            elif action == "actions/upload-artifact":
                for p in str(withs.get("path", "")).split("\n"):
                    if p.strip() in (".", "./", "${{ github.workspace }}", "*", "**", "./**"):
                        upload_ws = True
                        ctx.add("GHA-020", line_of(withs.get("path"), uline), f"path: {p.strip()}", "", job)
            elif action == "actions/github-script":
                script = withs.get("script")
                if isinstance(script, str):
                    for no, ln in script_lines(script):
                        for hit in _expr_untrusted(ln):
                            ctx.add("GHA-005", no, ln.strip(), f"Untrusted expression {hit}.", job)
                        if "workflow_run" in triggers and re.search(r"listWorkflowRunArtifacts|downloadArtifact", ln):
                            ctx.add("GHA-003", no, ln.strip(), "Artifacts of the triggering run downloaded via API.", job)
            if (action == "actions/cache" or (action.startswith("actions/setup-") and "cache" in withs)) \
                    and triggers & {"pull_request_target", "workflow_run"}:
                ctx.add("GHA-019", uline, f"uses: {uses}",
                        "Triggers: " + ", ".join(sorted(triggers & {"pull_request_target", "workflow_run"})), job)
        run = st.get("run")
        if isinstance(run, str):
            lines = script_lines(run)
            analyze_shell(ctx, lines, job)
            for no, ln in lines:
                if _RX_BUILDISH.search(ln):
                    has_build = True
                if "pull_request_target" in triggers and _RX_SHELL_PR_CHECKOUT.search(ln):
                    checkout_untrusted = True
                    ctx.add("GHA-001", no, ln.strip(), "PR code fetched by shell in pull_request_target.", job)
                if triggers & {"issue_comment"} and _RX_SHELL_PR_CHECKOUT.search(ln) \
                        and not _RX_AUTH_GATE.search(sif):
                    ctx.add("GHA-021", no, ln.strip(), "Comment-triggered PR checkout without gate.", job)
                unt_hits = _expr_untrusted(ln)
                for hit in unt_hits:
                    sev = "critical" if priv else "high"
                    ctx.add("GHA-004", no, ln.strip(), f"Untrusted expression {hit} is expanded into the script.",
                            job, severity=sev)
                for m in _RX_EXPR.finditer(ln):
                    if _RX_GHA_INPUT.search(m.group(1)) and not _RX_GHA_UNTRUSTED.search(m.group(1)):
                        ctx.add("GHA-024", no, ln.strip(), f"Input {m.group(0)} expanded into the script.", job)
                        break
                tenv_names = {n for n in unt_env}
                for hit in _tainted_refs(ln, step_taint, tjo, tenv_names):
                    ctx.add("GHA-022", no, ln.strip(), f"Tainted value {hit} re-interpolated.", job)
                if _RX_GITHUB_ENV.search(ln):
                    refs = _env_names_referenced(ln, unt_env)
                    if unt_hits or refs or _tainted_refs(ln, step_taint, tjo, unt_env):
                        src = ", ".join(sorted(refs)) if refs else ", ".join(unt_hits)
                        ctx.add("GHA-017", no, ln.strip(), f"Untrusted data ({src}) written to the job environment.", job)
                dm = _RX_DEPRECATED_CMD.search(ln)
                if dm:
                    ctx.add("GHA-018", no, ln.strip(), f"::{dm.group(1)} is deprecated / unsafe.", job,
                            severity="high" if dm.group(1) in ("set-env", "add-path") else None)
                sec_refs = [m.group(1) or m.group(2) for m in _RX_SECRET_EXPR.finditer(ln)]
                sec_vars = _env_names_referenced(ln, sec_env)
                if sec_refs:
                    has_secret_use = True
                if (sec_refs or sec_vars) and re.search(r"\b(?:echo|printf|Write-Host|Write-Output|print|cat)\b|"
                                                        r"\btee\b|>>?\s*[\w\"'$/.]", ln) \
                        and not re.search(r"\|\s*[^\n]*(?:--password-stdin|login|gpg\s+--import|base64\s+-d[^\n]*>\s*[\w./~-]+key)", ln):
                    names = ", ".join(sorted(set(sec_refs) | sec_vars))
                    ctx.add("GHA-014", no, ln.strip(), f"Secret(s) {names} printed or written.", job)
        # step-level `with:` interpolation into scripts of other actions
        for wk, wv in withs.items():
            if wk in ("script",) or not isinstance(wv, str):
                continue
            if wk in ("run", "command", "commands", "args", "cmd", "shell-script") and _expr_untrusted(wv):
                ctx.add("GHA-004", line_of(wv), f"{wk}: {wv}", "Untrusted expression passed as a command input.", job,
                        severity="critical" if priv else "high")
    if checkout_persist:
        sev = "medium" if upload_ws or priv else None
        for ln in checkout_persist:
            ctx.add("GHA-013", ln, "actions/checkout (persist-credentials not false)", "", job, severity=sev)
    if "pull_request" in triggers and has_secret_use and has_build and not checkout_untrusted \
            and "pull_request_target" not in triggers:
        ctx.add("GHA-027", job_line, f"job {job}", "Secrets referenced in a job that builds PR code.", job)
    if "pull_request_target" in triggers and not checkout_untrusted and job_line:
        ctx.add("GHA-002", job_line, f"job {job} (pull_request_target)",
                "Review that no PR-controlled content is executed or interpolated.", job)
