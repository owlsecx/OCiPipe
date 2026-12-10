from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .findings_suppressions_file_context import FileContext, script_lines
from .generic_shell_analyzer import analyze_shell, image_unpinned, scan_literal_secrets, secret_literal_in_mapping, shell_var_unsafe
from .github_actions_engine import _BRANCH_REFS
from .yaml_lite_parser_stdlib_line_tracking import LDict, as_list, flat_strings, line_of, truthy

_GL_RESERVED = {"image", "services", "stages", "types", "before_script", "after_script",
                "variables", "cache", "include", "workflow", "default", "spec"}


_GL_UNTRUSTED_VARS = ["CI_MERGE_REQUEST_TITLE", "CI_MERGE_REQUEST_DESCRIPTION",
                      "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_COMMIT_MESSAGE",
                      "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION", "CI_COMMIT_BRANCH",
                      "CI_COMMIT_REF_NAME", "CI_COMMIT_TAG_MESSAGE", "CI_COMMIT_AUTHOR",
                      "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME", "CI_MERGE_REQUEST_LABELS"]


_RX_DEPLOY = re.compile(r"(?i)deploy|release|publish|prod|production|rollout|promote")


_RX_PROTECTED = re.compile(r"CI_COMMIT_REF_PROTECTED|CI_DEFAULT_BRANCH|CI_COMMIT_TAG\b|"
                           r"CI_COMMIT_BRANCH\s*==\s*[\"'](?:main|master|release)|"
                           r"CI_COMMIT_REF_NAME\s*==\s*[\"'](?:main|master)")


_RX_MR_EVENT = re.compile(r"merge_request_event|CI_MERGE_REQUEST_SOURCE_PROJECT|CI_MERGE_REQUEST_IID|"
                          r"external_pull_request_event")


_RX_SENSITIVE_ART = re.compile(r"(?i)(^|/)\.env(\.|$)|\.pem$|\.key$|id_rsa|id_ed25519|kubeconfig|\.kube(/|$)|"
                               r"(^|/)\.git/?$|credentials|\.npmrc$|\.pypirc$|\.docker/config|secrets?\.(ya?ml|json)$|"
                               r"\.tfstate$|\.p12$|\.pfx$|\.jks$")


_RX_SCAN_JOB = re.compile(r"(?i)sast|scan|secret[_\-]?detection|dependency|trivy|grype|semgrep|gitleaks|audit|"
                          r"container[_\-]?scanning|dast|license")


def _deep_merge(base: Dict[str, Any], over: Dict[str, Any]) -> LDict:
    out = LDict(getattr(over, "line", 0))
    out.klines.update(getattr(base, "klines", {}))
    for k, v in base.items():
        out[k] = v
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
        if isinstance(over, LDict):
            out.klines[k] = over.kline(k)
    return out


def gitlab_jobs(doc: Dict[str, Any]) -> Dict[str, LDict]:
    def resolve(name: str, depth: int = 0) -> Dict[str, Any]:
        jd = doc.get(name)
        if not isinstance(jd, dict) or depth > 8:
            return LDict()
        merged: Dict[str, Any] = LDict()
        for parent in flat_strings(jd.get("extends")):
            merged = _deep_merge(merged, resolve(str(parent), depth + 1))
        return _deep_merge(merged, jd)
    jobs: Dict[str, LDict] = {}
    for k, v in doc.items():
        if k in _GL_RESERVED or str(k).startswith(".") or not isinstance(v, dict):
            continue
        if not any(x in v for x in ("script", "trigger", "extends", "run", "stage", "image")):
            continue
        j = resolve(str(k))
        j.line = doc.kline(k) if isinstance(doc, LDict) else 0
        jobs[str(k)] = j  # type: ignore[assignment]
    return jobs


def _gl_image(ctx: FileContext, img: Any, job: str, rid: str = "GL-005") -> None:
    name = img.get("name") if isinstance(img, dict) else img
    if isinstance(name, str) and name.strip():
        why = image_unpinned(name)
        if why and why != "tag without digest":
            ctx.add(rid, line_of(name), f"image: {name}", why + ".", job)


def _gl_include(ctx: FileContext, inc: Any) -> None:
    for it in as_list(inc):
        if isinstance(it, str):
            s = it.strip()
            if s.startswith("http://"):
                ctx.add("GL-002", line_of(it), f"include: {s}")
            elif s.startswith("https://"):
                ctx.add("GL-003", line_of(it), f"include: {s}")
            continue
        if not isinstance(it, dict):
            continue
        ln = it.line if isinstance(it, LDict) else 0
        remote = it.get("remote")
        if isinstance(remote, str):
            if remote.startswith("http://"):
                ctx.add("GL-002", line_of(remote, ln), f"remote: {remote}")
            elif "integrity" not in it:
                ctx.add("GL-003", line_of(remote, ln), f"remote: {remote}")
        if "project" in it:
            ref = str(it.get("ref", ""))
            if not ref or ref.lower() in _BRANCH_REFS or not re.search(r"\d", ref):
                ctx.add("GL-004", line_of(it.get("project"), ln),
                        f"project: {it.get('project')} ref: {ref or '<default branch>'}")
        comp = it.get("component")
        if isinstance(comp, str):
            ref = comp.rsplit("@", 1)[1] if "@" in comp else ""
            if not ref or ref in ("~latest",) or ref.lower() in _BRANCH_REFS:
                ctx.add("GL-004", line_of(comp, ln), f"component: {comp}")


def _gl_vars(ctx: FileContext, variables: Any, job: str) -> Dict[str, str]:
    flat: Dict[str, str] = {}
    if not isinstance(variables, dict):
        return flat
    secret_literal_in_mapping(ctx, variables, "GL-001", job)
    for k, v in variables.items():
        val = v.get("value", "") if isinstance(v, dict) else v
        flat[str(k)] = str(val) if isinstance(val, str) else ""
        ln = variables.kline(k) if isinstance(variables, LDict) else 0
        if str(k) in ("CI_DEBUG_TRACE", "CI_DEBUG_SERVICES") and truthy(val):
            ctx.add("GL-012", ln, f"{k}: {val}", "", job)
        if str(k) == "GIT_SSL_NO_VERIFY" and (truthy(val) or str(val).strip() == "1"):
            ctx.add("GL-015", ln, f"{k}: {val}", "", job)
    return flat


def analyze_gitlab(ctx: FileContext, doc: Any) -> None:
    if not isinstance(doc, dict):
        return
    _gl_include(ctx, doc.get("include"))
    top_vars = _gl_vars(ctx, doc.get("variables"), "")
    default = doc.get("default") if isinstance(doc.get("default"), dict) else {}
    for src in (doc, default):
        if "image" in src:
            _gl_image(ctx, src.get("image"), "")
    top_services = as_list(doc.get("services")) + as_list(default.get("services"))
    for key in ("before_script", "after_script"):
        for src in (doc, default):
            if key in src:
                analyze_shell(ctx, script_lines(src[key]), "")
    for jn, jd in gitlab_jobs(doc).items():
        jvars = dict(top_vars)
        jvars.update(_gl_vars(ctx, jd.get("variables"), jn))
        if "image" in jd:
            _gl_image(ctx, jd.get("image"), jn)
        services = as_list(jd.get("services")) or top_services
        dind = False
        for svc in services:
            sname = svc.get("name") if isinstance(svc, dict) else svc
            if isinstance(sname, str):
                _gl_image(ctx, sname, jn)
                if "dind" in sname:
                    dind = True
                    ctx.add("GL-006", line_of(sname), f"services: {sname}", "", jn)
        if dind and "DOCKER_TLS_CERTDIR" in jvars and not jvars["DOCKER_TLS_CERTDIR"].strip():
            ctx.add("GL-007", jd.line, "DOCKER_TLS_CERTDIR: \"\"", "Docker daemon exposed without TLS.", jn)
        lines: List[Tuple[int, str]] = []
        for key in ("before_script", "script", "after_script"):
            if key in jd:
                lines.extend(script_lines(jd[key]))
        analyze_shell(ctx, lines, jn)
        for no, ln in lines:
            if "CI_JOB_TOKEN" in ln:
                if re.search(r"\b(?:echo|printf|tee|cat)\b|>\s*[\w./~\"'$]", ln) and "--password-stdin" not in ln \
                        and not re.search(r"\|\s*docker\s+login", ln):
                    ctx.add("GL-010", no, ln.strip(), "CI_JOB_TOKEN printed or written to disk.", jn)
                else:
                    for um in re.finditer(r"https?://([^/\s\"']+)", ln):
                        host = um.group(1)
                        if "$" not in host and "CI_" not in host and "gitlab" not in host.lower():
                            ctx.add("GL-010", no, ln.strip(), f"CI_JOB_TOKEN sent to external host {host}.", jn)
                            break
            bad = shell_var_unsafe(ln, _GL_UNTRUSTED_VARS)
            if bad:
                ctx.add("GL-011", no, ln.strip(), f"${bad} reaches an evaluating construct.", jn)
        art = jd.get("artifacts") if isinstance(jd.get("artifacts"), dict) else {}
        for p in flat_strings(art.get("paths")):
            if _RX_SENSITIVE_ART.search(str(p).strip()):
                ctx.add("GL-013", line_of(p), f"artifacts: {p}", "", jn)
        if truthy(art.get("untracked")):
            ctx.add("GL-013", art.kline("untracked") if isinstance(art, LDict) else jd.line,
                    "artifacts: untracked: true", "All untracked files (incl. secrets) are published.", jn)
        if _RX_SCAN_JOB.search(jn) and truthy(jd.get("allow_failure")):
            ctx.add("GL-014", jd.kline("allow_failure") if isinstance(jd, LDict) else jd.line,
                    "allow_failure: true", "", jn)
        # deploy protection
        env = jd.get("environment")
        env_name = env.get("name", "") if isinstance(env, dict) else (env or "")
        is_deploy = bool(_RX_DEPLOY.search(jn) or _RX_DEPLOY.search(str(jd.get("stage", "")))
                         or _RX_DEPLOY.search(str(env_name)))
        if not is_deploy:
            continue
        rules = as_list(jd.get("rules"))
        only = jd.get("only")
        mr_allowed = False
        protected = False
        for r in rules:
            if not isinstance(r, dict):
                continue
            cond = str(r.get("if", ""))
            when = str(r.get("when", "")).strip()
            if _RX_MR_EVENT.search(cond) and when != "never" and "!=" not in cond:
                mr_allowed = True
                ctx.add("GL-009", line_of(r.get("if"), jd.line), f"if: {cond}",
                        "Deploy job runs for merge requests.", jn)
            if _RX_PROTECTED.search(cond) and when != "never":
                protected = True
        only_list = [str(x) for x in flat_strings(only.get("refs") if isinstance(only, dict) else only)]
        if any(x in ("merge_requests", "external_pull_requests") for x in only_list):
            mr_allowed = True
            ctx.add("GL-009", jd.kline("only") if isinstance(jd, LDict) else jd.line,
                    "only: merge_requests", "Deploy job runs for merge requests.", jn)
        if any(x in ("main", "master", "tags", "/^release/", "/^v\\d+/") or x.startswith("/^release")
               for x in only_list):
            protected = True
        if not protected and not mr_allowed:
            ctx.add("GL-008", jd.line, f"{jn}: (no protected-ref rule)",
                    "Deploy job can run from any branch.", jn)
    scan_literal_secrets(ctx, doc)
