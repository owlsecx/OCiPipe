from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional, Tuple

from .findings_suppressions_file_context import FileContext
from .secret_detection_redaction import is_secret_name, looks_like_secret_value, secret_hits
from .yaml_lite_parser_stdlib_line_tracking import LDict, LStr, line_of, truthy, walk_strings

_RX_PIPE_SHELL = re.compile(
    r"\b(?:curl|wget|iwr|Invoke-WebRequest|fetch)\b[^\n|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
    r"(?:ba|z|k|da|a)?sh\b|\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:python[23]?|perl|ruby|node)\b|"
    r"(?:ba)?sh\s+<\(\s*(?:curl|wget)|(?:ba)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)|"
    r"\b(?:iex|Invoke-Expression)\b.*\b(?:iwr|Invoke-WebRequest|DownloadString)\b")


_RX_CLI_PASSWORD = re.compile(
    r"\bdocker\s+login\b[^\n]*\s(?:-p|--password)(?:\s+|=)(?!-)\S|"
    r"\bsshpass\s+-p\s*\S|\b(?:mysql|mysqldump|mariadb)\b[^\n]*\s-p(?!\s)(?!\$)\S+|"
    r"\s--password=(?!\$)(?!-)\S+|\bhtpasswd\b[^\n]*\s-b\s|"
    r"\bcurl\b[^\n]*\s(?:-u|--user)\s+[\"']?[^\s:$]+:(?!\$)[^\s\"'$]+")


_RX_TLS_OFF = re.compile(
    r"\bcurl\b[^\n|;]*\s(?:--insecure\b|-[A-Za-z]*k[A-Za-z]*\b)|--no-check-certificate|"
    r"http\.sslVerify[\s=\"']+false|GIT_SSL_NO_VERIFY\s*=\s*[\"']?(?:1|true)|--trusted-host\b|"
    r"strict-ssl\s*[= ]\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|"
    r"--disable-tls-verification|-SkipCertificateCheck|--tls-verify=false|"
    r"\binsecure-skip-tls-verify\b|PYTHONHTTPSVERIFY\s*=\s*[\"']?0|sslverify\s*=\s*(?:0|false)")


_RX_XTRACE = re.compile(r"^\s*set\s+-[a-zA-Z]*x|^\s*set\s+-o\s+xtrace")


_RX_ENV_DUMP = re.compile(r"^\s*(?:env|printenv|export\s+-p|set|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:)\s*(?:$|\||>|;|&&)", re.I)


_RX_HTTP_FETCH = re.compile(
    r"\b(?:curl|wget|git\s+clone|pip3?\s+install|go\s+get|Invoke-WebRequest|iwr|ADD)\b[^\n]*"
    r"\bhttp://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|host\.docker\.internal|\$)")


_RX_PRIVILEGED = re.compile(r"--privileged\b|-v\s*[\"']?/var/run/docker\.sock|"
                            r"--volume[ =][\"']?/var/run/docker\.sock|--pid[= ]host|--net(?:work)?[= ]host\b"
                            r"|--cap-add[= ](?:ALL|SYS_ADMIN)\b")


def analyze_shell(ctx: FileContext, lines: List[Tuple[int, str]], job: str = "") -> None:
    for no, text in lines:
        t = text.strip()
        if not t or t.startswith("#") and "ocipipe" not in t:
            continue
        if _RX_PIPE_SHELL.search(t):
            ctx.add("GEN-001", no, t, "Remote content is executed without verification.", job)
        if _RX_CLI_PASSWORD.search(t):
            ctx.add("GEN-003", no, t, "Credential appears as a process argument.", job)
        if _RX_TLS_OFF.search(t):
            ctx.add("GEN-004", no, t, "Certificate validation is turned off.", job)
        if _RX_XTRACE.search(t):
            ctx.add("GEN-005", no, t, "Every expanded command is echoed to the log.", job)
        if _RX_ENV_DUMP.search(t):
            ctx.add("GEN-006", no, t, "The whole environment, including secrets, is printed.", job)
        if _RX_HTTP_FETCH.search(t):
            ctx.add("GEN-007", no, t, "Content is downloaded over unencrypted HTTP.", job)
        if _RX_PRIVILEGED.search(t):
            ctx.add("GEN-008", no, t, "Container gets host-level privileges.", job)
        for label, _val in secret_hits(t):
            ctx.add("GEN-002", no, t, f"{label} found in script.", job)


def scan_literal_secrets(ctx: FileContext, doc: Any) -> None:
    """Pattern-based secret detection across every scalar in the document."""
    for path, s in walk_strings(doc):
        for label, _val in secret_hits(str(s)):
            base = line_of(s)
            off = next((i for i, ln in enumerate(str(s).split("\n")) if _val in ln), 0)
            ctx.add("GEN-002", base + off if base else 0, "",
                    f"{label} at {path}.")


def secret_literal_in_mapping(ctx: FileContext, mapping: Any, rid: str, job: str = "",
                              where: str = "variables") -> None:
    """Flag secret-named keys holding literal values (dict or name/value list)."""
    items: List[Tuple[str, Any, int]] = []
    if isinstance(mapping, dict):
        for k, v in mapping.items():
            ln = mapping.kline(k) if isinstance(mapping, LDict) else 0
            if isinstance(v, dict):
                if "from_secret" in v or "secure" in v and truthy(v.get("secure")):
                    continue
                v = v.get("value", v.get("default", ""))
            items.append((str(k), v, ln))
    elif isinstance(mapping, list):
        for it in mapping:
            if isinstance(it, dict) and "name" in it and "value" in it:
                items.append((str(it["name"]), it["value"], line_of(it["value"], line_of(it))))
            elif isinstance(it, str) and "=" in it:
                k, _, v = it.partition("=")
                items.append((k.strip(), LStr(v, line_of(it)), line_of(it)))
    for k, v, ln in items:
        if isinstance(v, str) and is_secret_name(k) and looks_like_secret_value(v):
            ctx.add(rid, line_of(v, ln) or ln, f"{k}: {v}",
                    f"'{k}' in {where} holds a literal value.", job)


def image_unpinned(image: str) -> Optional[str]:
    """Return a reason if a container image reference is mutable, else None."""
    img = str(image).strip().strip("'\"")
    if not img or "$" in img or img.startswith(("{{", "%")):
        return None
    if img.startswith("docker://"):
        img = img[len("docker://"):]
    if "@sha256:" in img:
        return None
    last = img.rsplit("/", 1)[-1]
    if ":" not in last:
        return "no tag (implicit :latest)"
    tag = last.rsplit(":", 1)[1]
    if tag.lower() in ("latest", "stable", "edge", "master", "main", "nightly", "dev", "rolling"):
        return f"mutable tag :{tag}"
    return "tag without digest"


def shell_var_unsafe(text: str, names: Iterable[str], dollar_brace_only: bool = False) -> Optional[str]:
    """Detect untrusted variables reaching eval / sh -c / interpreters."""
    for n in names:
        if dollar_brace_only:
            pat = r"(?<!\$)\$\{" + re.escape(n) + r"(?:[^}]*)\}"
        else:
            pat = r"\$\{?" + re.escape(n) + r"\b"
        m = re.search(pat, text)
        if not m:
            continue
        if dollar_brace_only:
            return n
        prefix = text[:m.start()]
        if re.search(r"\beval\b|\b(?:ba|z|da)?sh\s+-c\b|\bpython[23]?\s+-c\b|\bnode\s+-e\b|"
                     r"\bperl\s+-e\b|\bxargs\b[^|]*\bsh\b|\bsource\b|`[^`]*$|\bInvoke-Expression\b|\biex\b", prefix):
            return n
    return None
