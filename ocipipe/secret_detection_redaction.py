from __future__ import annotations

import re
from typing import List, Tuple

_SECRET_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("AWS access key id",        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token",             re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained PAT",  re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("GitLab token",             re.compile(r"\bgl(?:pat|dt|rt|cbt|ptt)-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token",              re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Slack webhook",            re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("Stripe live key",          re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("Google API key",           re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("npm token",                re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI token",               re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}")),
    ("Private key block",        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("Azure storage key",        re.compile(r"AccountKey=[A-Za-z0-9+/]{60,}={0,2}")),
    ("Docker Hub PAT",           re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b")),
    ("Basic-auth URL",           re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]{2,}:[^\s:/@$]{4,}@[\w.\-]+")),
]


_SECRET_NAME_RE = re.compile(
    r"(?i)(pass(?:word|wd|phrase)?|secret|token|api[_\-]?key|apikey|private[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret|credential|auth[_\-]?key|pwd|signing[_\-]?key|"
    r"webhook[_\-]?url|connection[_\-]?string|dsn)")


_SECRET_NAME_EXCLUDE = re.compile(
    r"(?i)(_url$|_uri$|_file$|_path$|_name$|_user(name)?$|_id$|_type$|_env$|_header$|"
    r"_enabled$|_length$|_ttl$|_expir|_scope|_region$|_endpoint$|^use_|_dir$)")


_REF_RE = re.compile(r"\$\{\{|\$\(|\$\{|\$[A-Za-z_]|%[A-Za-z_]+%|from_secret|vault:|\(\(|<%|\{\{")


_PLACEHOLDER_RE = re.compile(r"(?i)^(x+|\*+|<[^>]*>|\[[^\]]*\]|your[_\-].*|example|dummy|none|null|"
                             r"redacted|masked|placeholder|todo|tbd|inherit|\.\.\.|-+)$")


def looks_like_secret_value(value: str) -> bool:
    v = str(value).strip()
    if len(v) < 6 or _REF_RE.search(v) or _PLACEHOLDER_RE.match(v):
        return False
    if v.lower() in ("true", "false", "yes", "no", "on", "off") or re.fullmatch(r"\d{1,6}", v):
        return False
    if re.match(r"^(https?|file)://", v) and "@" not in v:
        return False
    if re.fullmatch(r"[\w.\-]+/[\w.\-/]+", v) and not re.search(r"\d.*[A-Za-z].*\d", v):
        return False  # looks like a path
    return True


def is_secret_name(name: str) -> bool:
    n = str(name)
    return bool(_SECRET_NAME_RE.search(n)) and not _SECRET_NAME_EXCLUDE.search(n)


def secret_hits(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for label, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            out.append((label, m.group(0)))
    return out


def mask(value: str) -> str:
    v = str(value)
    if len(v) <= 6:
        return "*" * len(v)
    return v[:4] + "…" + f"[REDACTED:{len(v)}]"


def redact(text: str) -> str:
    """Remove secrets from evidence before it is printed or exported."""
    s = str(text)
    for _label, rx in _SECRET_PATTERNS:
        s = rx.sub(lambda m: mask(m.group(0)), s)

    def _kv(m: "re.Match[str]") -> str:
        key, sep, val = m.group(1), m.group(2), m.group(3)
        if is_secret_name(key) and looks_like_secret_value(val.strip("'\"")):
            return key + sep + mask(val.strip("'\""))
        return m.group(0)
    s = re.sub(r"([A-Za-z_][\w\-.]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}]+)", _kv, s)
    s = re.sub(r"((?:-p|--password)[ =])(?!\$|-)(\S+)", lambda m: m.group(1) + mask(m.group(2)), s)
    s = re.sub(r"(-u\s+[^\s:]+:)(?!\$)(\S+)", lambda m: m.group(1) + mask(m.group(2)), s)
    return s
