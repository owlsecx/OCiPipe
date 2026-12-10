from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .rule_registry import RULES
from .secret_detection_redaction import redact
from .yaml_lite_parser_stdlib_line_tracking import flat_strings, line_of

_SUPPRESS_RE = re.compile(r"#\s*ocipipe\s*[:\-]?\s*(ignore-file|ignore|disable)\b\s*[=:]?\s*([A-Z0-9,\s\-]*)", re.I)


class FileContext:
    def __init__(self, path: str, text: str, platform: str,
                 disabled: Optional[Set[str]] = None) -> None:
        self.path = path
        self.text = text
        self.lines = text.replace("\r\n", "\n").split("\n")
        self.platform = platform
        self.findings: List[Dict[str, Any]] = []
        self.suppressed: List[Dict[str, Any]] = []
        self.disabled = disabled or set()
        self._seen: Set[Tuple[str, int, str]] = set()
        self.line_ignores: Dict[int, Set[str]] = {}
        self.file_ignores: Optional[Set[str]] = None
        self._scan_suppressions()

    def _scan_suppressions(self) -> None:
        for no, raw in enumerate(self.lines, 1):
            m = _SUPPRESS_RE.search(raw)
            if not m:
                continue
            ids = {x.strip().upper() for x in re.split(r"[,\s]+", m.group(2) or "") if x.strip()}
            ids = {x for x in ids if re.match(r"^[A-Z]+-\d+$", x)} or {"*"}
            if m.group(1).lower() == "ignore-file":
                self.file_ignores = (self.file_ignores or set()) | ids
                continue
            self.line_ignores.setdefault(no, set()).update(ids)
            if raw.strip().startswith("#"):
                # comment-only line suppresses the next non-empty line
                for nxt in range(no + 1, min(no + 4, len(self.lines) + 1)):
                    if self.lines[nxt - 1].strip() and not self.lines[nxt - 1].strip().startswith("#"):
                        self.line_ignores.setdefault(nxt, set()).update(ids)
                        break

    def is_suppressed(self, rid: str, line: int) -> bool:
        if self.file_ignores and ("*" in self.file_ignores or rid in self.file_ignores):
            return True
        ids = self.line_ignores.get(line, set())
        return "*" in ids or rid in ids

    def src(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()
        return ""

    def add(self, rid: str, line: int, evidence: str = "", detail: str = "",
            job: str = "", severity: Optional[str] = None) -> None:
        rule = RULES.get(rid)
        if rule is None or rid in self.disabled:
            return
        line = int(line or 0)
        ev = redact((evidence or self.src(line)).strip())[:240]
        key = (rid, line, ev)
        if key in self._seen:
            return
        self._seen.add(key)
        f = {
            "rule": rid, "severity": severity or rule.severity, "title": rule.title,
            "platform": self.platform, "file": self.path, "line": line, "job": job,
            "evidence": ev, "detail": redact(detail), "fix": rule.fix, "cwe": rule.cwe,
            "cicd": rule.cicd, "mitre": rule.mitre,
        }
        if self.is_suppressed(rid, line):
            self.suppressed.append(f)
        else:
            self.findings.append(f)


def script_lines(script: Any) -> List[Tuple[int, str]]:
    """Expand a script scalar/list into (line, text) pairs."""
    out: List[Tuple[int, str]] = []
    for s in flat_strings(script):
        base = line_of(s)
        for i, ln in enumerate(str(s).split("\n")):
            out.append((base + i if base else 0, ln))
    return out
