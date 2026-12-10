from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

class YamlError(Exception):
    pass


class LStr(str):
    """String that remembers its source line."""
    line: int = 0

    def __new__(cls, value: str, line: int = 0) -> "LStr":
        o = str.__new__(cls, value)
        o.line = line
        return o


class LDict(dict):
    """Mapping that remembers the line of each key."""
    def __init__(self, line: int = 0) -> None:
        super().__init__()
        self.line = line
        self.klines: Dict[Any, int] = {}

    def kline(self, key: Any) -> int:
        return self.klines.get(key, self.line)


class LList(list):
    def __init__(self, line: int = 0) -> None:
        super().__init__()
        self.line = line
        self.lines: List[int] = []

    def iline(self, i: int) -> int:
        return self.lines[i] if i < len(self.lines) else self.line


def line_of(obj: Any, default: int = 0) -> int:
    return int(getattr(obj, "line", 0) or default)


_KEY_RE = re.compile(
    r"""^(?P<key>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s'"\[\]{},#&*!|>%@`-][^#]*?|-[^\s][^#]*?)"""
    r"""\s*:(?:\s+|$)(?P<rest>.*)$""")


def _strip_comment(s: str) -> str:
    """Remove a trailing # comment that is not inside quotes."""
    out: List[str] = []
    q: Optional[str] = None
    prev = " "
    i = 0
    while i < len(s):
        ch = s[i]
        if q:
            out.append(ch)
            if ch == q:
                if q == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    out.append("'"); i += 2; continue
                q = None
            elif ch == "\\" and q == '"' and i + 1 < len(s):
                out.append(s[i + 1]); i += 2; continue
        else:
            if ch == "#" and prev in " \t":
                break
            if ch in "\"'" and (prev in " \t:[{,-" or not out):
                q = ch
            out.append(ch)
        prev = ch
        i += 1
    return "".join(out).rstrip()


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        body = s[1:-1]
        esc = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/", "0": "\0", "r": "\r"}
        out: List[str] = []
        i = 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                out.append(esc.get(body[i + 1], body[i + 1])); i += 2
            else:
                out.append(body[i]); i += 1
        return "".join(out)
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


class _Line:
    __slots__ = ("no", "indent", "text", "raw")

    def __init__(self, no: int, indent: int, text: str, raw: str) -> None:
        self.no = no
        self.indent = indent
        self.text = text
        self.raw = raw


class YamlLite:
    """Pragmatic YAML subset parser sufficient for CI definitions."""

    def __init__(self, text: str) -> None:
        self.raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.anchors: Dict[str, Any] = {}

    # -- public -----------------------------------------------------
    def documents(self) -> List[Any]:
        docs: List[List[_Line]] = [[]]
        for no, raw in enumerate(self.raw_lines, 1):
            if raw.startswith("\t"):
                raw = raw.replace("\t", "    ")
            st = raw.strip()
            if st in ("---", "...") or st.startswith("--- "):
                docs.append([])
                rest = st[3:].strip() if st.startswith("---") else ""
                if rest and not rest.startswith("#"):
                    docs[-1].append(_Line(no, 0, rest, raw))
                continue
            if not st or st.startswith("#") or st.startswith("%"):
                docs[-1].append(_Line(no, -1, "", raw))
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            docs[-1].append(_Line(no, indent, raw.strip(), raw))
        out: List[Any] = []
        for d in docs:
            if not any(ln.indent >= 0 for ln in d):
                continue
            self.lines = d
            self.anchors = {}
            idx = self._skip(0)
            val, _ = self._block(idx, self.lines[idx].indent)
            out.append(val)
        return out

    # -- helpers ----------------------------------------------------
    def _skip(self, idx: int) -> int:
        while idx < len(self.lines) and self.lines[idx].indent < 0:
            idx += 1
        return idx

    def _block(self, idx: int, indent: int) -> Tuple[Any, int]:
        idx = self._skip(idx)
        if idx >= len(self.lines):
            return None, idx
        ln = self.lines[idx]
        text = _strip_comment(ln.text)
        if text == "-" or text.startswith("- "):
            return self._seq(idx, ln.indent)
        if _KEY_RE.match(text) or text.startswith("? "):
            return self._map(idx, ln.indent)
        # plain multi-line scalar
        parts = [text]
        j = idx + 1
        while True:
            k = self._skip(j)
            if k >= len(self.lines) or self.lines[k].indent < indent or self.lines[k].indent <= 0 and indent > 0:
                break
            if self.lines[k].indent < indent:
                break
            parts.append(_strip_comment(self.lines[k].text))
            j = k + 1
        return self._scalar(" ".join(parts), ln.no), j

    def _scalar(self, text: str, no: int) -> Any:
        t = text.strip()
        if t.startswith("&"):
            name, _, rest = t[1:].partition(" ")
            val = self._scalar(rest, no) if rest.strip() else None
            self.anchors[name] = val
            return val
        if t.startswith("*") and re.match(r"^\*[\w.-]+$", t):
            return self.anchors.get(t[1:], LStr(t, no))
        if t.startswith("!") and " " in t:
            t = t.split(" ", 1)[1].strip()
        if t.startswith("[") or t.startswith("{"):
            try:
                return _Flow(t, no, self.anchors)._value()
            except (YamlError, IndexError):
                return LStr(t, no)
        if t in ("~", "null", "Null", "NULL"):
            return LStr("", no)
        return LStr(_unquote(t), no)

    def _block_scalar(self, idx: int, parent_indent: int, style: str, no: int) -> Tuple[LStr, int]:
        body: List[str] = []
        j = idx
        base: Optional[int] = None
        while j < len(self.lines):
            ln = self.lines[j]
            if ln.indent < 0:
                body.append(""); j += 1; continue
            if ln.indent <= parent_indent:
                break
            if base is None:
                base = ln.indent
            body.append(ln.raw[base:] if len(ln.raw) >= base else ln.raw.strip())
            j += 1
        while body and body[-1] == "":
            body.pop()
        if style.startswith(">"):
            text = re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(body))
        else:
            text = "\n".join(body)
        return LStr(text, no + 1 if body else no), j

    def _value_after_key(self, rest: str, idx: int, indent: int, no: int) -> Tuple[Any, int]:
        rest = _strip_comment(rest).strip()
        anchor = None
        if rest.startswith("&"):
            anchor, _, rest = rest[1:].partition(" ")
            rest = rest.strip()
        if rest.startswith("!") and not rest.startswith("!="):
            tag, _, rest = rest.partition(" ")
            rest = rest.strip()
        if rest and rest[0] in "|>":
            val, j = self._block_scalar(idx + 1, indent, rest, no)
        elif rest.startswith(("[", "{")) and not self._balanced(rest):
            buf = rest
            j = idx + 1
            while j < len(self.lines) and not self._balanced(buf):
                if self.lines[j].indent >= 0:
                    buf += " " + _strip_comment(self.lines[j].text)
                j += 1
            val = self._scalar(buf, no)
        elif rest:
            val = self._scalar(rest, no)
            j = idx + 1
            # plain scalar continuation lines
            while True:
                k = self._skip(j)
                if (k < len(self.lines) and self.lines[k].indent > indent and isinstance(val, LStr)
                        and not rest.startswith(("'", '"', "*"))
                        and not _KEY_RE.match(_strip_comment(self.lines[k].text))
                        and not self.lines[k].text.startswith("- ")):
                    val = LStr(str(val) + " " + _strip_comment(self.lines[k].text), val.line)
                    j = k + 1
                else:
                    break
        else:
            k = self._skip(idx + 1)
            if k < len(self.lines) and (self.lines[k].indent > indent or
                                        (self.lines[k].indent == indent and
                                         (self.lines[k].text == "-" or self.lines[k].text.startswith("- ")))):
                val, j = self._block(k, self.lines[k].indent)
            else:
                val, j = LStr("", no), idx + 1
        if anchor:
            self.anchors[anchor] = val
        return val, j

    @staticmethod
    def _balanced(s: str) -> bool:
        depth = 0
        q: Optional[str] = None
        for ch in s:
            if q:
                if ch == q:
                    q = None
                continue
            if ch in "\"'":
                q = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
        return depth <= 0

    def _map(self, idx: int, indent: int) -> Tuple[LDict, int]:
        out = LDict(self.lines[idx].no)
        while True:
            idx = self._skip(idx)
            if idx >= len(self.lines):
                break
            ln = self.lines[idx]
            if ln.indent != indent:
                break
            text = _strip_comment(ln.text)
            m = _KEY_RE.match(text)
            if not m:
                if text.startswith("- "):
                    break
                idx += 1
                continue
            key = _unquote(m.group("key").strip())
            val, idx = self._value_after_key(m.group("rest"), idx, indent, ln.no)
            if key == "<<":
                srcs = val if isinstance(val, list) else [val]
                for src in srcs:
                    if isinstance(src, dict):
                        for k2, v2 in src.items():
                            if k2 not in out:
                                out[k2] = v2
                                out.klines[k2] = ln.no
                continue
            out[key] = val
            out.klines[key] = ln.no
        return out, idx

    def _seq(self, idx: int, indent: int) -> Tuple[LList, int]:
        out = LList(self.lines[idx].no)
        while True:
            idx = self._skip(idx)
            if idx >= len(self.lines):
                break
            ln = self.lines[idx]
            text = _strip_comment(ln.text)
            if ln.indent != indent or not (text == "-" or text.startswith("- ")):
                break
            out.lines.append(ln.no)
            if text == "-":
                k = self._skip(idx + 1)
                if k < len(self.lines) and self.lines[k].indent > indent:
                    val, idx = self._block(k, self.lines[k].indent)
                else:
                    val, idx = LStr("", ln.no), idx + 1
                out.append(val)
                continue
            content = ln.text[1:]
            stripped = content.lstrip(" ")
            new_indent = indent + 1 + (len(content) - len(stripped))
            sc = _strip_comment(stripped)
            anchor = None
            if sc.startswith("&") and " " in sc:
                anchor, _, sc2 = sc[1:].partition(" ")
                stripped = sc2.strip()
                sc = stripped
            if (_KEY_RE.match(sc) and not sc.startswith(("{", "["))) or sc == "-" or sc.startswith("- "):
                self.lines[idx] = _Line(ln.no, new_indent, stripped, " " * new_indent + stripped)
                val, idx = self._block(idx, new_indent)
            elif sc[:1] in "|>" and sc:
                val, idx = self._block_scalar(idx + 1, indent, sc, ln.no)
            elif sc.startswith(("[", "{")) and not self._balanced(sc):
                buf = sc
                j = idx + 1
                while j < len(self.lines) and not self._balanced(buf):
                    if self.lines[j].indent >= 0:
                        buf += " " + _strip_comment(self.lines[j].text)
                    j += 1
                val, idx = self._scalar(buf, ln.no), j
            else:
                val = self._scalar(sc, ln.no)
                idx += 1
                while True:
                    k = self._skip(idx)
                    if (k < len(self.lines) and self.lines[k].indent > indent and isinstance(val, LStr)
                            and not sc.startswith(("'", '"'))
                            and not self.lines[k].text.startswith("- ")
                            and not _KEY_RE.match(_strip_comment(self.lines[k].text))):
                        val = LStr(str(val) + " " + _strip_comment(self.lines[k].text), val.line)
                        idx = k + 1
                    else:
                        break
            if anchor:
                self.anchors[anchor] = val
            out.append(val)
        return out, idx


class _Flow:
    """Parser for flow collections: [a, b] and {k: v}."""

    def __init__(self, text: str, line: int, anchors: Dict[str, Any]) -> None:
        self.s = text
        self.i = 0
        self.line = line
        self.anchors = anchors

    def _ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\n":
            self.i += 1

    def _value(self) -> Any:
        self._ws()
        if self.i >= len(self.s):
            raise YamlError("unexpected end of flow")
        ch = self.s[self.i]
        if ch == "[":
            self.i += 1
            out = LList(self.line)
            while True:
                self._ws()
                if self.s[self.i] == "]":
                    self.i += 1
                    return out
                out.append(self._value())
                out.lines.append(self.line)
                self._ws()
                if self.s[self.i] == ",":
                    self.i += 1
        if ch == "{":
            self.i += 1
            d = LDict(self.line)
            while True:
                self._ws()
                if self.s[self.i] == "}":
                    self.i += 1
                    return d
                k = str(self._atom(stop=":,}"))
                self._ws()
                v: Any = LStr("", self.line)
                if self.i < len(self.s) and self.s[self.i] == ":":
                    self.i += 1
                    v = self._value()
                d[k] = v
                d.klines[k] = self.line
                self._ws()
                if self.s[self.i] == ",":
                    self.i += 1
        return self._atom(stop=",]}")

    def _atom(self, stop: str) -> LStr:
        self._ws()
        if self.s[self.i] in "\"'":
            q = self.s[self.i]
            j = self.i + 1
            while j < len(self.s):
                if self.s[j] == "\\" and q == '"':
                    j += 2; continue
                if self.s[j] == q:
                    if q == "'" and j + 1 < len(self.s) and self.s[j + 1] == "'":
                        j += 2; continue
                    break
                j += 1
            tok = self.s[self.i:j + 1]
            self.i = j + 1
            return LStr(_unquote(tok), self.line)
        j = self.i
        depth = 0
        while j < len(self.s):
            c = self.s[j]
            if c == "$" and self.s[j:j + 3] == "${{":
                depth += 1
            elif c == "}" and depth and self.s[j:j + 2] == "}}":
                depth -= 1; j += 2; continue
            if not depth and c in stop and not (c == ":" and j + 1 < len(self.s) and self.s[j + 1] not in " ,}]"):
                break
            j += 1
        tok = self.s[self.i:j].strip()
        self.i = j
        if tok.startswith("*") and tok[1:] in self.anchors:
            return self.anchors[tok[1:]]
        return LStr(tok, self.line)


def parse_yaml(text: str) -> List[Any]:
    return YamlLite(text).documents()


def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return list(v)
    return [v]


def flat_strings(v: Any) -> List[LStr]:
    """Flatten nested lists of scalars (anchors produce nested lists)."""
    out: List[LStr] = []
    if isinstance(v, list):
        for x in v:
            out.extend(flat_strings(x))
    elif isinstance(v, str):
        out.append(v if isinstance(v, LStr) else LStr(v))
    return out


def truthy(v: Any) -> bool:
    return isinstance(v, str) and v.strip().lower() in ("true", "yes", "on", "1")


def gets(d: Any, key: str, default: str = "") -> str:
    if isinstance(d, dict):
        v = d.get(key)
        if isinstance(v, str):
            return v
    return default


def walk_strings(obj: Any, path: str = "") -> Iterable[Tuple[str, LStr]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj if isinstance(obj, LStr) else LStr(obj)
