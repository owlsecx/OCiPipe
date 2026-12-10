from __future__ import annotations

from .ansi_colour_system import C, color
from .rule_registry import RULES
from .severity_model import CICD_SEC, MITRE, PLATFORMS, sev_label
from .ui_primitives import err, info, print_header, section, table, wrap_print

def render_rules(platform: str = "") -> None:
    rows = []
    for r in RULES.values():
        if platform and r.platform not in (platform, "any"):
            continue
        rows.append([color(r.id, C.CYAN), sev_label(r.severity), r.platform, r.cicd, r.cwe, r.title])
    table(["Rule", "Severity", "Platform", "OWASP", "CWE", "Title"], rows, max_col=60)
    print()
    info(f"{len(rows)} rules")


def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.strip().upper())
    if not r:
        err(f"Unknown rule '{rid}'. Use --list-rules.")
        return False
    print_header(f"{r.id} — {r.title}")
    print(f"  Severity : {sev_label(r.severity)}")
    print(f"  Platform : {PLATFORMS.get(r.platform, 'all platforms')}")
    print(f"  CWE      : {r.cwe}")
    print(f"  OWASP    : {r.cicd} — {CICD_SEC.get(r.cicd, '')}")
    print(f"  MITRE    : {r.mitre} — {MITRE.get(r.mitre, '')}")
    section("Description")
    wrap_print(r.description, 4, C.WHITE)
    section("Remediation")
    wrap_print(r.fix, 4, C.GREEN)
    section("Suppression")
    wrap_print(f"Add '# ocipipe: ignore {r.id}' on the offending line or the comment line above it; "
               f"'# ocipipe: ignore-file {r.id}' anywhere in the file.", 4)
    return True
