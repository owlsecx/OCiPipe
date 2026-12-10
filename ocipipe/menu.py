from __future__ import annotations

import sys
import time

from . import ansi_colour_system as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_demo, module_explain, module_export_last, module_paste, module_quick, module_rules, module_scan, module_settings
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1", C.GREEN,   "Scan Path",          "repo / directory / single pipeline file"),
    ("2", C.GREEN,   "Quick Score",        "score + grade per pipeline file"),
    ("3", C.CYAN,    "Paste YAML",         "analyse a pasted pipeline snippet"),
    ("4", C.CYAN,    "Rule Catalogue",     "all rules with CWE / OWASP mapping"),
    ("5", C.CYAN,    "Explain Rule",       "description, mapping, remediation"),
    ("6", C.MAGENTA, "Export Last Report", "TXT / MD / JSON / CSV / SARIF"),
    ("7", C.MAGENTA, "Self-Test Demo",     "weak vs hardened repos, all platforms"),
    ("S", C.YELLOW,  "Settings",           "severity floor, disabled rules ..."),
    ("A", C.YELLOW,  "About",              "version & coverage"),
    ("X", C.RED,     "Exit",               ""),
]


_DISPATCH = {
    "1": module_scan,
    "2": module_quick,
    "3": module_paste,
    "4": module_rules,
    "5": module_explain,
    "6": module_export_last,
    "7": module_demo,
    "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
