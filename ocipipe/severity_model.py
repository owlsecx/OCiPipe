from __future__ import annotations

from typing import Dict, List

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_SEV_PENALTY: Dict[str, int] = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}


_SEV_COLOR: Dict[str, str] = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
                              "low": C.YELLOW, "info": C.BLUE}


_SEV_ICON: Dict[str, str] = {"critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]"}


_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning",
                                "low": "note", "info": "note"}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)


PLATFORMS: Dict[str, str] = {
    "github": "GitHub Actions", "gitlab": "GitLab CI",
    "bitbucket": "Bitbucket Pipelines", "azure": "Azure Pipelines",
    "drone": "Drone CI",
}


CICD_SEC: Dict[str, str] = {
    "CICD-SEC-1":  "Insufficient Flow Control Mechanisms", "CICD-SEC-2":  "Inadequate Identity and Access Management",
    "CICD-SEC-3":  "Dependency Chain Abuse", "CICD-SEC-4":  "Poisoned Pipeline Execution (PPE)",
    "CICD-SEC-5":  "Insufficient PBAC (Pipeline-Based Access Controls)",
    "CICD-SEC-6":  "Insufficient Credential Hygiene", "CICD-SEC-7":  "Insecure System Configuration",
    "CICD-SEC-8":  "Ungoverned Usage of 3rd Party Services", "CICD-SEC-9":  "Improper Artifact Integrity Validation",
    "CICD-SEC-10": "Insufficient Logging and Visibility",
}


MITRE: Dict[str, str] = {
    "T1195.002": "Supply Chain Compromise: Software Supply Chain",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1552.001": "Unsecured Credentials: Credentials In Files", "T1552.004": "Unsecured Credentials: Private Keys",
    "T1528": "Steal Application Access Token", "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1611": "Escape to Host", "T1557": "Adversary-in-the-Middle",
    "T1565.001": "Data Manipulation: Stored Data Manipulation", "T1098": "Account Manipulation",
    "T1562.008": "Impair Defenses: Disable or Modify Cloud Logs", "T1105": "Ingress Tool Transfer",
}
