<h1 align="center">🦉 OCiPipe</h1>

<p align="center"><b>Offline CI/CD Pipeline Security Linter</b><br/>
GitHub Actions · GitLab CI · Bitbucket · Azure Pipelines · Drone · supply chain · injection · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCiPipe/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only repositories and pipelines you own or are authorised to assess. OCiPipe is offline and read-only: it never clones, runs or contacts anything. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCiPipe is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCiPipe audits CI/CD pipeline definitions for supply-chain and injection risks:
unpinned third-party actions/images, dangerous triggers (e.g.
`pull_request_target`), secrets exposed to forks or logs, over-broad token
permissions, and shell-command injection from untrusted inputs. It supports
GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines and Drone, grades
the result and suppresses noise with file-context awareness.

---

## 💭 Why I built this

CI pipelines run with tokens and secrets and will happily execute whatever a
pull request puts in a branch name — and every platform encodes those footguns
differently. The classic ones (unpinned `uses:`, `pull_request_target` + checkout
of untrusted code, `${{ github.event.* }}` interpolated into `run:`) are easy to
miss by eye. I wanted one offline auditor that parses whichever CI YAML a repo
uses, checks the same supply-chain and injection questions across all of them,
and grades it — without cloning or running anything. That is OCiPipe.

---

## ✨ Features

- Engines for **GitHub Actions**, **GitLab CI**, **Bitbucket**, **Azure Pipelines**, **Drone**
- **Unpinned action/image** detection (supply chain)
- **Dangerous triggers** and fork-secret exposure
- **Token-permission** over-scope and **command-injection** from untrusted context
- Generic **shell analyzer**, secret detection + redaction
- Findings with suppressions and file context; weighted grade
- `--demo` (weak-vs-hardened repos) self-test
- Exports TXT / JSON / CSV / SARIF; interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCiPipe` from the
[v1.0 release](https://github.com/owlsecx/OCiPipe/releases/tag/v1.0):

```bash
chmod +x OCiPipe
./OCiPipe --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCiPipe.git
cd OCiPipe
python3 -m ocipipe --help        # run in place
pip install .                  # or install the `OCiPipe` command
```

---

## 🚀 Usage

```bash
OCiPipe                                         # interactive menu
OCiPipe --path .                                # scan a repo (auto-detect platforms)
OCiPipe --path .github/workflows/ci.yml         # scan one file
OCiPipe --path . --platform gitlab              # force a platform
OCiPipe --path . --min-severity high            # hide medium / low / info
OCiPipe --path . -f sarif -o oci.sarif --fail-on high
OCiPipe --path . --score                        # score and grade only
OCiPipe --path . --disable GHA-026,GEN-005      # disable rules
OCiPipe --list-rules
OCiPipe --explain GHA-001
OCiPipe --demo                                  # built-in self-test
OCiPipe --version
```

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold reached · `3` self-test failed.
Inline suppression: `# ocipipe: ignore RULE-ID` (line) or `# ocipipe: ignore-file RULE-ID`.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocipipe/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OCiPipe.desktop
ocipipe/
ocipipe/__init__.py
ocipipe/__main__.py
ocipipe/ansi_colour_system.py
ocipipe/azure_pipelines_engine.py
ocipipe/bitbucket_pipelines_engine.py
ocipipe/cli_mode.py
ocipipe/configuration.py
ocipipe/drone_ci_engine.py
ocipipe/entry_point.py
ocipipe/exports.py
ocipipe/findings_suppressions_file_context.py
ocipipe/generic_shell_analyzer.py
ocipipe/github_actions_engine.py
ocipipe/gitlab_ci_engine.py
ocipipe/interactive_modules.py
ocipipe/menu.py
ocipipe/platform_detection_scan_orchestration.py
ocipipe/rendering.py
ocipipe/rule_catalogue.py
ocipipe/rule_registry.py
ocipipe/save_clipboard.py
ocipipe/scoring.py
ocipipe/secret_detection_redaction.py
ocipipe/self_test_demo_weak_vs_hardened_repositories.py
ocipipe/severity_model.py
ocipipe/ui_primitives.py
ocipipe/yaml_lite_parser_stdlib_line_tracking.py
```

---

## 🔍 Transparency

OCiPipe is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCiPipe/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
