<h1 align="center">🦉 OBruteSSH</h1>

<p align="center"><b>SSH Credential Audit Suite</b><br/>
Wordlist · Single credential · Key-based · Credential stuffing · Adaptive threading · GUI</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OAttack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only SSH servers you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OBruteSSH is an SSH credential-audit suite for authorised security testing, offering wordlist brute force, single-credential tests, key-based authentication and credential stuffing. It adds adaptive threading, smart rate-limiting, CIDR/range expansion, banner fingerprinting and an SSH-alive pre-scan to work efficiently across many hosts. Successful sessions can run post-auth commands, and results export to CSV, JSON, TXT and HTML.

## ✨ Features

- Wordlist brute force, single-credential, key-based and credential-stuffing modes
- Adaptive threading with smart rate-limiting and transient-error retry
- CIDR / IP-range expansion with a thread-safe SSH-alive pre-scan cache
- SSH banner fingerprinting and duplicate-credential skipping
- Post-auth interactive command runner with a custom command editor
- Export to CSV, JSON, TXT and HTML with ETA and attempts/sec

## ⚙️ Requirements

- **Linux** with a desktop session (GUI)
- **Python 3.8+** with `paramiko` and `tkinter` (on some distributions install the `python3-tk` package)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OBruteSSH.git
cd OBruteSSH
pip install .          # installs the `OBruteSSH` command
# or run it without installing:
python3 -m obrutessh
```

## 🚀 Usage

```bash
OBruteSSH        # open the GUI

# without installing:
python3 -m obrutessh
```

## 🗂️ Project layout

A Python package (`obrutessh/`): `deps`, `constants`, `helpers`, `ssh_engine`, `dialogs`, `gui` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBruteSSH/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
