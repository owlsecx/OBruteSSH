from __future__ import annotations
from .deps import re

# ─── PALETTE ──────────────────────────────────────────────────────────────────
BG      = "#0d1117"
SB      = "#161b22"
SB2     = "#1c2128"
BORDER  = "#30363d"
BORDER2 = "#21262d"
CY      = "#39c5cf"
CY2     = "#1f6feb"
MG      = "#c678dd"
GR      = "#3fb950"
GR2     = "#238636"
RD      = "#f85149"
RD2     = "#b91c1c"
YL      = "#e3b341"
OR      = "#d29922"
DM      = "#8b949e"
WH      = "#e6edf3"
WH2     = "#c9d1d9"
ACCENT  = "#58a6ff"

FONT_MONO   = ("Consolas", 10)
FONT_MONO_S = ("Consolas", 9)
FONT_BOLD   = ("Consolas", 10, "bold")
FONT_SMALL  = ("Consolas", 8)
FONT_LARGE  = ("Consolas", 14, "bold")
FONT_XL     = ("Consolas", 22, "bold")
FONT_LABEL  = ("Consolas", 9)

TOOL_NAME = "OBruteSSH"
VERSION   = "1.0"
DEV       = "khaled.s.haddad"
SITE      = "owlsec.org"
YEAR      = "2026"

ASCII_OWL = """\
   /\\___/\\
  ( o   o )
  (  =^=  )
   )     (
  (_______)"""

DEFAULT_POST_CMDS = [
    "whoami",
    "id",
    "uname -a",
    "hostname",
    "ip a",
    "cat /etc/passwd | head -5",
    "ps aux | head -10",
    "uptime",
    "df -h",
    "env | grep -i path",
    "last -n 5",
    "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null",
]

# SSH banner fingerprints
BANNER_SIGS = {
    "OpenSSH":    re.compile(r"OpenSSH[_/](\S+)", re.I),
    "Dropbear":   re.compile(r"dropbear[_/](\S+)", re.I),
    "Cisco":      re.compile(r"cisco",              re.I),
    "Bitvise":    re.compile(r"bitvise",            re.I),
    "libssh":     re.compile(r"libssh[_/](\S+)",   re.I),
    "RomSShell":  re.compile(r"romsshell",          re.I),
}
