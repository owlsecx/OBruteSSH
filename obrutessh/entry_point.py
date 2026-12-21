from __future__ import annotations
from .deps import HAVE_PARAMIKO
from .gui import OBruteSSHGUI

# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    if not HAVE_PARAMIKO:
        print("⚠  'paramiko' not found.")
        print("   Install:  pip install paramiko\n")
    app = OBruteSSHGUI()
    app.mainloop()
