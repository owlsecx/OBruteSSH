from __future__ import annotations
from .deps import Dict, List, Optional, scrolledtext, tk
from .constants import BG, BORDER, CY, DEFAULT_POST_CMDS, DM, FONT_BOLD, FONT_MONO_S, FONT_SMALL, GR, OR, SB, WH

# ══════════════════════════════════════════════════════════════════════════════
#  CUSTOM POST-CMDS EDITOR DIALOG
# ══════════════════════════════════════════════════════════════════════════════

class CmdEditorDialog(tk.Toplevel):
    def __init__(self, parent, current_cmds: List[str]):
        super().__init__(parent)
        self.title("Post-Auth Command Editor")
        self.configure(bg=BG)
        self.resizable(True, True)
        self.geometry("500x440")
        self.grab_set()
        self.result: Optional[List[str]] = None

        tk.Label(self, text="Post-Auth Commands",
                 font=FONT_BOLD, fg=CY, bg=BG).pack(pady=(12, 4))
        tk.Label(self, text="One command per line — executed after successful login",
                 font=FONT_SMALL, fg=DM, bg=BG).pack()

        self._txt = scrolledtext.ScrolledText(
            self, font=FONT_MONO_S, bg=SB, fg=WH,
            insertbackground=CY, relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=CY)
        self._txt.pack(fill="both", expand=True, padx=14, pady=8)
        self._txt.insert("1.0", "\n".join(current_cmds))

        bf = tk.Frame(self, bg=BG); bf.pack(pady=8)
        for lbl, col, fn in [
            ("Reset Defaults", OR, self._reset),
            ("Cancel",         DM, self.destroy),
            ("Apply",          GR, self._apply),
        ]:
            b = tk.Button(bf, text=lbl, font=FONT_BOLD,
                          fg=col, bg=BG, activeforeground=WH,
                          activebackground=col, relief="flat",
                          bd=0, highlightthickness=1,
                          highlightbackground=BORDER,
                          cursor="hand2", padx=10, pady=4,
                          command=fn)
            b.pack(side="left", padx=4)
            b.bind("<Enter>", lambda e, b=b, c=col: b.config(bg=c, fg=BG))
            b.bind("<Leave>", lambda e, b=b, c=col: b.config(bg=BG, fg=c))

    def _reset(self):
        self._txt.delete("1.0", "end")
        self._txt.insert("1.0", "\n".join(DEFAULT_POST_CMDS))

    def _apply(self):
        lines = [l.strip() for l in
                 self._txt.get("1.0", "end").splitlines()
                 if l.strip()]
        self.result = lines
        self.destroy()


# ══════════════════════════════════════════════════════════════════════════════
#  INTERACTIVE SHELL TAB HELPER
# ══════════════════════════════════════════════════════════════════════════════

class ShellSession:
    """Holds reference to a selected SUCCESS result for live command execution."""
    def __init__(self):
        self.host:       str            = ""
        self.port:       int            = 22
        self.username:   str            = ""
        self.password:   str            = ""
        self.key_file:   str            = ""
        self.passphrase: str            = ""
        self.active:     bool           = False

    def load(self, r: Dict):
        self.host       = r.get("host", "")
        self.port       = int(r.get("port", 22))
        self.username   = r.get("username", "")
        self.password   = r.get("password", "")
        self.key_file   = r.get("key_file", "")
        self.passphrase = ""
        self.active     = r.get("status") == "SUCCESS"
