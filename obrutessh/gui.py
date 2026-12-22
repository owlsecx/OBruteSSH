from __future__ import annotations
from .deps import Dict, HAVE_PARAMIKO, List, Optional, Path, Set, ThreadPoolExecutor, Tuple, as_completed, csv, datetime, filedialog, hashlib, html_mod, json, messagebox, queue, scrolledtext, sys, threading, time, timedelta, tk, ttk
from .constants import ACCENT, ASCII_OWL, BG, BORDER, CY, DEFAULT_POST_CMDS, DEV, DM, FONT_BOLD, FONT_LABEL, FONT_LARGE, FONT_MONO, FONT_MONO_S, FONT_SMALL, GR, GR2, MG, OR, RD, SB, SB2, SITE, TOOL_NAME, VERSION, WH, WH2, YEAR, YL
from .dialogs import CmdEditorDialog, ShellSession
from .helpers import expand_targets, fingerprint_banner
from .ssh_engine import SSHEngine

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN GUI
# ══════════════════════════════════════════════════════════════════════════════

def _report_rows(rows):
    """Redact only copies destined for disk."""
    for row in rows:
        if row.get("cmd_output"):
            row = {**row, "cmd_output": {}}
        yield {key: "[REDACTED]" if value and key in ("password", "key_file", "error") else value
               for key, value in row.items()}


class OBruteSSHGUI(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title(
            f"{TOOL_NAME}  —  SSH Credential Audit Suite  ·  {VERSION}  ·  {SITE}")
        self.geometry("1480x960")
        self.minsize(1100, 720)
        self.configure(bg=BG)

        # State
        self._stop_event   = threading.Event()
        self._results:     List[Dict]      = []
        self._q:           queue.Queue     = queue.Queue()
        self._running      = False
        self._start_time:  Optional[float] = None
        self._post_cmds:   List[str]       = list(DEFAULT_POST_CMDS)
        self._shell:       ShellSession    = ShellSession()
        self._prescan_cache: Dict[str, bool] = {}
        self._prescan_events: Dict[str, threading.Event] = {}
        self._prescan_lock = threading.Lock()

        # Stat counters
        self._total   = 0
        self._scanned = 0
        self._success = 0
        self._failed  = 0
        self._skipped = 0

        self._build_ui()
        self._poll_queue()

        if not HAVE_PARAMIKO:
            self._log("[!] paramiko not installed — run: pip install paramiko", OR)

    # ─────────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_main(body)
        self._build_statusbar()

    # ── HEADER ────────────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=SB, height=70)
        hdr.pack(fill="x"); hdr.pack_propagate(False)

        lf = tk.Frame(hdr, bg=SB); lf.pack(side="left", padx=20, pady=8)
        owl_lbl = tk.Label(lf, text="🦉", font=("Segoe UI Emoji", 22),
                           fg=CY, bg=SB)
        owl_lbl.pack(side="left", padx=(0, 10))
        tk.Label(lf, text=TOOL_NAME,
                 font=("Consolas", 22, "bold"), fg=CY, bg=SB).pack(side="left")
        tk.Label(lf, text=f"  SSH Credential Audit Suite  ·  {VERSION}",
                 font=("Consolas", 11), fg=MG, bg=SB).pack(
                     side="left", pady=4)

        rf = tk.Frame(hdr, bg=SB); rf.pack(side="right", padx=20)
        tk.Label(rf, text=f"{DEV}  ·  {SITE}  ·  {YEAR}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")
        dep_c = GR if HAVE_PARAMIKO else RD
        dep_t = "✔ paramiko ready" if HAVE_PARAMIKO else "✘ paramiko missing — pip install paramiko"
        tk.Label(rf, text=dep_t, font=FONT_SMALL, fg=dep_c, bg=SB).pack(anchor="e")
        tk.Label(rf, text=f"Python {sys.version.split()[0]}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── SIDEBAR ───────────────────────────────────────────────────────────────
    def _build_sidebar(self, parent):
        # Scrollable sidebar container
        sb_outer = tk.Frame(parent, bg=SB, width=310)
        sb_outer.pack(side="left", fill="y"); sb_outer.pack_propagate(False)

        canvas = tk.Canvas(sb_outer, bg=SB, highlightthickness=0, width=308)
        vs = tk.Scrollbar(sb_outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        sb = tk.Frame(canvas, bg=SB)
        win = canvas.create_window((0, 0), window=sb, anchor="nw")

        def _on_resize(e):
            canvas.itemconfig(win, width=e.width)
        def _on_frame(e):
            canvas.configure(scrollregion=canvas.bbox("all"))
        canvas.bind("<Configure>", _on_resize)
        sb.bind("<Configure>", _on_frame)
        def _wheel(e):
            delta = getattr(e, "delta", 0)
            if delta:
                canvas.yview_scroll(int(-1 * (delta / 120)), "units")
            elif getattr(e, "num", None) == 4:
                canvas.yview_scroll(-1, "units")
            elif getattr(e, "num", None) == 5:
                canvas.yview_scroll(1, "units")
        canvas.bind("<MouseWheel>", _wheel)
        canvas.bind("<Button-4>", _wheel)
        canvas.bind("<Button-5>", _wheel)
        sb.bind("<MouseWheel>", _wheel)
        sb.bind("<Button-4>", _wheel)
        sb.bind("<Button-5>", _wheel)

        style = ttk.Style(); style.theme_use("clam")
        style.configure("OWL.TCombobox",
                         fieldbackground=BG, background=SB,
                         foreground=WH, selectbackground=BORDER,
                         selectforeground=CY, arrowcolor=CY)

        # ── MODE ──
        self._sec(sb, "ATTACK MODE")
        mf = tk.Frame(sb, bg=SB); mf.pack(fill="x", padx=12, pady=4)
        self._v_mode = tk.StringVar(value="Wordlist")
        for txt, val in [
            ("🔑  Wordlist Brute-Force",    "Wordlist"),
            ("🗝   Key-Based Auth",          "Key"),
            ("🎯  Single Credential",        "Single"),
            ("📋  Credential Stuffing",      "Stuffing"),
        ]:
            rb = tk.Radiobutton(mf, text=txt, variable=self._v_mode,
                                value=val, font=FONT_SMALL,
                                fg=WH, bg=SB,
                                activeforeground=CY, activebackground=SB,
                                selectcolor=BG,
                                command=self._on_mode_change)
            rb.pack(anchor="w", pady=1)

        # ── TARGET ──
        self._sec(sb, "TARGET")
        tf = tk.Frame(sb, bg=SB); tf.pack(fill="x", padx=12, pady=4)

        tk.Label(tf, text="IP / CIDR / Range file:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_ipfile = tk.StringVar()
        ipr = tk.Frame(tf, bg=SB); ipr.pack(fill="x", pady=2)
        self._e_ipfile = self._entry(ipr, self._v_ipfile)
        self._e_ipfile.pack(side="left", fill="x", expand=True)
        self._make_btn(ipr, "📂", CY, self._browse_ip).pack(side="left", padx=2)

        tk.Label(tf, text="Or paste IPs directly (one per line):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(6,0))
        self._ip_text = tk.Text(tf, height=4,
                                font=FONT_MONO_S, fg=WH, bg=BG,
                                insertbackground=CY, relief="flat",
                                highlightthickness=1,
                                highlightbackground=BORDER,
                                highlightcolor=CY)
        self._ip_text.pack(fill="x", pady=2)

        tk.Label(tf, text="SSH Port:", font=FONT_SMALL, fg=DM, bg=SB).pack(
            anchor="w", pady=(6,0))
        self._v_port = tk.StringVar(value="22")
        self._entry(tf, self._v_port, width=8).pack(anchor="w", pady=2)

        # ── CREDENTIALS ──
        self._sec(sb, "CREDENTIALS")
        cf = tk.Frame(sb, bg=SB); cf.pack(fill="x", padx=12, pady=4)

        # Wordlist
        self._wl_frame = tk.Frame(cf, bg=SB)
        self._wl_frame.pack(fill="x")
        tk.Label(self._wl_frame, text="Username list:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        ur = tk.Frame(self._wl_frame, bg=SB); ur.pack(fill="x", pady=2)
        self._v_ufile = tk.StringVar()
        self._entry(ur, self._v_ufile).pack(side="left", fill="x", expand=True)
        self._make_btn(ur, "📂", CY, self._browse_users).pack(side="left", padx=2)
        tk.Label(self._wl_frame, text="Password list:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(6,0))
        pr = tk.Frame(self._wl_frame, bg=SB); pr.pack(fill="x", pady=2)
        self._v_pfile = tk.StringVar()
        self._entry(pr, self._v_pfile).pack(side="left", fill="x", expand=True)
        self._make_btn(pr, "📂", CY, self._browse_passwords).pack(side="left", padx=2)

        # Single
        self._single_frame = tk.Frame(cf, bg=SB)
        for label, attr, default, show in [
            ("Username:", "_v_user", "root", ""),
            ("Password:", "_v_pass", "",     "●"),
        ]:
            tk.Label(self._single_frame, text=label,
                     font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4,0))
            v = tk.StringVar(value=default)
            setattr(self, attr, v)
            self._entry(self._single_frame, v, show=show).pack(fill="x", pady=2)

        # Key
        self._key_frame = tk.Frame(cf, bg=SB)
        tk.Label(self._key_frame, text="Username:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_key_user = tk.StringVar(value="root")
        self._entry(self._key_frame, self._v_key_user).pack(fill="x", pady=2)
        tk.Label(self._key_frame, text="Key file (.pem / id_rsa / ed25519):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(6,0))
        kr = tk.Frame(self._key_frame, bg=SB); kr.pack(fill="x", pady=2)
        self._v_keyfile = tk.StringVar()
        self._entry(kr, self._v_keyfile).pack(side="left", fill="x", expand=True)
        self._make_btn(kr, "📂", MG, self._browse_key).pack(side="left", padx=2)
        tk.Label(self._key_frame, text="Key passphrase (if any):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(6,0))
        self._v_passphrase = tk.StringVar()
        self._entry(self._key_frame, self._v_passphrase, show="●").pack(
            fill="x", pady=2)

        # Stuffing  (user:pass list)
        self._stuffing_frame = tk.Frame(cf, bg=SB)
        tk.Label(self._stuffing_frame, text="Credential list (user:pass):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        sr = tk.Frame(self._stuffing_frame, bg=SB); sr.pack(fill="x", pady=2)
        self._v_stufffile = tk.StringVar()
        self._entry(sr, self._v_stufffile).pack(side="left", fill="x", expand=True)
        self._make_btn(sr, "📂", YL, self._browse_stuffing).pack(side="left", padx=2)

        # ── ENGINE OPTIONS ──
        self._sec(sb, "ENGINE OPTIONS")
        eo = tk.Frame(sb, bg=SB); eo.pack(fill="x", padx=12, pady=4)

        tk.Label(eo, text="Threads (1-200):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_threads = tk.IntVar(value=30)
        tk.Scale(eo, variable=self._v_threads,
                 from_=1, to=200, orient="horizontal",
                 bg=SB, fg=CY, troughcolor=BG,
                 highlightthickness=0, sliderlength=14,
                 activebackground=CY, font=FONT_SMALL).pack(fill="x", pady=2)

        tk.Label(eo, text="Timeout (sec):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4,0))
        self._v_timeout = tk.StringVar(value="5")
        self._entry(eo, self._v_timeout, width=8).pack(anchor="w", pady=2)

        tk.Label(eo, text="Delay between attempts (sec):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4,0))
        self._v_delay = tk.StringVar(value="0")
        self._entry(eo, self._v_delay, width=8).pack(anchor="w", pady=2)

        tk.Label(eo, text="Retry on transient error (0-3):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4,0))
        self._v_retries = tk.IntVar(value=1)
        tk.Scale(eo, variable=self._v_retries,
                 from_=0, to=3, orient="horizontal",
                 bg=SB, fg=YL, troughcolor=BG,
                 highlightthickness=0, sliderlength=14,
                 activebackground=YL, font=FONT_SMALL).pack(fill="x", pady=2)

        # ── FEATURES ──
        self._sec(sb, "FEATURES")
        ft = tk.Frame(sb, bg=SB); ft.pack(fill="x", padx=12, pady=4)
        self._v_prescan        = tk.BooleanVar(value=True)
        self._v_postcmds       = tk.BooleanVar(value=True)
        self._v_stop_on_success= tk.BooleanVar(value=False)
        self._v_skip_dupes     = tk.BooleanVar(value=True)
        self._v_grab_banner    = tk.BooleanVar(value=True)
        for text, var in [
            ("Port pre-scan (SSH alive check)",   self._v_prescan),
            ("Grab SSH banner fingerprint",        self._v_grab_banner),
            ("Post-auth command execution",        self._v_postcmds),
            ("Stop on first success per host",     self._v_stop_on_success),
            ("Skip duplicate credentials",         self._v_skip_dupes),
        ]:
            tk.Checkbutton(ft, text=text, variable=var,
                           font=FONT_SMALL, fg=WH, bg=SB,
                           activeforeground=CY, activebackground=SB,
                           selectcolor=BG).pack(anchor="w", pady=1)

        self._make_btn(ft, "⚙  Edit Post-Auth Commands", MG,
                       self._open_cmd_editor).pack(fill="x", pady=(6,2))

        # ── ACTIONS ──
        self._sec(sb, "ACTIONS")
        af = tk.Frame(sb, bg=SB); af.pack(fill="x", padx=12, pady=4)
        self._btn_start = self._make_btn(af, "▶  START AUDIT", GR, self._start)
        self._btn_start.pack(fill="x", pady=2)
        self._btn_stop = self._make_btn(af, "■  STOP", RD, self._stop)
        self._btn_stop.pack(fill="x", pady=2)
        self._btn_stop.config(state="disabled")
        self._make_btn(af, "🗑   Clear All Results", OR, self._clear).pack(
            fill="x", pady=2)
        self._make_btn(af, "❓  Help", CY, self._show_help).pack(
            fill="x", pady=2)

        # ── EXPORT ──
        self._sec(sb, "EXPORT")
        ef = tk.Frame(sb, bg=SB); ef.pack(fill="x", padx=12, pady=4)
        for lbl, col, fn in [
            ("💾  Export CSV",         DM, self._exp_csv),
            ("💾  Export JSON",        DM, self._exp_json),
            ("💾  Export TXT",         DM, self._exp_txt),
            ("🌐  Export HTML Report", ACCENT, self._exp_html),
            ("🔑  Export Success Creds", GR, self._exp_creds),
            ("💾  Save Audit Profile",  MG, self._save_profile),
            ("📂  Load Audit Profile",  MG, self._load_profile),
        ]:
            self._make_btn(ef, lbl, col, fn).pack(fill="x", pady=2)

        self._on_mode_change()

    # ── MAIN PANEL ────────────────────────────────────────────────────────────
    def _build_main(self, parent):
        main = tk.Frame(parent, bg=BG)
        main.pack(side="left", fill="both", expand=True)

        # ── STATS BAR ──
        stats = tk.Frame(main, bg=SB2, height=78)
        stats.pack(fill="x"); stats.pack_propagate(False)
        self._stat_lbls: Dict[str, tk.Label] = {}
        for label, key, col in [
            ("TOTAL",    "total",   WH),
            ("SCANNED",  "scanned", DM),
            ("SUCCESS",  "success", GR),
            ("FAILED",   "failed",  RD),
            ("SKIPPED",  "skipped", OR),
            ("SPEED",    "speed",   CY),
            ("ETA",      "eta",     MG),
        ]:
            card = tk.Frame(stats, bg=SB2, relief="flat")
            card.pack(side="left", expand=True, fill="both", padx=3, pady=4)
            tk.Label(card, text=label, font=FONT_SMALL,
                     fg=DM, bg=SB2).pack(pady=(4,0))
            lbl = tk.Label(card, text="—",
                           font=("Consolas", 16, "bold"),
                           fg=col, bg=SB2)
            lbl.pack()
            self._stat_lbls[key] = lbl

        # ── PROGRESS ──
        pf = tk.Frame(main, bg=BG)
        pf.pack(fill="x", padx=14, pady=(4,0))
        style = ttk.Style()
        style.configure("SSH.Horizontal.TProgressbar",
                         troughcolor=SB, background=GR2,
                         bordercolor=BORDER, lightcolor=GR, darkcolor=GR)
        self._progress = ttk.Progressbar(
            pf, orient="horizontal", mode="determinate",
            style="SSH.Horizontal.TProgressbar")
        self._progress.pack(fill="x")
        self._prog_lbl = tk.Label(pf, text="",
                                   font=FONT_SMALL, fg=DM, bg=BG)
        self._prog_lbl.pack(anchor="e")

        nb = ttk.Notebook(main); nb.pack(fill="both", expand=True)
        style.configure("TNotebook",
                         background=BG, borderwidth=0)
        style.configure("TNotebook.Tab",
                         background=SB2, foreground=DM,
                         font=FONT_BOLD, padding=[14,6], borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", CY)])

        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  ALL RESULTS  ")
        self._build_results_tab(t1)

        t2 = tk.Frame(nb, bg=BG); nb.add(t2, text="  ✔ SUCCESS  ")
        self._build_success_tab(t2)

        t3 = tk.Frame(nb, bg=BG); nb.add(t3, text="  COMMAND OUTPUT  ")
        self._build_cmds_tab(t3)

        t4 = tk.Frame(nb, bg=BG); nb.add(t4, text="  🖥  LIVE SHELL  ")
        self._build_shell_tab(t4)

        t5 = tk.Frame(nb, bg=BG); nb.add(t5, text="  LIVE LOG  ")
        self._build_log_tab(t5)

        t6 = tk.Frame(nb, bg=BG); nb.add(t6, text="  ABOUT  ")
        self._build_about_tab(t6)

    # ── RESULTS TAB ───────────────────────────────────────────────────────────
    def _build_results_tab(self, parent):
        top = tk.Frame(parent, bg=SB2, height=32)
        top.pack(fill="x"); top.pack_propagate(False)
        self._res_lbl = tk.Label(top, text="+-- ALL RESULTS",
                                  font=FONT_BOLD, fg=YL, bg=SB2, padx=12)
        self._res_lbl.pack(side="left", pady=6)

        # Filter bar
        ff = tk.Frame(top, bg=SB2); ff.pack(side="right", padx=8)
        tk.Label(ff, text="Filter:", font=FONT_SMALL, fg=DM, bg=SB2).pack(
            side="left")
        self._v_filter = tk.StringVar()
        self._v_filter.trace_add("write", self._apply_filter)
        fe = tk.Entry(ff, textvariable=self._v_filter,
                      font=FONT_MONO_S, fg=WH, bg=BG,
                      insertbackground=CY, relief="flat",
                      highlightthickness=1, highlightbackground=BORDER,
                      highlightcolor=CY, width=20)
        fe.pack(side="left", padx=4)
        # Status filter
        self._v_fstatus = tk.StringVar(value="ALL")
        fm = ttk.Combobox(ff, textvariable=self._v_fstatus,
                          values=["ALL","SUCCESS","FAILED","SKIPPED"],
                          width=10, font=FONT_MONO_S,
                          style="OWL.TCombobox", state="readonly")
        fm.pack(side="left")
        fm.bind("<<ComboboxSelected>>", self._apply_filter)

        style = ttk.Style()
        style.configure("Res.Treeview",
                         background=BG, foreground=WH,
                         fieldbackground=BG, rowheight=24,
                         font=FONT_MONO_S)
        style.configure("Res.Treeview.Heading",
                         background=SB2, foreground=YL,
                         font=FONT_BOLD, relief="flat")
        style.map("Res.Treeview",
                  background=[("selected", BORDER)],
                  foreground=[("selected", CY)])

        cols = ("host","port","user","pass_key","mode","fingerprint",
                "status","error","dur","ts")
        self._tree = ttk.Treeview(parent, columns=cols, show="headings",
                                   style="Res.Treeview", selectmode="browse")
        for col, hdr, w in [
            ("host",        "Host/IP",      140),
            ("port",        "Port",          50),
            ("user",        "Username",     110),
            ("pass_key",    "Pass / Key",   130),
            ("mode",        "Mode",          75),
            ("fingerprint", "Fingerprint",  170),
            ("status",      "Status",        75),
            ("error",       "Info",         190),
            ("dur",         "Sec",           50),
            ("ts",          "Timestamp",    135),
        ]:
            self._tree.heading(col, text=hdr,
                               command=lambda c=col: self._sort_tree(c))
            self._tree.column(col, width=w, anchor="w")

        vs = ttk.Scrollbar(parent, orient="vertical",
                            command=self._tree.yview)
        hs = ttk.Scrollbar(parent, orient="horizontal",
                            command=self._tree.xview)
        self._tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        vs.pack(side="right", fill="y")
        self._tree.pack(side="left", fill="both", expand=True)

        self._tree.tag_configure("success", foreground=GR)
        self._tree.tag_configure("failed",  foreground=RD)
        self._tree.tag_configure("skipped", foreground=OR)
        self._tree.bind("<<TreeviewSelect>>", self._on_result_select)

        self._sort_col = ""
        self._sort_rev = False

    # ── SUCCESS TAB ───────────────────────────────────────────────────────────
    def _build_success_tab(self, parent):
        top = tk.Frame(parent, bg=SB2, height=32)
        top.pack(fill="x"); top.pack_propagate(False)
        self._suc_lbl = tk.Label(top, text="+-- SUCCESSFUL LOGINS  ·  0",
                                  font=FONT_BOLD, fg=GR, bg=SB2, padx=12)
        self._suc_lbl.pack(side="left", pady=6)

        style = ttk.Style()
        style.configure("Suc.Treeview",
                         background=BG, foreground=WH,
                         fieldbackground=BG, rowheight=26,
                         font=FONT_MONO_S)
        style.configure("Suc.Treeview.Heading",
                         background=SB2, foreground=GR,
                         font=FONT_BOLD, relief="flat")

        cols = ("host","port","user","pass_key","mode",
                "fingerprint","banner","ts")
        self._suc_tree = ttk.Treeview(parent, columns=cols,
                                       show="headings", style="Suc.Treeview")
        for col, hdr, w in [
            ("host",        "Host/IP",      160),
            ("port",        "Port",          50),
            ("user",        "Username",     120),
            ("pass_key",    "Pass / Key",   150),
            ("mode",        "Mode",          75),
            ("fingerprint", "Fingerprint",  180),
            ("banner",      "Raw Banner",   230),
            ("ts",          "Timestamp",    140),
        ]:
            self._suc_tree.heading(col, text=hdr)
            self._suc_tree.column(col, width=w, anchor="w")

        vs = ttk.Scrollbar(parent, orient="vertical",
                            command=self._suc_tree.yview)
        self._suc_tree.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        self._suc_tree.pack(side="left", fill="both", expand=True)
        self._suc_tree.tag_configure("success", foreground=GR)
        self._suc_tree.bind("<<TreeviewSelect>>", self._on_suc_select)

    # ── COMMAND OUTPUT TAB ────────────────────────────────────────────────────
    def _build_cmds_tab(self, parent):
        top = tk.Frame(parent, bg=SB2, height=32)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- POST-AUTH COMMAND OUTPUT  (click a row in Results)",
                 font=FONT_BOLD, fg=MG, bg=SB2, padx=12).pack(side="left", pady=6)

        self._cmd_area = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=14, pady=8, state="disabled")
        self._cmd_area.pack(fill="both", expand=True)
        self._cmd_area.tag_config("host", foreground=CY,  font=FONT_BOLD)
        self._cmd_area.tag_config("cmd",  foreground=YL,  font=FONT_BOLD)
        self._cmd_area.tag_config("out",  foreground=WH2)
        self._cmd_area.tag_config("sep",  foreground=BORDER)
        self._cmd_area.tag_config("none", foreground=DM)
        self._cmd_area.tag_config("ok",   foreground=GR)

    # ── LIVE SHELL TAB ────────────────────────────────────────────────────────
    def _build_shell_tab(self, parent):
        top = tk.Frame(parent, bg=SB2, height=32)
        top.pack(fill="x"); top.pack_propagate(False)
        self._shell_status_lbl = tk.Label(
            top, text="+-- LIVE SHELL  (select a SUCCESS row first)",
            font=FONT_BOLD, fg=DM, bg=SB2, padx=12)
        self._shell_status_lbl.pack(side="left", pady=6)

        self._shell_out = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=14, pady=8, state="disabled", height=22)
        self._shell_out.pack(fill="both", expand=True)
        self._shell_out.tag_config("prompt", foreground=CY, font=FONT_BOLD)
        self._shell_out.tag_config("out",    foreground=WH2)
        self._shell_out.tag_config("err",    foreground=RD)
        self._shell_out.tag_config("info",   foreground=DM)

        bf = tk.Frame(parent, bg=SB2, height=38)
        bf.pack(fill="x"); bf.pack_propagate(False)
        tk.Label(bf, text="$", font=FONT_BOLD, fg=GR, bg=SB2,
                 padx=8).pack(side="left")
        self._v_shell_cmd = tk.StringVar()
        ce = tk.Entry(bf, textvariable=self._v_shell_cmd,
                      font=FONT_MONO, fg=WH, bg=BG,
                      insertbackground=CY, relief="flat",
                      highlightthickness=1, highlightbackground=BORDER,
                      highlightcolor=CY)
        ce.pack(side="left", fill="x", expand=True, pady=4)
        ce.bind("<Return>", lambda e: self._shell_exec())
        self._make_btn(bf, "Run", GR, self._shell_exec).pack(
            side="left", padx=6, pady=4)
        self._make_btn(bf, "Clear", DM, self._shell_clear).pack(
            side="left", padx=2, pady=4)

    # ── LOG TAB ───────────────────────────────────────────────────────────────
    def _build_log_tab(self, parent):
        top = tk.Frame(parent, bg=SB2, height=32)
        top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text="+-- LIVE LOG",
                 font=FONT_BOLD, fg=YL, bg=SB2, padx=12).pack(
                     side="left", pady=6)
        self._make_btn(top, "Clear", OR, self._clear_log).pack(
            side="right", padx=8, pady=4)

        self._log_area = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=12, pady=6, state="disabled")
        self._log_area.pack(fill="both", expand=True)
        self._log_area.tag_config("ok",   foreground=GR)
        self._log_area.tag_config("err",  foreground=RD)
        self._log_area.tag_config("warn", foreground=OR)
        self._log_area.tag_config("info", foreground=CY)
        self._log_area.tag_config("dim",  foreground=DM)

    # ── ABOUT TAB ─────────────────────────────────────────────────────────────
    def _build_about_tab(self, parent):
        cf = tk.Frame(parent, bg=BG); cf.pack(expand=True)
        tk.Label(cf, text=ASCII_OWL,
                 font=("Consolas", 14), fg=CY, bg=BG,
                 justify="center").pack(pady=20)
        tk.Label(cf, text=TOOL_NAME,
                 font=("Consolas", 28, "bold"), fg=CY, bg=BG).pack()
        tk.Label(cf, text="SSH Credential Audit Suite",
                 font=("Consolas", 13), fg=MG, bg=BG).pack(pady=4)
        for label, val in [
            ("Version",   VERSION),
            ("Developer", DEV),
            ("Website",   SITE),
            ("Year",      YEAR),
            ("Modes",     "Wordlist · Single · Key-based · Stuffing"),
            ("Features",  "CIDR/Range · Pre-scan · Banner FP · Live Shell · Profiles"),
            ("Export",    "CSV · JSON · TXT · HTML Report"),
            ("Library",   "paramiko" + (" ✔" if HAVE_PARAMIKO else " ✘ not installed")),
        ]:
            row = tk.Frame(cf, bg=BG); row.pack()
            tk.Label(row, text=f"{label}:",
                     font=FONT_BOLD, fg=DM, bg=BG,
                     width=14, anchor="e").pack(side="left")
            tk.Label(row, text=val,
                     font=FONT_LABEL, fg=WH, bg=BG).pack(side="left")

        tk.Label(cf,
                 text="\n  ⚠  Authorised security testing and research use only.",
                 font=FONT_BOLD, fg=OR, bg=BG).pack(pady=8)

    # ── STATUS BAR ────────────────────────────────────────────────────────────
    def _build_statusbar(self):
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=SB2, height=26)
        bar.pack(fill="x"); bar.pack_propagate(False)
        self._dot = tk.Label(bar, text="●", font=FONT_SMALL, fg=DM, bg=SB2)
        self._dot.pack(side="left", padx=(10,4))
        self._status_lbl = tk.Label(
            bar,
            text="Ready  —  load targets, configure options, and press START",
            font=FONT_SMALL, fg=DM, bg=SB2)
        self._status_lbl.pack(side="left")
        tk.Label(bar, text=f"{TOOL_NAME}  ·  {DEV}  ·  {SITE}",
                 font=FONT_SMALL, fg=BORDER, bg=SB2).pack(
                     side="right", padx=10)

    # ── HELPERS ───────────────────────────────────────────────────────────────
    def _entry(self, parent, var, width=None, show="") -> tk.Entry:
        kw = dict(textvariable=var, font=FONT_MONO_S, fg=WH, bg=BG,
                  insertbackground=CY, relief="flat", highlightthickness=1,
                  highlightbackground=BORDER, highlightcolor=CY, show=show)
        if width:
            kw["width"] = width
        return tk.Entry(parent, **kw)

    def _sec(self, parent, text):
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(8,0))
        tk.Label(parent, text=f"+-- {text}",
                 font=FONT_BOLD, fg=YL, bg=SB,
                 padx=10).pack(anchor="w", pady=(2,1))

    def _make_btn(self, parent, text, colour, cmd) -> tk.Button:
        btn = tk.Button(parent, text=text, font=FONT_BOLD,
                        fg=colour, bg=BG,
                        activeforeground=WH, activebackground=colour,
                        relief="flat", cursor="hand2",
                        bd=0, highlightthickness=1,
                        highlightbackground=BORDER, highlightcolor=colour,
                        padx=8, pady=5, command=cmd)
        btn.bind("<Enter>", lambda e: btn.config(bg=colour, fg=BG))
        btn.bind("<Leave>", lambda e: btn.config(bg=BG,     fg=colour))
        return btn

    def _set_status(self, text, col=DM):
        self._dot.config(fg=col)
        self._status_lbl.config(text=text, fg=col)

    def _log(self, msg: str, col=WH):
        tag = {GR:"ok", RD:"err", OR:"warn", CY:"info", DM:"dim"}.get(col, "")
        self._log_write(
            f"[{datetime.now().strftime('%H:%M:%S')}] {msg}\n", tag)

    def _log_write(self, text, tag=""):
        self._log_area.config(state="normal")
        self._log_area.insert("end", text, tag)
        self._log_area.see("end")
        self._log_area.config(state="disabled")

    def _clear_log(self):
        self._log_area.config(state="normal")
        self._log_area.delete("1.0", "end")
        self._log_area.config(state="disabled")

    def _update_stats(self):
        self._stat_lbls["total"].config(text=str(self._total))
        self._stat_lbls["scanned"].config(text=str(self._scanned))
        self._stat_lbls["success"].config(text=str(self._success))
        self._stat_lbls["failed"].config(text=str(self._failed))
        self._stat_lbls["skipped"].config(text=str(self._skipped))
        self._res_lbl.config(
            text=f"+-- ALL RESULTS  ·  {len(self._results)}")
        self._suc_lbl.config(
            text=f"+-- SUCCESSFUL LOGINS  ·  {self._success}")

        if self._total > 0:
            self._progress["maximum"] = self._total
            self._progress["value"]   = self._scanned
            pct = int(self._scanned / self._total * 100)
            self._prog_lbl.config(
                text=f"{self._scanned} / {self._total}  ({pct}%)")

        # Speed & ETA
        if self._start_time and self._scanned > 0:
            elapsed = time.monotonic() - self._start_time
            spd = self._scanned / elapsed
            self._stat_lbls["speed"].config(
                text=f"{spd:.1f}/s")
            remaining = self._total - self._scanned
            if spd > 0:
                eta_sec = remaining / spd
                self._stat_lbls["eta"].config(
                    text=str(timedelta(seconds=int(eta_sec))))

    # ── MODE CHANGE ───────────────────────────────────────────────────────────
    def _on_mode_change(self):
        mode = self._v_mode.get()
        for f in (self._wl_frame, self._single_frame,
                  self._key_frame, self._stuffing_frame):
            f.pack_forget()
        {
            "Wordlist": self._wl_frame,
            "Single":   self._single_frame,
            "Key":      self._key_frame,
            "Stuffing": self._stuffing_frame,
        }[mode].pack(fill="x")

    # ── BROWSE HELPERS ────────────────────────────────────────────────────────
    def _browse_ip(self):
        p = filedialog.askopenfilename(
            title="Select IP list", filetypes=[("Text","*.txt"),("All","*.*")])
        if p:
            self._v_ipfile.set(p)
            self._log(f"IP list: {Path(p).name}", CY)

    def _browse_users(self):
        p = filedialog.askopenfilename(
            title="Username list", filetypes=[("Text","*.txt"),("All","*.*")])
        if p:
            self._v_ufile.set(p); self._log(f"Username list: {Path(p).name}", CY)

    def _browse_passwords(self):
        p = filedialog.askopenfilename(
            title="Password list", filetypes=[("Text","*.txt"),("All","*.*")])
        if p:
            self._v_pfile.set(p); self._log(f"Password list: {Path(p).name}", CY)

    def _browse_key(self):
        p = filedialog.askopenfilename(
            title="Private key file",
            filetypes=[("PEM/Key","*.pem *.key *.rsa *.pub"),("All","*.*")])
        if p:
            self._v_keyfile.set(p); self._log(f"Key file: {Path(p).name}", MG)

    def _browse_stuffing(self):
        p = filedialog.askopenfilename(
            title="Credential list (user:pass)",
            filetypes=[("Text","*.txt"),("All","*.*")])
        if p:
            self._v_stufffile.set(p)
            self._log(f"Credential list: {Path(p).name}", YL)

    # ── CMD EDITOR ────────────────────────────────────────────────────────────
    def _open_cmd_editor(self):
        dlg = CmdEditorDialog(self, self._post_cmds)
        self.wait_window(dlg)
        if dlg.result is not None:
            self._post_cmds = dlg.result
            self._log(f"[*] Post-auth commands updated: {len(self._post_cmds)} cmds", CY)

    # ── RESULT SELECTION ──────────────────────────────────────────────────────
    def _on_result_select(self, *_):
        sel = self._tree.selection()
        if not sel: return
        vals = self._tree.item(sel[0], "values")
        # Match on host+port+username+timestamp to get the exact row
        host, port, user, ts = vals[0], str(vals[1]), vals[2], vals[9]
        for r in self._results:
            if (r["host"] == host and str(r["port"]) == port
                    and r["username"] == user and r["ts"][:19] == ts):
                self._show_cmd_output(r)
                return
        # Fallback: match by host+user only
        for r in self._results:
            if r["host"] == host and r["username"] == user:
                self._show_cmd_output(r)
                break

    def _on_suc_select(self, *_):
        sel = self._suc_tree.selection()
        if not sel: return
        vals = self._suc_tree.item(sel[0], "values")
        # suc_tree cols: host(0),port(1),user(2),pass_key(3),mode(4),fp(5),banner(6),ts(7)
        host, port, user, ts = vals[0], str(vals[1]), vals[2], vals[7]
        matched = None
        for r in self._results:
            if (r["host"] == host and str(r["port"]) == port
                    and r["username"] == user and r["status"] == "SUCCESS"
                    and r["ts"][:19] == ts):
                matched = r
                break
        if matched is None:
            # Fallback: host+user
            for r in self._results:
                if r["host"] == host and r["username"] == user and r["status"] == "SUCCESS":
                    matched = r
                    break
        if matched:
            self._shell.load(matched)
            self._shell_status_lbl.config(
                text=f"+-- LIVE SHELL  ·  {matched['username']}@{matched['host']}:{matched['port']}",
                fg=GR)

    def _show_cmd_output(self, r: Dict):
        t = self._cmd_area
        t.config(state="normal")
        t.delete("1.0","end")

        def w(txt, tag=""): t.insert("end", txt, tag)

        fp = r.get("fingerprint","") or r.get("banner","")[:60]
        w(f"\n  ╔{'═'*58}╗\n", "host")
        w(f"  ║  {r['host']}:{r['port']}  [{r['username']}]"
          f"  {fp[:30]:<30}║\n", "host")
        w(f"  ╚{'═'*58}╝\n\n", "host")

        if r.get("status") == "SUCCESS":
            w(f"  Status    : ", "none")
            w("SUCCESS\n", "ok")
        creds = r.get("key_file") or r.get("password","")
        if creds:
            w(f"  Credential: {creds}\n", "none")
        if r.get("fingerprint"):
            w(f"  Fingerprint: {r['fingerprint']}\n", "none")
        w(f"  Duration  : {r.get('duration',0)}s\n\n", "none")

        cmds = r.get("cmd_output", {})
        if not cmds:
            w("  No command output — failed login or post-auth disabled.\n", "none")
        else:
            for cmd, out in cmds.items():
                w(f"  $ {cmd}\n", "cmd")
                for line in (out or "(no output)").splitlines():
                    w(f"  {line}\n", "out")
                w(f"  {'─'*58}\n", "sep")

        t.config(state="disabled")

    # ── LIVE SHELL ────────────────────────────────────────────────────────────
    def _shell_exec(self):
        cmd = self._v_shell_cmd.get().strip()
        if not cmd: return
        if not self._shell.active:
            self._shell_log("No active session — select a SUCCESS row first.\n", "err")
            return

        self._shell_log(
            f"{self._shell.username}@{self._shell.host}:{self._shell.port} $ {cmd}\n",
            "prompt")
        self._v_shell_cmd.set("")

        def run():
            out = SSHEngine.run_single_cmd(
                self._shell.host, self._shell.port,
                self._shell.username,
                self._shell.password,
                self._shell.key_file or None,
                self._shell.passphrase or None,
                cmd,
                timeout=float(self._v_timeout.get() or 10))
            self.after(0, lambda: self._shell_log(out + "\n", "out"))

        threading.Thread(target=run, daemon=True).start()

    def _shell_log(self, text, tag=""):
        self._shell_out.config(state="normal")
        self._shell_out.insert("end", text, tag)
        self._shell_out.see("end")
        self._shell_out.config(state="disabled")

    def _shell_clear(self):
        self._shell_out.config(state="normal")
        self._shell_out.delete("1.0","end")
        self._shell_out.config(state="disabled")

    # ── FILTER / SORT ─────────────────────────────────────────────────────────
    def _apply_filter(self, *_):
        query  = self._v_filter.get().lower()
        status = self._v_fstatus.get()
        all_items = self._tree.get_children()
        # Use detach/reattach for proper show/hide without color corruption
        # Keep track of detached items so we can restore them
        if not hasattr(self, "_detached_items"):
            self._detached_items: list = []
        # First reattach all previously hidden items
        for item in list(self._detached_items):
            try:
                self._tree.reattach(item, "", "end")
            except Exception:
                pass
        self._detached_items.clear()
        # Now detach items that don't match the filter
        for item in self._tree.get_children():
            vals = self._tree.item(item, "values")
            row_str = " ".join(str(v) for v in vals).lower()
            show = True
            if query and query not in row_str:
                show = False
            if status != "ALL" and vals[6] != status:
                show = False
            if not show:
                self._tree.detach(item)
                self._detached_items.append(item)

    def _sort_tree(self, col):
        children = [(self._tree.set(k, col), k)
                    for k in self._tree.get_children()]
        if self._sort_col == col:
            self._sort_rev = not self._sort_rev
        else:
            self._sort_rev = False
        self._sort_col = col
        children.sort(reverse=self._sort_rev)
        for i, (_, k) in enumerate(children):
            self._tree.move(k, "", i)

    # ── ENGINE START ──────────────────────────────────────────────────────────
    def _start(self):
        if not HAVE_PARAMIKO:
            messagebox.showerror(TOOL_NAME,
                "paramiko not installed.\nRun: pip install paramiko")
            return

        ok = messagebox.askyesno(
            TOOL_NAME + " — Authorisation",
            "OBruteSSH may only be used against systems you own\n"
            "or have EXPLICIT WRITTEN permission to test.\n\n"
            "Unauthorised access is illegal.\n\n"
            "Do you confirm written authorisation?",
            icon="warning")
        if not ok:
            self._log("[!] Audit aborted — authorisation not confirmed.", OR)
            return

        # Collect hosts
        raw_text = self._ip_text.get("1.0","end").strip()
        ip_file  = self._v_ipfile.get().strip()
        combined = raw_text
        if ip_file:
            try:
                combined = Path(ip_file).read_text(errors="replace") + "\n" + combined
            except Exception as e:
                messagebox.showerror(TOOL_NAME, f"IP file read error:\n{e}")
                return
        hosts = expand_targets(combined)
        if not hosts:
            messagebox.showwarning(TOOL_NAME, "No valid targets found."); return

        mode      = self._v_mode.get()
        try:
            port = int(self._v_port.get() or 22)
        except ValueError:
            messagebox.showerror(TOOL_NAME, "Invalid SSH port."); return
        if not (1 <= port <= 65535):
            messagebox.showerror(TOOL_NAME, "SSH port must be 1–65535."); return
        try:
            timeout = float(self._v_timeout.get() or 5)
            delay   = float(self._v_delay.get() or 0)
        except ValueError:
            messagebox.showerror(TOOL_NAME, "Invalid timeout/delay."); return
        if timeout <= 0:
            messagebox.showerror(TOOL_NAME, "Timeout must be > 0."); return
        threads   = max(1, min(200, self._v_threads.get()))
        retries   = self._v_retries.get()
        pre_scan  = self._v_prescan.get()
        post_cmds = self._v_postcmds.get()
        stop_first= self._v_stop_on_success.get()
        skip_dupes= self._v_skip_dupes.get()
        grab_bann = self._v_grab_banner.get()

        tasks: List[Tuple] = []
        seen_creds: Set[str] = set()

        def add_task(kind, h, port, u, p, kf, pp):
            key = hashlib.md5(f"{h}:{port}:{u}:{p}:{kf}".encode()).hexdigest()
            if skip_dupes and key in seen_creds:
                return
            seen_creds.add(key)
            tasks.append((kind, h, port, u, p, kf, pp))

        if mode == "Wordlist":
            uf = self._v_ufile.get().strip()
            pf = self._v_pfile.get().strip()
            if not uf or not pf:
                messagebox.showwarning(TOOL_NAME,
                    "Select username and password list files."); return
            try:
                users     = [l.strip() for l in Path(uf).read_text(
                    errors="replace").splitlines() if l.strip()]
                passwords = [l.strip() for l in Path(pf).read_text(
                    errors="replace").splitlines() if l.strip()]
            except Exception as e:
                messagebox.showerror(TOOL_NAME, f"List read error:\n{e}"); return
            for h in hosts:
                for u in users:
                    for p in passwords:
                        add_task("pw", h, port, u, p, None, None)

        elif mode == "Single":
            u = self._v_user.get().strip()
            p = self._v_pass.get()
            if not u:
                messagebox.showwarning(TOOL_NAME, "Enter a username."); return
            for h in hosts:
                add_task("pw", h, port, u, p, None, None)

        elif mode == "Key":
            u  = self._v_key_user.get().strip()
            kf = self._v_keyfile.get().strip()
            pp = self._v_passphrase.get() or None
            if not u or not kf:
                messagebox.showwarning(TOOL_NAME,
                    "Enter username and select key file."); return
            for h in hosts:
                add_task("key", h, port, u, None, kf, pp)

        elif mode == "Stuffing":
            sf = self._v_stufffile.get().strip()
            if not sf:
                messagebox.showwarning(TOOL_NAME,
                    "Select credential list (user:pass)."); return
            try:
                lines = [l.strip() for l in Path(sf).read_text(
                    errors="replace").splitlines()
                    if l.strip() and not l.startswith("#")]
            except Exception as e:
                messagebox.showerror(TOOL_NAME, f"Stuffing file error:\n{e}"); return
            for h in hosts:
                for line in lines:
                    if ":" in line:
                        u, _, p = line.partition(":")
                        add_task("pw", h, port, u.strip(), p, None, None)

        if not tasks:
            messagebox.showwarning(TOOL_NAME, "Task list is empty."); return

        if len(tasks) > 50_000:
            if not messagebox.askyesno(
                    TOOL_NAME,
                    f"About to queue {len(tasks):,} attempts.\n"
                    "This may take a long time and generate heavy traffic.\n\n"
                    "Continue?"):
                return

        self._total = self._scanned = self._success = \
            self._failed = self._skipped = 0
        self._total   = len(tasks)
        self._results.clear()
        self._prescan_cache.clear()
        self._prescan_events.clear()
        self._progress["value"] = 0
        for item in self._tree.get_children():     self._tree.delete(item)
        for item in self._suc_tree.get_children(): self._suc_tree.delete(item)

        self._stop_event.clear()
        self._running    = True
        self._start_time = time.monotonic()
        self._btn_start.config(state="disabled")
        self._btn_stop.config(state="normal")
        self._set_status(
            f"Running  ·  {self._total} tasks  ·  "
            f"{threads}T  ·  {mode} mode  ·  {len(hosts)} hosts", CY)
        self._log(
            f"[+] Audit started  ·  {self._total} tasks  ·  "
            f"Mode: {mode}  ·  Threads: {threads}  ·  Hosts: {len(hosts)}", GR)

        threading.Thread(
            target=self._engine,
            args=(tasks, threads, timeout, delay, retries,
                  pre_scan, post_cmds, stop_first, grab_bann),
            daemon=True).start()

    # ── ENGINE WORKER THREAD ──────────────────────────────────────────────────
    def _engine(self, tasks, threads, timeout, delay, retries,
                pre_scan, post_cmds, stop_first, grab_bann):
        try:
            def worker(task):
                if self._stop_event.is_set():
                    return None
                if delay > 0:
                    time.sleep(delay)

                kind, host, port, user = task[0], task[1], task[2], task[3]

                # Honour stop-on-first-success for this host
                with self._prescan_lock:
                    if stop_first and host in stopped_hosts_live:
                        return None

                # Pre-scan — only ONE thread probes each host; others wait
                if pre_scan:
                    prober = False
                    with self._prescan_lock:
                        if host in self._prescan_cache:
                            alive = self._prescan_cache[host]
                        elif host in self._prescan_events:
                            ev = self._prescan_events[host]
                            alive = None
                        else:
                            self._prescan_events[host] = threading.Event()
                            ev = self._prescan_events[host]
                            prober = True
                            alive = None
                    if prober:
                        alive = SSHEngine.is_ssh_alive(
                            host, port, timeout=min(timeout, 3.0))
                        with self._prescan_lock:
                            self._prescan_cache[host] = alive
                        ev.set()
                    elif alive is None:
                        ev.wait(timeout=timeout + 2.0)
                        with self._prescan_lock:
                            alive = self._prescan_cache.get(host, False)
                    if not alive:
                        r = {
                            "host": host, "port": port,
                            "username": user,
                            "password": task[4] or "",
                            "key_file": task[5] or "", "mode": kind,
                            "status": "SKIPPED",
                            "error": "Port closed/filtered",
                            "banner": "", "fingerprint": "",
                            "cmd_output": {}, "duration": 0.0,
                            "ts": datetime.now().isoformat(), "note": "",
                        }
                        self._q.put(("result", r))
                        return r

                # Banner grab (pre-auth) — applies to both pw and key modes
                pre_banner = ""
                if grab_bann:
                    pre_banner = SSHEngine.grab_banner(host, port, timeout=2.0)

                # Execute
                if kind == "pw":
                    r = SSHEngine.try_password(
                        host, port, user, task[4],
                        timeout, post_cmds, self._post_cmds, retries)
                    if not r.get("banner") and pre_banner:
                        r["banner"]      = pre_banner
                        r["fingerprint"] = fingerprint_banner(pre_banner)
                else:
                    r = SSHEngine.try_key(
                        host, port, user, task[5], task[6],
                        timeout, post_cmds, self._post_cmds)

                self._q.put(("result", r))
                if stop_first and r["status"] == "SUCCESS":
                    with self._prescan_lock:
                        stopped_hosts_live.add(host)
                    self._q.put(("stop_host", host))
                return r

            stopped_hosts: Set[str] = set()
            stopped_hosts_live: Set[str] = set()
            with ThreadPoolExecutor(max_workers=threads) as ex:
                futures = {ex.submit(worker, t): t for t in tasks}
                for fut in as_completed(futures):
                    if self._stop_event.is_set():
                        break
                    task = futures[fut]
                    host = task[1]
                    if stop_first and host in stopped_hosts:
                        continue
                    try:
                        r = fut.result()
                        if r and r.get("status") == "SUCCESS" and stop_first:
                            stopped_hosts.add(host)
                    except Exception:
                        pass

        except Exception as e:
            self._q.put(("log", f"Engine error: {e}", RD))
        finally:
            self._q.put(("done",))

    # ── QUEUE POLLER ──────────────────────────────────────────────────────────
    def _poll_queue(self):
        try:
            while True:
                item = self._q.get_nowait()
                kind = item[0]
                if kind == "result":
                    self._handle_result(item[1])
                elif kind == "log":
                    self._log(item[1], item[2] if len(item) > 2 else WH)
                elif kind == "done":
                    self._on_done()
                elif kind == "stop_host":
                    pass
        except queue.Empty:
            pass
        self.after(60, self._poll_queue)

    def _handle_result(self, r: Dict):
        self._results.append(r)
        status = r["status"]
        fp     = r.get("fingerprint","") or ""
        pk     = r.get("key_file") or r.get("password","")

        if status == "SUCCESS":
            self._success += 1
            self._log(
                f"[✔] SUCCESS  {r['host']}:{r['port']}  "
                f"{r['username']}  "
                f"{'[KEY]' if r.get('key_file') else r.get('password','')}  "
                f"{fp}", GR)
            self._suc_tree.insert("", "end",
                values=(r["host"], r["port"], r["username"],
                        pk, r.get("mode",""),
                        fp, r.get("banner","")[:60],
                        r["ts"][:19]),
                tags=("success",))
        elif status == "SKIPPED":
            self._skipped += 1
        else:
            self._failed += 1

        self._scanned += 1

        col_tag = {"SUCCESS":"success","SKIPPED":"skipped"}.get(status,"failed")
        self._tree.insert("", "end",
            values=(r["host"], r["port"], r["username"],
                    pk, r.get("mode",""),
                    fp, status,
                    r.get("error","")[:60],
                    r.get("duration",""),
                    r["ts"][:19]),
            tags=(col_tag,))
        children = self._tree.get_children()
        if children:
            self._tree.see(children[-1])

        self._update_stats()

    def _on_done(self):
        self._running = False
        self._btn_start.config(state="normal")
        self._btn_stop.config(state="disabled")
        elapsed = time.monotonic() - (self._start_time or time.monotonic())
        self._set_status(
            f"Done  ·  {self._scanned} scanned  ·  "
            f"{self._success} success  ·  {self._failed} failed  ·  "
            f"{self._skipped} skipped  ·  "
            f"{elapsed:.1f}s elapsed", GR)
        self._log(
            f"[+] Audit complete  ·  {self._success} credentials found  ·  "
            f"{elapsed:.1f}s", GR)

    # ── HELP ──────────────────────────────────────────────────────────────────
    def _show_help(self):
        dlg = tk.Toplevel(self)
        dlg.title(f"{TOOL_NAME}  —  Help & Usage Guide")
        dlg.configure(bg=BG)
        dlg.geometry("720x680")
        dlg.resizable(True, True)
        dlg.grab_set()

        # Header
        hf = tk.Frame(dlg, bg=SB); hf.pack(fill="x")
        tk.Label(hf, text="❓  Help & Usage Guide",
                 font=FONT_LARGE, fg=CY, bg=SB, padx=18, pady=10).pack(side="left")
        tk.Label(hf, text=f"{TOOL_NAME} {VERSION}",
                 font=FONT_SMALL, fg=DM, bg=SB, padx=12).pack(side="right", pady=10)
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")

        # Scrollable text area
        area = scrolledtext.ScrolledText(
            dlg, font=("Consolas", 10), bg=BG, fg=WH2,
            relief="flat", padx=20, pady=14,
            state="normal", wrap="word",
            highlightthickness=0)
        area.pack(fill="both", expand=True)

        # Tag styles
        area.tag_config("h1",   foreground=CY,  font=("Consolas", 12, "bold"))
        area.tag_config("h2",   foreground=YL,  font=("Consolas", 10, "bold"))
        area.tag_config("key",  foreground=GR,  font=("Consolas", 10, "bold"))
        area.tag_config("val",  foreground=WH,  font=("Consolas", 10))
        area.tag_config("dim",  foreground=DM,  font=("Consolas", 9))
        area.tag_config("warn", foreground=OR,  font=("Consolas", 10, "bold"))
        area.tag_config("sep",  foreground=BORDER)

        def w(txt, tag="val"): area.insert("end", txt, tag)
        def sec(title):
            w(f"\n{'─'*62}\n", "sep")
            w(f"  {title}\n", "h1")
            w(f"{'─'*62}\n", "sep")

        w(f"\n  {TOOL_NAME}  ·  SSH Credential Audit Suite  ·  {VERSION}\n", "h1")
        w(f"  {DEV}  ·  {SITE}\n", "dim")

        sec("ATTACK MODES")
        for mode, desc, detail in [
            ("🔑  Wordlist Brute-Force",
             "Tests every user × password combination from two wordlists.",
             "Provide a username list and a password list. All combinations\n"
             "  are queued across all target hosts."),
            ("🗝   Key-Based Auth",
             "Authenticates using a private key file (.pem / id_rsa / ed25519 / ecdsa).",
             "Select the key file and enter the passphrase if encrypted.\n"
             "  Supports RSA, Ed25519, ECDSA and DSS keys automatically."),
            ("🎯  Single Credential",
             "Tests one username + password pair against all targets.",
             "Fastest mode for known credentials or quick checks."),
            ("📋  Credential Stuffing",
             "Reads a user:pass list file (one credential pair per line).",
             "Format:  username:password  — lines starting with # are ignored."),
        ]:
            w(f"\n  {mode}\n", "h2")
            w(f"  {desc}\n", "val")
            w(f"  {detail}\n\n", "dim")

        sec("TARGET INPUT")
        for label, detail in [
            ("Single IP",        "192.168.1.10"),
            ("CIDR range",       "192.168.1.0/24  → expands all host IPs"),
            ("IP range",         "192.168.1.1-50  → 192.168.1.1 to .50"),
            ("Hostname",         "server.example.com"),
            ("File (📂 button)", "Load a .txt file — one target per line"),
            ("Paste directly",   "Type or paste IPs into the text box"),
        ]:
            w(f"  {'  '+label:<22}", "key")
            w(f"{detail}\n", "val")

        sec("ENGINE OPTIONS")
        for label, detail in [
            ("Threads (1–200)",         "Parallel SSH attempts. Higher = faster but more noise.\n"
                                         "                         Recommended: 10–50 for stable targets."),
            ("Timeout (sec)",           "Per-connection timeout. Default 5s.\n"
                                         "                         Increase for slow/remote targets."),
            ("Delay between attempts",  "Throttle: seconds to wait between each attempt.\n"
                                         "                         Use 0 for maximum speed."),
            ("Retry on transient error","0 = no retry.  1 = 1 extra attempt if SSH/timeout error.\n"
                                         "                         Does NOT retry AuthenticationException (wrong password)."),
        ]:
            w(f"\n  {label}\n", "h2")
            w(f"  {detail}\n", "dim")

        sec("FEATURES")
        for label, detail in [
            ("Port pre-scan",           "Checks SSH port is open before attempting auth.\n"
                                         "  Skips unreachable hosts → speeds up large scans."),
            ("Grab SSH banner",         "Reads SSH server banner before auth attempt.\n"
                                         "  Fingerprints: OpenSSH, Dropbear, Cisco, Bitvise…"),
            ("Post-auth commands",      "Runs a configurable list of commands on successful login.\n"
                                         "  View output in the COMMAND OUTPUT tab.\n"
                                         "  Edit commands via ⚙ Edit Post-Auth Commands button."),
            ("Stop on first success",   "Once a valid credential is found for a host,\n"
                                         "  remaining attempts for that host are skipped."),
            ("Skip duplicate creds",    "Deduplicates (host+user+password) across the task list."),
        ]:
            w(f"\n  {label}\n", "h2")
            w(f"  {detail}\n", "dim")

        sec("RESULT TABS")
        for tab, detail in [
            ("ALL RESULTS",       "Every attempt — SUCCESS (green), FAILED (red), SKIPPED (yellow).\n"
                                   "  Click any row to load its command output into the next tab.\n"
                                   "  Use the Filter box and Status dropdown to search results."),
            ("✔ SUCCESS",         "Only successful logins. Click a row to load it into Live Shell."),
            ("COMMAND OUTPUT",    "Shows post-auth command output for the selected result row."),
            ("🖥  LIVE SHELL",     "Select a SUCCESS row in the ✔ SUCCESS tab first.\n"
                                   "  Then type commands and press Enter or Run.\n"
                                   "  Each command opens a fresh SSH connection."),
            ("LIVE LOG",          "Real-time event log with timestamps."),
            ("ABOUT",             "Version, developer and library info."),
        ]:
            w(f"\n  {tab}\n", "h2")
            w(f"  {detail}\n", "dim")

        sec("EXPORT FORMATS")
        for fmt, detail in [
            ("CSV",  "Spreadsheet-compatible — all fields for all results."),
            ("JSON", "Full structured export including summary statistics."),
            ("TXT",  "Human-readable report — successful logins + full result list."),
            ("HTML", "Styled browser report with colour-coded table and summary badges."),
        ]:
            w(f"  {fmt:<8}", "key")
            w(f"{detail}\n", "val")

        sec("REQUIREMENTS & LEGAL")
        w("\n  Required:  ", "h2"); w("pip install paramiko\n", "val")
        w("\n  ⚠  ", "warn")
        w("AUTHORISED SECURITY TESTING AND RESEARCH USE ONLY.\n", "warn")
        w("  Use only on systems you own or have explicit written permission to test.\n", "dim")
        w("  Unauthorised access is illegal in most jurisdictions.\n\n", "dim")

        area.config(state="disabled")

        # Close button
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")
        bf = tk.Frame(dlg, bg=SB); bf.pack(fill="x")
        self._make_btn(bf, "Close", DM, dlg.destroy).pack(
            side="right", padx=12, pady=8)

    # ── STOP ──────────────────────────────────────────────────────────────────
    def _stop(self):
        self._stop_event.set()
        self._set_status("Stopping…", OR)
        self._log("[!] Stop requested by user.", OR)
        self._btn_stop.config(state="disabled")

    # ── CLEAR ─────────────────────────────────────────────────────────────────
    def _clear(self):
        if hasattr(self, "_detached_items"):
            for item in list(self._detached_items):
                try:
                    self._tree.reattach(item, "", "end")
                except Exception:
                    pass
            self._detached_items.clear()
        self._results.clear()
        for item in self._tree.get_children():     self._tree.delete(item)
        for item in self._suc_tree.get_children(): self._suc_tree.delete(item)
        self._total = self._scanned = self._success = \
            self._failed = self._skipped = 0
        self._progress["value"] = 0
        self._update_stats()
        self._set_status("Cleared.", DM)
        self._log("[*] Results cleared.", DM)

    # ── EXPORT ────────────────────────────────────────────────────────────────
    def _exp_csv(self):
        if not self._results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV","*.csv")],
            initialfile=f"obrutessh_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
        if not fn: return
        fields = ["host","port","username","password","key_file","mode",
                  "fingerprint","status","error","banner","duration","ts"]
        with open(fn, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for r in _report_rows(self._results):
                w.writerow({k: r.get(k,"") for k in fields})
        self._set_status(f"CSV → {fn}", GR)
        self._log(f"[+] CSV exported: {fn}", GR)

    def _exp_json(self):
        if not self._results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON","*.json")],
            initialfile=f"obrutessh_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        if not fn: return
        payload = {
            "tool": TOOL_NAME, "version": VERSION,
            "dev": DEV, "site": SITE,
            "exported": datetime.now().isoformat(),
            "summary": {
                "total": self._total, "scanned": self._scanned,
                "success": self._success, "failed": self._failed,
                "skipped": self._skipped,
            },
            "results": list(_report_rows(self._results)),
        }
        Path(fn).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        self._set_status(f"JSON → {fn}", GR)
        self._log(f"[+] JSON exported: {fn}", GR)

    def _exp_txt(self):
        if not self._results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text","*.txt")],
            initialfile=f"obrutessh_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if not fn: return
        lines = [
            f"{TOOL_NAME} {VERSION}  ·  {DEV}  ·  {SITE}",
            "=" * 64,
            f"Exported : {datetime.now().isoformat()}",
            f"Total    : {self._total}  |  Scanned: {self._scanned}  |  "
            f"Success: {self._success}  |  Failed: {self._failed}  |  "
            f"Skipped: {self._skipped}", "",
            "── SUCCESSFUL LOGINS ─────────────────────────────────────────",
        ]
        for r in _report_rows(self._results):
            if r["status"] == "SUCCESS":
                pk = r.get("key_file") or r.get("password","")
                lines.append(
                    f"  {r['host']}:{r['port']}  {r['username']}  {pk}  "
                    f"[{r.get('fingerprint','')}]  [{r['ts'][:19]}]")
        lines += ["", "── ALL RESULTS ────────────────────────────────────────────────"]
        for r in _report_rows(self._results):
            pk = r.get("key_file") or r.get("password","")
            lines.append(
                f"  [{r['status']:<8}]  {r['host']}:{r['port']}  "
                f"{r['username']}  {pk}  {r.get('error','')}  "
                f"[{r['ts'][:19]}]")
        Path(fn).write_text("\n".join(lines), encoding="utf-8")
        self._set_status(f"TXT → {fn}", GR)
        self._log(f"[+] TXT exported: {fn}", GR)

    def _exp_html(self):
        if not self._results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML","*.html")],
            initialfile=f"obrutessh_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        if not fn: return

        def esc(s): return html_mod.escape(str(s), quote=True)

        rows_all = ""
        rows_suc = ""
        for r in _report_rows(self._results):
            pk  = esc(r.get("key_file") or r.get("password",""))
            cls = {"SUCCESS":"suc","SKIPPED":"ski"}.get(r["status"],"fail")
            td  = lambda v: f"<td>{esc(v)}</td>"
            row = (f'<tr class="{cls}">'
                   + td(r["host"]) + td(r["port"]) + td(r["username"])
                   + td(pk) + td(r.get("mode","")) + td(r.get("fingerprint",""))
                   + td(r["status"]) + td(r.get("error",""))
                   + td(r.get("duration","")) + td(r["ts"][:19])
                   + "</tr>\n")
            rows_all += row
            if r["status"] == "SUCCESS":
                rows_suc += row

        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>{TOOL_NAME} {VERSION} — Report</title>
<style>
 body{{font-family:Consolas,monospace;background:#0d1117;color:#e6edf3;margin:0;padding:0}}
 header{{background:#161b22;padding:20px 32px;border-bottom:1px solid #30363d}}
 h1{{color:#39c5cf;margin:0;font-size:22px}} h2{{color:#e3b341;margin:20px 0 8px}}
 .meta{{color:#8b949e;font-size:12px;margin-top:6px}}
 .badge{{display:inline-block;padding:3px 10px;border-radius:4px;
          font-size:12px;margin:0 4px}}
 .bg{{background:#238636}} .br{{background:#b91c1c}} .by{{background:#d29922}}
 section{{padding:18px 32px}}
 table{{width:100%;border-collapse:collapse;font-size:12px}}
 th{{background:#161b22;color:#e3b341;padding:8px 10px;text-align:left;
     border-bottom:2px solid #30363d;position:sticky;top:0}}
 td{{padding:6px 10px;border-bottom:1px solid #21262d}}
 tr.suc td{{color:#3fb950}} tr.fail td{{color:#f85149}} tr.ski td{{color:#d29922}}
 tr:hover td{{background:#21262d}}
 .wrap{{overflow-x:auto}}
</style></head><body>
<header>
 <h1>🦉 {TOOL_NAME} {VERSION} — SSH Audit Report</h1>
 <div class="meta">Developer: {DEV} · {SITE} · Exported: {esc(datetime.now().isoformat())}</div>
 <div style="margin-top:10px">
  <span class="badge bg">✔ SUCCESS: {self._success}</span>
  <span class="badge br">✘ FAILED: {self._failed}</span>
  <span class="badge by">⊘ SKIPPED: {self._skipped}</span>
  <span class="badge" style="background:#30363d">Total: {self._total}</span>
 </div>
</header>
<section>
<h2>Successful Logins</h2>
<div class="wrap"><table>
 <tr><th>Host</th><th>Port</th><th>Username</th><th>Pass/Key</th>
     <th>Mode</th><th>Fingerprint</th><th>Status</th><th>Error</th>
     <th>Sec</th><th>Timestamp</th></tr>
{rows_suc or '<tr><td colspan="10" style="color:#8b949e">No successful logins.</td></tr>'}
</table></div>
<h2>All Results</h2>
<div class="wrap"><table>
 <tr><th>Host</th><th>Port</th><th>Username</th><th>Pass/Key</th>
     <th>Mode</th><th>Fingerprint</th><th>Status</th><th>Error</th>
     <th>Sec</th><th>Timestamp</th></tr>
{rows_all}
</table></div>
</section>
<footer style="text-align:center;padding:20px;color:#30363d;font-size:11px">
 {TOOL_NAME} {VERSION} · {DEV} · {SITE} · Authorised security testing use only
</footer>
</body></html>"""

        Path(fn).write_text(html, encoding="utf-8")
        self._set_status(f"HTML Report → {fn}", GR)
        self._log(f"[+] HTML report exported: {fn}", GR)



    def _exp_creds(self):
        """Export successful logins with secrets redacted."""
        hits = [r for r in _report_rows(self._results) if r.get("status") == "SUCCESS"]
        if not hits:
            messagebox.showinfo(TOOL_NAME, "No successful logins yet."); return
        fn = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text","*.txt")],
            initialfile=f"obrutessh_creds_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if not fn: return
        lines = []
        for r in hits:
            secret = r.get("key_file") or r.get("password", "")
            lines.append(f"{r['host']}:{r['port']}:{r['username']}:{secret}")
        Path(fn).write_text("\n".join(lines) + "\n", encoding="utf-8")
        self._set_status(f"Creds → {fn}", GR)
        self._log(f"[+] Success credentials exported: {fn}", GR)

    def _save_profile(self):
        """Save current sidebar settings as a reusable JSON profile."""
        fn = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON","*.json")],
            initialfile="obrutessh_profile.json")
        if not fn: return
        profile = {
            "tool": TOOL_NAME, "version": VERSION,
            "mode": self._v_mode.get(),
            "ip_file": self._v_ipfile.get(),
            "ip_text": self._ip_text.get("1.0", "end").strip(),
            "port": self._v_port.get(),
            "user_file": self._v_ufile.get(),
            "pass_file": self._v_pfile.get(),
            "single_user": self._v_user.get(),
            "key_user": self._v_key_user.get(),
            "key_file": self._v_keyfile.get(),
            "stuff_file": self._v_stufffile.get(),
            "threads": self._v_threads.get(),
            "timeout": self._v_timeout.get(),
            "delay": self._v_delay.get(),
            "retries": self._v_retries.get(),
            "prescan": self._v_prescan.get(),
            "postcmds": self._v_postcmds.get(),
            "stop_on_success": self._v_stop_on_success.get(),
            "skip_dupes": self._v_skip_dupes.get(),
            "grab_banner": self._v_grab_banner.get(),
            "post_cmds": list(self._post_cmds),
        }
        Path(fn).write_text(json.dumps(profile, indent=2), encoding="utf-8")
        self._set_status(f"Profile → {fn}", GR)
        self._log(f"[+] Audit profile saved: {fn}", GR)

    def _load_profile(self):
        fn = filedialog.askopenfilename(
            title="Load audit profile",
            filetypes=[("JSON","*.json"), ("All","*.*")])
        if not fn: return
        try:
            data = json.loads(Path(fn).read_text(encoding="utf-8"))
        except Exception as e:
            messagebox.showerror(TOOL_NAME, f"Cannot load profile:\n{e}")
            return
        self._v_mode.set(data.get("mode", "Wordlist"))
        self._v_ipfile.set(data.get("ip_file", ""))
        self._ip_text.delete("1.0", "end")
        self._ip_text.insert("1.0", data.get("ip_text", ""))
        self._v_port.set(str(data.get("port", "22")))
        self._v_ufile.set(data.get("user_file", ""))
        self._v_pfile.set(data.get("pass_file", ""))
        self._v_user.set(data.get("single_user", ""))
        self._v_key_user.set(data.get("key_user", ""))
        self._v_keyfile.set(data.get("key_file", ""))
        self._v_stufffile.set(data.get("stuff_file", ""))
        if "threads" in data:
            try: self._v_threads.set(int(data["threads"]))
            except Exception: pass
        self._v_timeout.set(str(data.get("timeout", "5")))
        self._v_delay.set(str(data.get("delay", "0")))
        if "retries" in data:
            try: self._v_retries.set(int(data["retries"]))
            except Exception: pass
        for var, key in [
            (self._v_prescan, "prescan"),
            (self._v_postcmds, "postcmds"),
            (self._v_stop_on_success, "stop_on_success"),
            (self._v_skip_dupes, "skip_dupes"),
            (self._v_grab_banner, "grab_banner"),
        ]:
            if key in data:
                var.set(bool(data[key]))
        if isinstance(data.get("post_cmds"), list) and data["post_cmds"]:
            self._post_cmds = list(data["post_cmds"])
        self._on_mode_change()
        self._set_status(f"Profile loaded ← {fn}", GR)
        self._log(f"[+] Audit profile loaded: {fn}", GR)
