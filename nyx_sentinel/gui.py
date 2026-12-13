"""Nyx Sentinel unified desktop shell (Tk + native Windows DWM caption).

Unprivileged, monitor-only M0.17 preview. All country/legacy list matches are
indicators; neither downloads nor UI controls make firewall-rule changes.
"""
from __future__ import annotations
from collections import deque
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Thread
from importlib.resources import files
import sys
import tkinter as tk
from unicodedata import combining, normalize
from tkinter import filedialog, messagebox, simpledialog, ttk
from . import __version__
from .countries_data import COUNTRIES
from .country import CountryError, CountryStore, CountryFeed
from .monitor import collect_connections
from .observations import FrequencyTracker
from .history import HistoryStore, export_rows, default_history_path
from .policy_preflight import load_local_list, make_policy_draft
from .ranges import ListError, RangeIndex
from .window_chrome import apply_caption_colors

DARK = {
    "base": "#091321", "shell": "#0B1625", "surface": "#122137", "subtle": "#17283F",
    "line": "#283B53", "text": "#EBF2FC", "muted": "#93A6BE", "accent": "#64A9FF",
    "success": "#40D8AD", "warning": "#FFC06A", "danger": "#FF7281", "input": "#0E1A2B",
}
LIGHT = {
    "base": "#EDF2F8", "shell": "#F7FAFE", "surface": "#FFFFFF", "subtle": "#F1F5FB",
    "line": "#D7E2F0", "text": "#182C45", "muted": "#687F98", "accent": "#276BE5",
    "success": "#087D63", "warning": "#966018", "danger": "#BB3543", "input": "#F6F8FD",
}
OBSERVATION_LIMIT = 4000
NAV = (("Overview", "overview"), ("Connections", "connections"),
       ("Country blocking", "countries"), ("IP blocklists", "lists"),
       ("Policy draft", "policy"), ("History & privacy", "history"),
       ("About & safety", "about"))


def _country_search_key(value: str) -> str:
    return ' '.join(''.join(c for c in normalize('NFKD', value.casefold())
                           if not combining(c)).split())


def country_matches(query: str) -> tuple[str, ...]:
    """Find offline country names, with exact ISO codes taking priority."""
    key = _country_search_key(query)
    code = key.upper()
    if code in COUNTRIES:
        return (code,)
    return tuple(code for code, name in COUNTRIES.items()
                 if not key or key in _country_search_key(name) or code.lower().startswith(key))


def _country_label(code: str) -> str:
    return f'{COUNTRIES[code]}  ({code})'


class Dashboard:
    def __init__(self, root: tk.Tk, *, review_endpoint=None, native_lab=None):
        self.root = root
        self.root.title("Nyx Sentinel   |   Project Resurrection")
        self.root.geometry("1240x790")
        self.root.minsize(1010, 650)
        self.root.protocol("WM_DELETE_WINDOW", self.exit)
        self.root.configure(bg=DARK["base"])
        try:
            self._app_icon = tk.PhotoImage(file=str(files("nyx_sentinel").joinpath("assets/sentinel_icon.png")))
            self.root.iconphoto(True, self._app_icon)
        except (tk.TclError, OSError, FileNotFoundError):
            self._app_icon = None

        self.dark = True
        self.palette = DARK
        self.active = True
        self.native_trial = None
        if native_lab is not None:
            from .native_desktop import DesktopTrial
            self.native_trial = DesktopTrial(native_lab)
        self.native_status = tk.StringVar()
        self.page = "native" if self.native_trial else "overview"
        self.poll_id = None
        self.queue_id = None
        self.closed = False
        self.current_country = "US"
        self.download_busy = False
        self.stage_busy = False
        self.exit_pending = False
        self.stage_queue: SimpleQueue = SimpleQueue()
        self.country_queue: SimpleQueue = SimpleQueue()
        self.preview_queue: SimpleQueue = SimpleQueue()
        self.preview_generation = 0
        self.preview_request = None
        self.preview_busy = False
        self.review_endpoint = review_endpoint
        self.review_queue: SimpleQueue = SimpleQueue()
        self.review_busy = False
        self.review_button = None
        self.review_status = tk.StringVar(value="Not configured; no service connection attempted." if review_endpoint is None
                                          else "Endpoint supplied by operator. No connection attempted.")
        self.country_store = CountryStore()
        self.country_indexes: dict[str, RangeIndex] = {}
        self.legacy_index: RangeIndex | None = None
        self.local_ip_list = None
        self.legacy_name = "No local list loaded"
        self.samples: deque[int] = deque(maxlen=90)
        self.history: deque[tuple[str, ...]] = deque(maxlen=2500)
        self.previous_ids: set[tuple] = set()
        self.frequency = FrequencyTracker()
        self.history_store = None
        self.history_status = tk.StringVar(value="Disk recording OFF · in-memory observations only")
        self.live_connections = 0
        self.live_matches = 0
        self.status_message = "Passive connection observations • enforcement NOT installed"
        self.download_message = "Updates run only when you request them."
        self.caption_integrated = False
        try:
            self.staged = set(self.country_store.staged())
            self._load_staged_indexes()
        except CountryError as exc:
            self.staged = set()
            self.country_indexes.clear()
            self.download_message = f"Staged cache requires inspection: {exc}"
        self.search_var = tk.StringVar(value="")
        self.stat_connections = tk.StringVar(value="—")
        self.stat_matches = tk.StringVar(value="0")
        self.stat_countries = tk.StringVar(value=str(len(self.staged)))
        self.stat_blocks = tk.StringVar(value="—")
        self.shell = None
        self.table = None
        self.graph = None
        self.country_status = None
        self.country_preview = None
        self.country_staged_list = None
        self.download_button = None
        self.country_choice = None
        self.notice_var = tk.StringVar(value=self.status_message)
        self._build_shell()
        self._schedule(300)
        self._queue_check()
        self.caption_id = self.root.after(150, self._initial_caption_theme)

    def _tk_label(self, parent, text="", *, size=10, color="text", bold=False,
                  textvariable=None, **kwargs):
        return tk.Label(parent, text=text, textvariable=textvariable,
                        font=("Segoe UI", size, "bold" if bold else "normal"),
                        fg=self.palette.get(color, color), bg=parent.cget("bg"), **kwargs)

    def _button(self, parent, text, callback, *, primary=False, warning=False, width=None):
        p = self.palette
        bg = p["accent"] if primary else p["subtle"]
        fg = "#081322" if primary and self.dark else ("#ffffff" if primary else p["text"])
        if warning:
            fg = p["warning"]
        btn = tk.Button(parent, text=text, command=callback, font=("Segoe UI", 10, "bold"),
                        bg=bg, fg=fg, activebackground=p["line"], activeforeground=p["text"],
                        relief="flat", bd=0, padx=15, pady=10, cursor="hand2",
                        highlightthickness=0)
        if width:
            btn.configure(width=width)
        return btn

    def _panel(self, parent, *, pad=17, bg_key="surface"):
        panel = tk.Frame(parent, bg=self.palette[bg_key], padx=pad, pady=pad,
                         highlightbackground=self.palette["line"], highlightthickness=1)
        return panel

    def _build_shell(self):
        p = self.palette
        for child in self.root.winfo_children():
            child.destroy()
        self.root.configure(bg=p["base"])
        self.table = None
        self.graph = None
        self.country_choice = None
        self.country_staged_list = None
        self.country_preview = None
        self.country_status = None
        self.download_button = None
        self.stage_country_button = None
        self.remove_country_button = None
        self.review_button = None

        self.native_apply_button = self.native_stop_button = None

        # Header blends into the real Windows titlebar via DWM caption colors.
        header = tk.Frame(self.root, bg=p["shell"], height=72)
        header.pack(fill="x")
        header.pack_propagate(False)
        mark = tk.Canvas(header, width=41, height=42, bg=p["shell"], highlightthickness=0)
        mark.pack(side="left", padx=(25, 11))
        mark.create_polygon(21, 3, 35, 9, 33, 28, 21, 37, 9, 28, 7, 9,
                            outline=p["accent"], width=2, fill=p["surface"])
        mark.create_line(14, 21, 19, 26, 29, 15, fill=p["success"], width=3)
        heading = tk.Frame(header, bg=p["shell"])
        heading.pack(side="left")
        self._tk_label(heading, "NYX SENTINEL", size=18, bold=True).pack(anchor="w")
        self._tk_label(heading, f"PROJECT RESURRECTION  /  M0.17 · {__version__}", size=8,
                       color="muted").pack(anchor="w", pady=(1, 0))

        self._button(header, "Light theme" if self.dark else "Dark theme", self._toggle_theme).pack(
            side="right", padx=(0, 22))
        tag = tk.Frame(header, bg=p["subtle"], padx=10, pady=6)
        tag.pack(side="right", padx=14)
        self._tk_label(tag, "●  ISOLATED LAB" if self.native_trial else "●  MONITOR ONLY",
                       size=9, color="warning", bold=True).pack()

        body = tk.Frame(self.root, bg=p["base"])
        body.pack(fill="both", expand=True)
        sidebar = tk.Frame(body, bg=p["shell"], width=222)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._tk_label(sidebar, "WORKSPACE", size=8, color="muted", bold=True).pack(
            anchor="w", padx=22, pady=(26, 14))
        nav = NAV + (("Lab blocking", "native"),) if self.native_trial else NAV
        for title, key in nav:
            selected = self.page == key
            row = tk.Frame(sidebar, bg=p["subtle"] if selected else p["shell"], height=48)
            row.pack(fill="x", padx=11, pady=3)
            row.pack_propagate(False)
            stripe = tk.Frame(row, bg=p["accent"] if selected else row["bg"], width=3)
            stripe.pack(side="left", fill="y")
            item = tk.Label(row, text=title, bg=row["bg"], anchor="w", padx=15,
                            fg=p["accent"] if selected else p["text"],
                            font=("Segoe UI", 10, "bold" if selected else "normal"),
                            cursor="hand2")
            item.pack(fill="both", expand=True, side="left")
            for w in (row, item, stripe):
                w.bind("<Button-1>", lambda _, target=key: self._navigate(target))
        self._tk_label(sidebar, "LOCAL-FIRST\nNO TELEMETRY\nNO SUBSCRIPTION", size=9,
                       color="muted", justify="left").pack(side="bottom", anchor="w",
                                                           padx=23, pady=22)

        self.main = tk.Frame(body, bg=p["base"], padx=27, pady=24)
        self.main.pack(side="left", fill="both", expand=True)
        self._build_page()
        bottom = tk.Frame(self.root, bg=p["shell"], height=34)
        bottom.pack(fill="x")
        bottom.pack_propagate(False)
        self._tk_label(bottom, textvariable=self.notice_var, size=9, color="muted").pack(
            side="left", padx=23)
        self._tk_label(bottom, "WIN 10/11  ·  UBUNTU/LUBUNTU", size=8, color="muted").pack(
            side="right", padx=22)
        self._style_tree()
        self._caption_theme()

    def _navigate(self, target):
        if self.page != target:
            self.page = target
            self._build_shell()

    def _page_header(self, title, subtitle):
        h = tk.Frame(self.main, bg=self.palette["base"])
        h.pack(fill="x", pady=(0, 20))
        self._tk_label(h, title, size=22, bold=True).pack(anchor="w")
        self._tk_label(h, subtitle, size=10, color="muted", wraplength=770,
                       justify="left").pack(anchor="w", pady=(5, 0))

    def _build_page(self):
        if self.page == "overview":
            self._overview()
        elif self.page == "connections":
            self._connections()
        elif self.page == "countries":
            self._countries()
        elif self.page == "lists":
            self._lists()
        elif self.page == "policy":
            self._policy_page()
        elif self.page == "native" and self.native_trial:
            self._native_page()
        elif self.page == "history":
            self._history_page()
        else:
            self._about()

    def _native_page(self):
        approval = self.native_trial.approval
        self._page_header("Isolated Linux blocking",
                          "Apply one administrator-approved policy in a disposable Linux lab. "
                          "Staging a country or changing the draft does not change this policy.")
        panel = self._panel(self.main)
        panel.pack(fill="x")
        self._tk_label(panel, f"{approval.count:,} effective prefixes · {approval.lease_seconds}s maximum lease",
                       size=12, bold=True).pack(anchor="w")
        self._tk_label(panel, approval.endpoint.digest, color="muted", wraplength=670,
                       justify="left").pack(anchor="w", pady=(5, 15))
        self.native_apply_button = self._button(panel, "Apply reviewed policy", self._apply_native, primary=True)
        self.native_apply_button.pack(anchor="w", pady=4)
        self.native_stop_button = self._button(panel, "Stop and verify cleanup", self._stop_native, warning=True)
        self.native_stop_button.pack(anchor="w", pady=4)
        self._tk_label(panel, textvariable=self.native_status, wraplength=680,
                       justify="left").pack(anchor="w", pady=(14, 0))
        self._render_native()

    def _apply_native(self):
        if self.native_trial.state != "READY":
            return
        if messagebox.askyesno("Apply reviewed lab policy",
                               "Activate the exact policy shown here until you stop it or its lease expires?",
                               parent=self.root, default=messagebox.NO):
            self.native_trial.apply()
            self._render_native()

    def _stop_native(self):
        self.native_trial.stop()
        self._render_native()

    def _render_native(self):
        state = self.native_trial.state
        self.native_status.set({
            "READY": "Ready. No trial started by this window.",
            "STARTING": "Connecting to the lab service and checking activation…",
            "ACTIVE": "Active. The lab service reports that the approved policy is installed.",
            "STOPPING": "Stop requested. Waiting for verified rule removal…",
            "OFF_CONFIRMED": "Off. The lab service verified that its trial rules were removed.",
            "NOT_APPLIED": "Not applied. This window did not request activation.",
            "UNCONFIRMED": "Unconfirmed. Check service-side cleanup before another trial.",
        }[state])
        if self.native_apply_button:
            self.native_apply_button.configure(state="normal" if state == "READY" else "disabled")
        if self.native_stop_button:
            self.native_stop_button.configure(state="normal" if state in ("STARTING", "ACTIVE") else "disabled")

    def _stat_card(self, parent, title, value_var, note, color="accent"):
        card = self._panel(parent, pad=17)
        card.pack(side="left", fill="both", expand=True, padx=(0, 10))
        self._tk_label(card, title.upper(), size=8, bold=True, color="muted").pack(anchor="w")
        self._tk_label(card, textvariable=value_var, size=25, bold=True, color=color).pack(
            anchor="w", pady=(9, 2))
        self._tk_label(card, note, size=9, color="muted", wraplength=210).pack(anchor="w")

    def _overview(self):
        self._page_header("Defense overview", "See what your system is doing without confusing indicators with confirmed attacks.")
        stats = tk.Frame(self.main, bg=self.palette["base"])
        stats.pack(fill="x", pady=(0, 17))
        self._stat_card(stats, "Observed sockets", self.stat_connections, "Current OS snapshot")
        self._stat_card(stats, "List matches", self.stat_matches, "Indicator only · partial above 4,000 sockets", "warning")
        self._stat_card(stats, "Country selections", self.stat_countries, "Staged, not enforcing", "success")
        self._stat_card(stats, "Verified blocked", self.stat_blocks, "Not available in monitor-only preview", "muted")
        panel = self._panel(self.main)
        panel.pack(fill="x", pady=(0, 17))
        self._tk_label(panel, "Connection activity", size=13, bold=True).pack(anchor="w")
        self._tk_label(panel, "Live socket count at each sample • does not include failed connection attempts",
                       size=9, color="muted").pack(anchor="w", pady=(3, 4))
        self.graph = tk.Canvas(panel, bg=self.palette["surface"], height=145,
                               highlightthickness=0)
        self.graph.pack(fill="x", expand=True)
        self.graph.bind("<Configure>", lambda _: self._draw_graph())
        panel2 = self._panel(self.main, pad=13)
        panel2.pack(fill="both", expand=True)
        row = tk.Frame(panel2, bg=panel2["bg"])
        row.pack(fill="x", pady=(0, 12))
        self._tk_label(row, "Recent observations", size=13, bold=True).pack(side="left")
        self._button(row, "View all", lambda: self._navigate("connections")).pack(side="right")
        self._create_tree(panel2, height=9)
        self._render_history()
        self._draw_graph()

    def _connections(self):
        self._page_header("Live connection activity",
                          "IPv4/IPv6 local and remote endpoints, OS state, and PID where supported. Rows show first observation, not a verified connection-start event.")
        tools = tk.Frame(self.main, bg=self.palette["base"])
        tools.pack(fill="x", pady=(0, 15))
        search = tk.Entry(tools, textvariable=self.search_var, font=("Segoe UI", 11),
                          bg=self.palette["surface"], fg=self.palette["text"],
                          insertbackground=self.palette["text"], relief="flat", bd=0,
                          highlightthickness=1, highlightbackground=self.palette["line"],
                          highlightcolor=self.palette["accent"])
        search.pack(side="left", fill="x", expand=True, ipady=9, padx=(0, 10))
        search.bind("<KeyRelease>", lambda _: self._render_history())
        self._button(tools, "Clear observations", self._clear).pack(side="right")
        self.pause_btn = self._button(tools, "Pause" if self.active else "Resume", self._toggle_monitor)
        self.pause_btn.pack(side="right", padx=(0, 10))
        frame = self._panel(self.main, pad=12)
        frame.pack(fill="both", expand=True)
        self._create_tree(frame, height=24)
        self._render_history()
        disclaimer = self._tk_label(self.main,
            "Socket snapshots cannot prove blocking, direction or attempts. History samples at most 4,000 sockets per poll; frequency indicators are not attacks.",
            size=9, color="warning")
        disclaimer.pack(anchor="w", pady=(13, 0))

    def _create_tree(self, parent, height=15):
        cols = ("Observed UTC", "Transport", "Local endpoint", "Remote endpoint", "State", "PID", "Indicator")
        container = tk.Frame(parent, bg=self.palette["surface"])
        container.pack(fill="both", expand=True)
        self.table = ttk.Treeview(container, columns=cols, show="headings", height=height,
                                  style="Sentinel.Treeview", selectmode="browse")
        sizes = (155, 85, 160, 165, 78, 50, 173) if self.page == "overview" else (170, 95, 185, 185, 90, 55, 185)
        for name, width in zip(cols, sizes):
            self.table.heading(name, text=name)
            self.table.column(name, minwidth=55, width=width, stretch=name in ("Local endpoint", "Remote endpoint", "Indicator"))
        scroll = ttk.Scrollbar(container, orient="vertical", command=self.table.yview, style="Sentinel.Vertical.TScrollbar")
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.table.tag_configure("match", foreground=self.palette["warning"])

    def _countries(self):
        self._page_header("Country IP blocking",
                          "Select a country, download its public IPv4/IPv6 prefixes, and review a local preview. Firewall blocking is not enabled in this engineering build.")
        row = tk.Frame(self.main, bg=self.palette["base"])
        row.pack(fill="both", expand=True)
        left = self._panel(row, pad=20)
        left.pack(side="left", fill="both", expand=True, padx=(0, 13))
        right = self._panel(row, pad=20)
        right.pack(side="left", fill="both", expand=True)
        self._tk_label(left, "Select a country", size=15, bold=True).pack(anchor="w")
        self._tk_label(left, "ISO 3166-1 countries • no account needed", size=9,
                       color="muted").pack(anchor="w", pady=(3, 14))
        self._country_names = {_country_label(code): code for code in COUNTRIES}
        self.country_query = tk.StringVar(master=left, value=_country_label(self.current_country))
        combo = ttk.Combobox(left, values=tuple(self._country_names), textvariable=self.country_query,
                             width=40, style="Sentinel.TCombobox", font=("Segoe UI", 11))
        combo.pack(fill="x", ipady=6)
        combo.bind("<FocusIn>", self._focus_country_choice, add="+")
        combo.bind("<<ComboboxSelected>>", lambda _: self._select_country(combo.get()))
        combo.bind("<Return>", self._commit_country_query)
        combo.bind("<Escape>", self._restore_country_choice)
        self.country_choice = combo
        self.country_search_hint = self._tk_label(left, "", size=9, color="muted")
        self.country_search_hint.pack(anchor="w", pady=(5, 0))
        self.country_query.trace_add("write", self._filter_country_choices)
        self.download_button = self._button(left, "Download / refresh country data", self._download_country, primary=True)
        self.download_button.pack(fill="x", pady=(15, 9))
        self.stage_country_button = self._button(left, "Stage this country for blocking", self._stage_country)
        self.stage_country_button.pack(fill="x")
        self._filter_country_choices()
        self._tk_label(left, "Staging records your desired policy only. It DOES NOT block traffic.",
                       size=9, color="warning", wraplength=355, justify="left").pack(anchor="w", pady=(12, 0))
        self._tk_label(left, "VALIDATED COUNTRY DATA", size=8, color="muted", bold=True).pack(
            anchor="w", pady=(22, 7))
        self.country_preview = self._tk_label(left, "", size=10, justify="left",
                                              wraplength=360, anchor="w")
        self.country_preview.pack(anchor="w")
        self.country_status = self._tk_label(left, self.download_message, size=9, color="muted",
                                             wraplength=355, justify="left", anchor="w")
        self.country_status.pack(anchor="w", pady=(15, 0))
        self._refresh_country_preview()

        self._tk_label(right, "Selected country rules", size=15, bold=True).pack(anchor="w")
        self._tk_label(right, "Prepared rules • not active on this computer", size=9,
                       color="warning").pack(anchor="w", pady=(3, 14))
        listarea = tk.Frame(right, bg=self.palette["input"], highlightbackground=self.palette["line"],
                            highlightthickness=1)
        listarea.pack(fill="both", expand=True)
        self.country_staged_list = tk.Listbox(listarea, font=("Segoe UI", 10),
                                              bg=self.palette["input"], fg=self.palette["text"],
                                              selectbackground=self.palette["accent"],
                                              relief="flat", bd=0, highlightthickness=0,
                                              activestyle="none", exportselection=False)
        self.country_staged_list.pack(fill="both", expand=True, padx=9, pady=10)
        self._refresh_staged_list()
        self.remove_country_button = self._button(right, "Remove selected staged country", self._remove_staged)
        self.remove_country_button.pack(fill="x", pady=(12, 5))
        self._sync_country_actions()
        self._tk_label(right, "Data: ipverse / geo-ip-blocks • CC0-1.0 • daily updated at source.\n"
                              "Country reflects registry data, not a reliable physical location.\n"
                              "Automatic blocking remains OFF. Essential network routes must survive.",
                       size=9, color="muted", justify="left", wraplength=370).pack(
            anchor="w", pady=(15, 2))

    def _focus_country_choice(self, _event):
        choice = self.country_choice
        if self._country_is_selected():
            choice.after_idle(lambda: choice.selection_range(0, "end")
                              if choice.winfo_exists() and choice.focus_get() == choice
                              and self._country_is_selected() else None)

    def _country_is_selected(self):
        choice = self.country_choice
        return bool(choice and choice.winfo_exists() and self.country_query.get() == _country_label(self.current_country))

    def _sync_country_actions(self):
        selected = self._country_is_selected()
        idle = not (self.download_busy or self.stage_busy or self.exit_pending)
        if self.download_button and self.download_button.winfo_exists():
            self.download_button.configure(state="normal" if selected and idle else "disabled")
        if self.stage_country_button and self.stage_country_button.winfo_exists():
            self.stage_country_button.configure(state="normal" if selected and idle else "disabled")
        if self.remove_country_button and self.remove_country_button.winfo_exists():
            self.remove_country_button.configure(state="normal" if idle else "disabled")

    def _filter_country_choices(self, *_):
        if not self.country_choice or not self.country_choice.winfo_exists():
            return
        if self._country_is_selected():
            labels = tuple(self._country_names)
            hint = "Type a country name or ISO code to search."
        else:
            labels = tuple(_country_label(code) for code in country_matches(self.country_query.get()))
            count = len(labels)
            if count == 0:
                hint = "No matching countries."
            elif count == 1:
                hint = "1 match. Press Enter or use the dropdown."
            else:
                hint = f"{count} matches. Choose one from the dropdown."
        self.country_choice.configure(values=labels)
        self.country_search_hint.configure(text=hint)
        self._sync_country_actions()
        self._refresh_country_preview()

    def _commit_country_query(self, _event=None):
        value = self.country_choice.get()
        if value in self._country_names:
            self._select_country(value)
        else:
            matches = country_matches(value)
            if len(matches) == 1:
                self._select_country(_country_label(matches[0]))
        return "break"

    def _restore_country_choice(self, _event=None):
        self.country_query.set(_country_label(self.current_country))
        return "break"

    def _select_country(self, selected: str):
        code = self._country_names.get(selected)
        if code:
            self.current_country = code
            self.country_query.set(_country_label(code))

    def _refresh_country_preview(self):
        if not self.country_preview or not self.country_preview.winfo_exists():
            return
        self.preview_generation += 1
        self.preview_request = None
        if self.country_status and self.country_status.winfo_exists():
            self.country_status.configure(text=self.download_message)
        if not self._country_is_selected():
            self.country_preview.configure(text="Choose a country to preview its local data.")
            return
        code = self.current_country
        self.country_preview.configure(text=f"Checking local country data ({code})…")
        self.preview_request = (self.preview_generation, code)
        self._start_country_preview()

    def _start_country_preview(self):
        # At most one reader and one coalesced pending selection; no Tk calls
        # from a worker. A slow old selection cannot overwrite the current one.
        if self.closed or self.preview_busy or self.preview_request is None:
            return
        generation, code = self.preview_request
        self.preview_request = None
        self.preview_busy = True
        store, results = self.country_store, self.preview_queue

        def worker():
            try:
                feed = store.get(code)
                report = (f"{feed.name} ({feed.code})\n"
                          f"IPv4: {len(feed.ipv4):,} prefixes\n"
                          f"IPv6: {len(feed.ipv6):,} prefixes\n"
                          f"Excluded protected entries: {feed.discarded:,}\n"
                          f"Last successful download: {feed.retrieved_utc}\n"
                          f"SHA-256: {feed.digest[:20]}…")
            except CountryError:
                report = "No validated local country file yet.\nSelect Download / refresh to retrieve it."
            except Exception:
                report = "Local country data could not be checked."
            results.put((generation, code, report))

        Thread(target=worker, daemon=True, name="sentinel-country-preview").start()

    def _drain_country_preview(self):
        try:
            generation, code, report = self.preview_queue.get_nowait()
        except Empty:
            return
        self.preview_busy = False
        if (generation == self.preview_generation and code == self.current_country
                and self.country_preview and self.country_preview.winfo_exists()
                and self._country_is_selected()):
            self.country_preview.configure(text=report)
        self._start_country_preview()

    def _refresh_staged_list(self):
        self.stat_countries.set(str(len(self.staged)))
        if not self.country_staged_list or not self.country_staged_list.winfo_exists():
            return
        self.country_staged_list.delete(0, "end")
        for code in sorted(self.staged):
            self.country_staged_list.insert("end", f"{COUNTRIES[code]} ({code}) — NOT ACTIVE")

    def _download_country(self):
        if self.download_busy or self.stage_busy or self.exit_pending or not self._country_is_selected():
            return
        code = self.current_country
        self.download_busy = True
        self.download_message = f"Downloading {COUNTRIES[code]} ({code})..."
        self._refresh_country_preview()
        self._sync_country_actions()
        store, results = self.country_store, self.country_queue
        needs_index = code in self.staged
        def worker():
            try:
                feed = store.refresh(code)
                try:
                    index = feed.index() if needs_index else None
                except Exception:
                    # The cache is already committed; do not misreport a
                    # rejected download or replace the previous monitor index.
                    results.put((code, feed, None, "Lookup preparation failed; previous monitor index retained."))
                    return
                results.put((code, feed, index, None))
            except Exception as exc:
                try:
                    store.get(code)
                    cache_status = "Validated local file retained."
                except CountryError:
                    try:
                        store._path(code).stat()
                    except FileNotFoundError:
                        cache_status = "No local file exists."
                    except OSError:
                        cache_status = "Local file status unavailable."
                    else:
                        cache_status = "Local file exists but validation failed."
                except Exception:
                    cache_status = "Local file status unavailable."
                results.put((code, None, None, f"{cache_status} {type(exc).__name__}: {exc}"))
        Thread(target=worker, daemon=True, name="sentinel-country-download").start()

    def _queue_check(self):
        if self.closed:
            return
        try:
            while True:
                code, feed, index, failure = self.country_queue.get_nowait()
                self.download_busy = False
                if feed is None:
                    self.download_message = f"Update rejected ({code}). {failure}"
                else:
                    self.download_message = (f"Validated {feed.count:,} IPv4/IPv6 prefixes for {feed.name}. "
                                             "No firewall rule was changed.")
                    if failure:
                        self.download_message += f" {failure}"
                    elif code in self.staged and index is not None:
                        self.country_indexes[code] = index
                self._sync_country_actions()
                self._refresh_country_preview()
        except Empty:
            pass
        try:
            while True:
                self.review_status.set(self.review_queue.get_nowait())
                self.review_busy = False
                if self.review_button and self.review_button.winfo_exists():
                    self.review_button.configure(state="normal")
        except Empty:
            pass
        self._drain_stage_change()
        if self.closed:
            return
        self._drain_country_preview()
        if self.native_trial:
            self.native_trial.drain()
            self._render_native()
        self.queue_id = self.root.after(250, self._queue_check)

    def _load_staged_indexes(self):
        self.country_indexes = self.country_store.load_indexes(self.staged)

    def _stage_country(self):
        if self.stage_busy or self.download_busy or self.exit_pending or not self._country_is_selected():
            return
        code = self.current_country
        if code in self.staged:
            self.download_message = f"{COUNTRIES[code]} already staged; no firewall rule is active."
            self._refresh_country_preview()
            return
        self._begin_stage_change(code, True)

    def _remove_staged(self):
        if self.stage_busy or self.download_busy or self.exit_pending:
            return
        box = self.country_staged_list
        if not box or not box.curselection():
            return
        code = sorted(self.staged)[box.curselection()[0]]
        self._begin_stage_change(code, False)

    def _begin_stage_change(self, code, adding):
        # One explicit selection mutation at a time, serialized with refresh.
        # Changing the search query does not retarget an already clicked action.
        self.stage_busy = True
        expected = tuple(sorted(self.staged))
        desired = tuple(self.staged | {code} if adding else self.staged - {code})
        store, results = self.country_store, self.stage_queue
        self.download_message = f"Preparing staged selection ({code}); enforcement remains OFF."
        self._sync_country_actions()
        self._refresh_country_preview()

        def worker():
            try:
                # Prepare lookup before committing intent. set_staged also
                # validates every retained feed; keep all of that work off Tk.
                index = store.get(code).index() if adding else None
                updated = store.set_staged(desired, expected_codes=expected)
                results.put((code, adding, updated, index, None))
            except CountryError as exc:
                results.put((code, adding, None, None, str(exc)))
            except Exception:
                results.put((code, adding, None, None, "Local selection preparation failed."))

        Thread(target=worker, daemon=True, name="sentinel-country-stage").start()

    def _drain_stage_change(self):
        try:
            code, adding, updated, index, failure = self.stage_queue.get_nowait()
        except Empty:
            return
        self.stage_busy = False
        if failure is not None:
            self.download_message = f"Staged request not saved ({code}): {failure}"
            if not self.exit_pending:
                messagebox.showerror("Country stage rejected" if adding else "Country removal rejected",
                                     f"Staging could not be completed.\n\n{failure}", parent=self.root)
        else:
            self.staged = set(updated)
            if adding:
                self.country_indexes[code] = index
                self.download_message = f"{COUNTRIES[code]} staged for future blocking; NOT ACTIVE."
            else:
                self.country_indexes.pop(code, None)
                self.download_message = f"Removed staged policy for {COUNTRIES[code]}; firewall unchanged."
            self._refresh_staged_list()
        if self.exit_pending:
            self.exit()
            return
        self._sync_country_actions()
        self._refresh_country_preview()

    def _lists(self):
        self._page_header("Classic IP blocklists", "Bring back PeerGuardian / PeerBlock-style list support with clear provenance and modern safety checks.")
        panel = self._panel(self.main, pad=21)
        panel.pack(fill="x")
        self._tk_label(panel, "Legacy and modern list formats", size=16, bold=True).pack(anchor="w")
        self._tk_label(panel, "P2P · P2B v1–v3 · eMule DAT · IPv4/IPv6 CIDR", size=11,
                       color="accent").pack(anchor="w", pady=(7, 15))
        self._button(panel, "Import local IP list", self._import_list, primary=True).pack(anchor="w")
        self.legacy_label = self._tk_label(panel, self.legacy_name, size=10, color="muted")
        self.legacy_label.pack(anchor="w", pady=(17, 0))
        info = self._panel(self.main, pad=21)
        info.pack(fill="x", pady=(19, 0))
        self._tk_label(info, "Safety defaults", size=14, bold=True).pack(anchor="w")
        self._tk_label(info,
            "• Source attribution and checksum validation\n"
            "• Strict malformed-file rejection\n"
            "• Protected networks and overly broad ranges rejected\n"
            "• No passive list automatically creates an OS firewall rule\n"
            "• Country lists managed separately with user-selected country codes",
            size=10, color="muted", justify="left").pack(anchor="w", pady=(10, 0))

    def _history_page(self):
        self._page_header("History and privacy", "Record only with your permission. Local endpoints and IP addresses can be sensitive. No network data is uploaded.")
        panel = self._panel(self.main, pad=20)
        panel.pack(fill="x", pady=(0, 16))
        self._tk_label(panel, textvariable=self.history_status, size=11, bold=True).pack(anchor="w")
        self._tk_label(panel, "Retention: choose 1–90 days; at most 50,000 stored observations. Retention runs while recording or reading disk history. Previously saved data remains after exit until pruned or deleted.", size=10, color="muted", wraplength=730, justify="left").pack(anchor="w", pady=(6, 13))
        tools = tk.Frame(panel, bg=panel["bg"])
        tools.pack(fill="x")
        self._button(tools, "Enable / set retention", self._enable_history, primary=True).pack(side="left", padx=(0, 8))
        self._button(tools, "Stop recording", self._disable_history).pack(side="left", padx=(0, 8))
        self._button(tools, "Delete saved history", self._delete_disk_history, warning=True).pack(side="left")
        row = tk.Frame(panel, bg=panel["bg"])
        row.pack(fill="x", pady=(10, 0))
        self._button(row, "View saved history", self._view_saved_history).pack(side="left", padx=(0, 8))
        self._button(row, "Export current observations", self._export_current).pack(side="left")
        frame = self._panel(self.main, pad=12)
        frame.pack(fill="both", expand=True)
        self._tk_label(frame, "Current session observations · at most 4,000 sockets examined per poll", size=12, bold=True).pack(anchor="w", pady=(0, 8))
        self._create_tree(frame, height=12)
        self._render_history()

    def _enable_history(self):
        days = simpledialog.askinteger("Local recording", "Store new socket observations locally for how many days?\nRecording is disabled again when the app exits.", minvalue=1, maxvalue=90, initialvalue=7, parent=self.root)
        if days is None:
            return
        self._disable_history()
        try:
            self.history_store = HistoryStore(retention_days=days)
            self.history_status.set(f"Disk recording ON · {days} days · new observations only")
        except Exception as exc:
            messagebox.showerror("History unavailable", str(exc), parent=self.root)

    def _disable_history(self):
        if self.history_store is not None:
            store, self.history_store = self.history_store, None
            store.close()
        self.history_status.set("Disk recording OFF · previously saved data stays on disk")

    def _delete_disk_history(self):
        if not messagebox.askyesno("Delete local history", "Permanently delete Sentinel's saved observations? External exports are not affected.", parent=self.root):
            return
        self._disable_history()
        if not default_history_path().exists():
            return
        try:
            store = HistoryStore()
            try:
                store.clear()
            finally:
                store.close()
            self.history_status.set("Disk recording OFF · saved observations deleted")
        except Exception as exc:
            messagebox.showerror("History deletion failed", str(exc), parent=self.root)

    def _view_saved_history(self):
        if not default_history_path().exists():
            messagebox.showinfo("Saved history", "No saved history database exists.", parent=self.root)
            return
        try:
            # When recording is off, do not silently change the user's chosen retention.
            store = self.history_store or HistoryStore()
            try:
                rows = store.recent(limit=2500)
            finally:
                if store is not self.history_store:
                    store.close()
            win = tk.Toplevel(self.root)
            win.title("Saved observations — local only, sampled history")
            win.geometry("1000x500")
            win.configure(bg=self.palette["base"])
            search = tk.StringVar()
            entry = tk.Entry(win, textvariable=search, font=("Segoe UI", 11))
            entry.pack(fill="x", padx=12, pady=8)
            box = ttk.Treeview(win, columns=("Time", "Protocol", "Local", "Remote", "State", "PID", "Indicator"), show="headings", style="Sentinel.Treeview")
            for field in box["columns"]:
                box.heading(field, text=field)
                box.column(field, width=135, minwidth=60)
            scroll = ttk.Scrollbar(win, orient="vertical", command=box.yview)
            box.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            box.pack(fill="both", expand=True, padx=12, pady=8)
            def render(*_):
                q = search.get().casefold()
                box.delete(*box.get_children())
                for record in reversed(rows):
                    if q in " ".join(record).casefold():
                        box.insert("", "end", values=record)
            search.trace_add("write", render)
            render()
            self._button(win, "Export these saved observations", lambda: self._export(rows)).pack(pady=8)
        except Exception as exc:
            messagebox.showerror("History unavailable", str(exc), parent=self.root)

    def _export_current(self):
        self._export(list(self.history))

    def _export(self, rows):
        if not messagebox.askyesno("Export local observations", "This export includes local and remote IP addresses and connection metadata. History is sampled (at most 4,000 sockets examined per poll), not exhaustive. Store and share it carefully. Continue?", parent=self.root):
            return
        filename = filedialog.asksaveasfilename(parent=self.root, defaultextension=".jsonl", filetypes=[("JSON lines", "*.jsonl")], initialfile="nyx-sentinel-observations.jsonl")
        if not filename:
            return
        try:
            count = export_rows(filename, rows)
            messagebox.showinfo("Export complete", f"{count} observations exported locally.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)

    def _about(self):
        self._page_header("Privacy and safeguards", "Built from the ground up for modern Windows and Linux systems.")
        panel = self._panel(self.main, pad=23)
        panel.pack(fill="x")
        self._tk_label(panel, "Security status: MONITOR ONLY", size=18,
                       bold=True, color="warning").pack(anchor="w")
        self._tk_label(panel,
            "This engineering preview shows live OS socket snapshots and list indicators.\n"
            "It does NOT enforce network blocks or prove attacks, scanning, or firewall verdicts.\n"
            "Country rules are saved as inactive selections until an independently verified\n"
            "privileged Windows Firewall/WFP and Linux nftables service is ready.",
            size=11, justify="left").pack(anchor="w", pady=(12, 20))
        panel2 = self._panel(self.main, pad=23)
        panel2.pack(fill="x", pady=(17, 0))
        self._tk_label(panel2, f"Dietrich AI Labs  •  Project Resurrection · M0.17 / {__version__}", size=14,
                       bold=True).pack(anchor="w")
        self._tk_label(panel2,
            "Free and open-source • local-first • no telemetry • no subscription\n"
            "No cloud analysis or collection of packet payloads. Country downloads occur only after an explicit click.\n"
            "Disk history is optional and off by default. Explicit export is local only.\n"
            "Historical inspiration: PeerGuardian / Phoenix Labs / Cory Nelson and PeerBlock contributors.",
            size=10, color="muted", justify="left").pack(anchor="w", pady=(11, 0))
        review_panel = self._panel(self.main, pad=15)
        review_panel.pack(fill="x", pady=(12, 0))
        self._tk_label(review_panel, "Local service status · review only", bold=True).pack(anchor="w")
        self._tk_label(review_panel, textvariable=self.review_status, size=10, color="muted",
                       wraplength=720, justify="left").pack(anchor="w", pady=(4, 4))
        self.review_button = self._button(review_panel, "Inspect inactive service", self._inspect_review_service)
        self.review_button.pack(anchor="w")
        if sys.platform == 'win32':
            self._button(review_panel, "Configure status for this session",
                         self._configure_windows_status).pack(anchor="w", pady=(4, 0))
        if self.review_endpoint is None or self.review_busy:
            self.review_button.configure(state="disabled")
        self._button(self.main, "Exit application", self.exit).pack(anchor="e", pady=(8, 0))

    def _configure_windows_status(self):
        """Explicit session-only opt-in; configuration never connects to a service."""
        if sys.platform != 'win32' or self.closed or self.review_busy:
            return
        digest = simpledialog.askstring(
            "Local status review",
            "Enter the independently approved plan SHA-256 from your administrator.\n"
            "This configures status inspection only, not firewall activation.",
            parent=self.root)
        if digest is None or self.closed or self.review_busy:
            return
        # Invalid replacement must not leave an old authorization selected.
        self.review_endpoint = None
        self.review_button.configure(state="disabled")
        try:
            from .windows_status import current_account_endpoint
            self.review_endpoint = current_account_endpoint(digest)
        except (OSError, ValueError):
            self.review_status.set("Status configuration refused. No connection attempted.")
            return
        self.review_status.set("Configured for this session only. Click Inspect inactive service to connect.")
        self.review_button.configure(state="normal")

    def _inspect_review_service(self):
        if self.closed or self.review_busy or self.review_endpoint is None:
            return
        self.review_busy = True
        self.review_status.set("Checking authenticated local service · no firewall actions")
        self.review_button.configure(state="disabled")
        endpoint = self.review_endpoint
        def worker():
            try:
                if sys.platform == 'win32':
                    from .windows_status import inspect_status
                    result = inspect_status(endpoint)
                else:
                    from .review_client import run_review_client
                    result = run_review_client(endpoint)
                text = (f"Authenticated inactive snapshot: {result.prefix_count:,} prefixes, "
                        f"{result.lease_seconds}s reviewed lease. SHA-256 matched. Disconnected. "
                        "No approval or firewall action performed.")
            except (OSError, ValueError) as exc:
                text = f"Service inspection refused or unavailable: {type(exc).__name__}. No approval sent."
            self.review_queue.put(text)
        Thread(target=worker, daemon=True, name="sentinel-review-inspection").start()

    def _style_tree(self):
        p = self.palette
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Sentinel.Vertical.TScrollbar", background=p["subtle"],
                        troughcolor=p["input"], arrowcolor=p["muted"],
                        bordercolor=p["surface"], lightcolor=p["subtle"], darkcolor=p["subtle"])
        style.map("Sentinel.Vertical.TScrollbar", background=[("active", p["line"]), ("pressed", p["accent"])])
        self.root.option_add("*TCombobox*Listbox.background", p["input"])
        self.root.option_add("*TCombobox*Listbox.foreground", p["text"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", p["line"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", p["text"])
        style.configure("Sentinel.Treeview", background=p["surface"],
                        fieldbackground=p["surface"], foreground=p["text"],
                        rowheight=29, relief="flat", font=("Segoe UI", 9), borderwidth=0)
        style.configure("Sentinel.Treeview.Heading", background=p["subtle"],
                        foreground=p["muted"], relief="flat", font=("Segoe UI", 9, "bold"), padding=(7, 11))
        style.map("Sentinel.Treeview", background=[("selected", p["line"])],
                  foreground=[("selected", p["text"])])
        style.configure("Sentinel.TCombobox", fieldbackground=p["input"],
                        background=p["surface"], foreground=p["text"],
                        arrowcolor=p["accent"], padding=(10, 7))
        style.map("Sentinel.TCombobox", fieldbackground=[("readonly", p["input"])],
                  foreground=[("readonly", p["text"])])

    def _initial_caption_theme(self):
        self.caption_id = None
        if not self.closed:
            self._caption_theme()

    def _caption_theme(self):
        self.caption_integrated = apply_caption_colors(
            self.root, self.palette["shell"], self.palette["text"], dark=self.dark)

    def _toggle_theme(self):
        self.dark = not self.dark
        self.palette = DARK if self.dark else LIGHT
        self._build_shell()

    def _import_list(self):
        filename = filedialog.askopenfilename(
            title="Import local PeerBlock/PeerGuardian/CIDR list",
            filetypes=[("IP blocklist", "*.p2p *.p2b *.dat *.txt *.list"), ("All files", "*.*")])
        if not filename:
            return
        try:
            imported = load_local_list(Path(filename))
            index = RangeIndex(imported.records)
            self.legacy_index, self.local_ip_list = index, imported
            self.legacy_name = f"{imported.name}: {imported.block_count:,} block ranges; indicator-only"
            if self.page == "lists":
                self.legacy_label.configure(text=self.legacy_name)
            self.notice_var.set(self.legacy_name + "; firewall unchanged")
        except (OSError, ListError, ValueError) as exc:
            messagebox.showerror("List rejected", str(exc))

    def _policy_page(self):
        self._page_header("Blocking policy draft",
                          "Preview exactly what a future rule would cover. This screen never enables blocking.")
        panel = self._panel(self.main, pad=21)
        panel.pack(fill="x")
        countries = ", ".join(sorted(self.staged)) or "None"
        local = self.local_ip_list.name if self.local_ip_list else "None"
        self._tk_label(panel, f"Staged countries: {countries}\nImported IP list: {local}",
                       justify="left", wraplength=690).pack(anchor="w")
        self._button(panel, "Prepare a policy draft", self._open_policy_draft, primary=True).pack(
            anchor="w", pady=(13, 0))

    def _open_policy_draft(self):
        if self.download_busy:
            messagebox.showinfo("Country refresh in progress",
                                "Wait for the refresh before taking a policy snapshot.", parent=self.root)
            return
        countries = tuple(sorted(self.staged))
        local = self.local_ip_list
        if not countries and local is None:
            messagebox.showinfo("No policy sources",
                                "Stage a country or import a local IP list first.", parent=self.root)
            return
        PolicyDraftWindow(self, countries, local)

    def _indicator(self, ip: str) -> str:
        if not ip:
            return "No remote endpoint"
        labels: list[str] = []
        try:
            if self.legacy_index:
                matches = [m for m in self.legacy_index.lookup(ip) if m.action == "block"]
                if matches:
                    labels.append(f"List: {matches[0].label[:30] or 'unlabeled'}")
            for code, index in self.country_indexes.items():
                if index.lookup(ip):
                    labels.append(f"Country: {code} (staged)")
        except ValueError:
            return "OS address could not be parsed"
        return "; ".join(labels) if labels else "No list indicator"

    def _schedule(self, delay=2500):
        self.poll_id = self.root.after(delay, self._poll)

    def _poll(self):
        self.poll_id = None
        if self.active:
            try:
                observations = collect_connections()
                self.live_connections = len(observations)
                self.samples.append(len(observations))
                bursts = self.frequency.update(observations[:OBSERVATION_LIMIT], complete=len(observations) <= OBSERVATION_LIMIT)
                fresh_rows = []
                current = set()
                matches_now = 0
                for obs in observations[:OBSERVATION_LIMIT]:
                    key = (obs.family, obs.protocol, obs.local_ip, obs.local_port,
                           obs.remote_ip, obs.remote_port, obs.state, obs.pid)
                    current.add(key)
                    indicator = self._indicator(obs.remote_ip)
                    if indicator.startswith("Country:") or indicator.startswith("List:"):
                        matches_now += 1
                    if obs.remote_ip in bursts:
                        frequency = bursts[obs.remote_ip].label
                        indicator = frequency if indicator == "No list indicator" else indicator + "; " + frequency
                    if key in self.previous_ids:
                        continue
                    local = f"[{obs.local_ip}]:{obs.local_port}" if obs.family == "IPv6" else f"{obs.local_ip}:{obs.local_port}"
                    remote = (f"[{obs.remote_ip}]:{obs.remote_port}" if obs.family == "IPv6" else f"{obs.remote_ip}:{obs.remote_port}") if obs.remote_ip else "—"
                    row = (obs.observed_utc, f"{obs.family}/{obs.protocol}", local,
                           remote, obs.state, str(obs.pid) if obs.pid is not None else "—", indicator)
                    self.history.append(row)
                    fresh_rows.append(row)
                self.previous_ids = current
                self.live_matches = matches_now
                self.stat_connections.set(str(self.live_connections))
                omitted = max(0, len(observations) - OBSERVATION_LIMIT)
                self.stat_matches.set(f"{matches_now} (partial)" if omitted else str(matches_now))
                if omitted:
                    self.notice_var.set(f"MONITOR ONLY • {omitted:,} sockets unexamined this poll; matches and history incomplete")
                else:
                    self.notice_var.set("MONITOR ONLY • OS socket snapshots; no real firewall verdicts")
                if self.history_store is not None:
                    try:
                        self.history_store.append(fresh_rows)
                    except Exception as exc:
                        self._disable_history()
                        self.history_status.set(f"Disk recording stopped: {type(exc).__name__}")
                self._draw_graph()
                self._render_history()
            except Exception as exc:
                self.frequency.reset()
                self.previous_ids.clear()
                self.notice_var.set(f"Observation unavailable: {type(exc).__name__}: {exc}")
        self._schedule()

    def _render_history(self):
        table = self.table
        if not table or not table.winfo_exists():
            return
        target = self.search_var.get().casefold().strip() if self.page == "connections" else ""
        rows = list(self.history)
        if target:
            rows = [row for row in rows if target in " ".join(row).casefold()]
        table.delete(*table.get_children())
        for row in reversed(rows[-350 if self.page in ("connections", "history") else -12:]):
            table.insert("", "end", values=row,
                         tags=("match",) if any(x in row[-1] for x in ("Country:", "List:", "frequency only")) else ())

    def _draw_graph(self):
        chart = self.graph
        if not chart or not chart.winfo_exists():
            return
        chart.delete("all")
        width = max(chart.winfo_width(), 300)
        height = max(chart.winfo_height(), 110)
        p = self.palette
        for y in (0.20, 0.45, 0.70):
            yy = int(height * y)
            chart.create_line(0, yy, width, yy, fill=p["line"], dash=(3, 7))
        if len(self.samples) <= 1:
            return
        maximum = max(max(self.samples), 1)
        points = []
        for i, count in enumerate(self.samples):
            points.extend((6 + i * (width - 12) / max(1, len(self.samples)-1),
                           height - 13 - (count / maximum) * (height - 37)))
        chart.create_line(*points, fill=p["accent"], width=2.5, smooth=True)
        chart.create_text(width-9, 11, text=f"peak {maximum}", anchor="ne",
                          fill=p["muted"], font=("Segoe UI", 9))

    def _toggle_monitor(self):
        self.active = not self.active
        self.frequency.reset()
        self.previous_ids.clear()
        self.notice_var.set("Monitor resumed" if self.active else "Monitor paused; no OS rules changed")
        if self.page == "connections":
            self.pause_btn.configure(text="Pause" if self.active else "Resume")

    def _clear(self):
        self.history.clear()
        self.frequency.reset()
        self.previous_ids.clear()
        self._render_history()

    def exit(self):
        # A local manifest transaction may already be in progress. Drain its
        # result before destroying Tk; never abandon a committed selection.
        if self.stage_busy:
            self.exit_pending = True
            self.download_message = "Finishing local staged selection before closing."
            self._sync_country_actions()
            if self.country_status and self.country_status.winfo_exists():
                self.country_status.configure(text=self.download_message)
            return
        if self.native_trial and self.native_trial.busy:
            self._stop_native()
            self._navigate("native")
            return
        self.closed = True
        self._disable_history()
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
        if self.queue_id is not None:
            self.root.after_cancel(self.queue_id)
        if self.caption_id is not None:
            self.root.after_cancel(self.caption_id)
            self.caption_id = None
        self.root.destroy()



class PolicyDraftWindow:
    """One local snapshot. Inputs are locked until the result is reviewed or reset."""

    def __init__(self, dashboard, countries, local):
        self.dashboard = dashboard
        self.countries, self.local = countries, local
        self.result = None
        self.ready = SimpleQueue()
        self.pending = False
        self.window = tk.Toplevel(dashboard.root)
        self.window.title("Review blocking policy draft")
        self.window.transient(dashboard.root)
        self.window.geometry("760x620")
        self.window.minsize(630, 545)
        self.window.configure(bg=dashboard.palette["surface"], padx=18, pady=14)
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.poll_id = None
        self.include_countries = tk.BooleanVar(self.window, value=bool(countries))
        self.include_list = tk.BooleanVar(self.window, value=not countries and local is not None)
        self.inbound = tk.BooleanVar(self.window, value=True)
        self.outbound = tk.BooleanVar(self.window, value=True)
        self.lease = tk.StringVar(self.window, value="60")
        self.status = tk.StringVar(self.window, value="Enter the essential endpoints to exclude.")
        label = dashboard._tk_label
        label(self.window, "Sources", size=13, bold=True).pack(anchor="w")
        checks = (
            (f"Include {len(countries):,} staged countries", self.include_countries, bool(countries)),
            ("Include imported IP list", self.include_list, local is not None),
        )
        self.inputs = []
        for title, var, available in checks:
            box = ttk.Checkbutton(self.window, text=title, variable=var,
                                  state="normal" if available else "disabled")
            box.pack(anchor="w")
            if available:
                self.inputs.append(box)
        controls = tk.Frame(self.window, bg=self.window["bg"])
        controls.pack(anchor="w", pady=(6, 8))
        for title, var in (("Inbound", self.inbound), ("Outbound", self.outbound)):
            box = ttk.Checkbutton(controls, text=title, variable=var)
            box.pack(side="left", padx=(0, 12))
            self.inputs.append(box)
        label(controls, "Lease (seconds)").pack(side="left", padx=(0, 8))
        entry = ttk.Entry(controls, textvariable=self.lease, width=5)
        entry.pack(side="left")
        self.inputs.append(entry)
        label(self.window, "Essential networks to exclude", bold=True).pack(anchor="w")
        label(self.window, "One CIDR per line. Include local networks, gateways, DNS, VPN and management endpoints.",
              wraplength=670, justify="left").pack(anchor="w")
        box_style = {"bg": dashboard.palette["input"], "fg": dashboard.palette["text"],
                     "insertbackground": dashboard.palette["text"], "relief": "flat"}
        self.essential = tk.Text(self.window, height=4, wrap="none", **box_style)
        self.essential.pack(fill="x", pady=(3, 10))
        self.inputs.append(self.essential)
        buttons = tk.Frame(self.window, bg=self.window["bg"])
        buttons.pack(anchor="w")
        self.build = dashboard._button(buttons, "Build draft", self.compile, primary=True)
        self.edit = dashboard._button(buttons, "Edit inputs", self.reset)
        self.save = dashboard._button(buttons, "Save draft JSON", self.export)
        for button in (self.build, self.edit, self.save):
            button.pack(side="left", padx=(0, 8))
        self.edit.configure(state="disabled")
        self.save.configure(state="disabled")
        label(self.window, textvariable=self.status, justify="left", wraplength=650).pack(anchor="w", pady=(10, 4))
        result_area = tk.Frame(self.window)
        result_area.pack(fill="both", expand=True)
        self.output = tk.Text(result_area, height=8, wrap="word", state="disabled", **box_style)
        scrollbar = ttk.Scrollbar(result_area, orient="vertical", command=self.output.yview)
        scrollbar.pack(side="right", fill="y")
        self.output.configure(yscrollcommand=scrollbar.set)
        self.output.pack(side="left", fill="both", expand=True)
        self.window.grab_set()
        self.essential.focus_set()

    def _output(self, value):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", value)
        self.output.configure(state="disabled")

    def _set_inputs(self, state):
        for widget in self.inputs:
            widget.configure(state=state)

    def compile(self):
        if self.pending or self.result is not None:
            return
        store = self.dashboard.country_store
        text = self.essential.get("1.0", "end-1c")
        countries = self.countries if self.include_countries.get() else ()
        local = self.local if self.include_list.get() else None
        directions = tuple(d for d, v in (("in", self.inbound), ("out", self.outbound)) if v.get())
        lease = self.lease.get().strip()
        if not (lease.isascii() and lease.isdigit() and len(lease) <= 3):
            self.status.set("Enter a lease from 5 to 300 seconds.")
            return
        self.pending = True
        self._set_inputs("disabled")
        self.build.configure(state="disabled")
        self.status.set("Compiling the local snapshot. No download or firewall access.")
        def worker():
            try:
                result = make_policy_draft(store, staged_codes=countries, local_list=local, essential_text=text,
                                           directions=directions, lease_seconds=int(lease))
                self.ready.put((result, None))
            except (ListError, OSError) as exc:
                self.ready.put((None, str(exc)))
            except Exception as exc:
                self.ready.put((None, f"Unexpected draft error ({type(exc).__name__})."))
        Thread(target=worker, daemon=True, name="sentinel-policy-draft").start()
        self.poll_id = self.window.after(50, self._poll)

    def _poll(self):
        self.poll_id = None
        try:
            self.result, error = self.ready.get_nowait()
        except Empty:
            self.poll_id = self.window.after(50, self._poll)
            return
        self.pending = False
        if error is not None:
            self.reset()
            self.status.set(f"Draft refused. {error}")
        else:
            self._output(self.result.summary())
            self.status.set("Review and save the exact snapshot. It remains inactive.")
            self.edit.configure(state="normal")
            self.save.configure(state="normal")

    def reset(self):
        if self.pending:
            return
        self.result = None
        self._output("")
        self.status.set("Edit the draft inputs and rebuild.")
        self._set_inputs("normal")
        self.build.configure(state="normal")
        self.edit.configure(state="disabled")
        self.save.configure(state="disabled")

    def export(self):
        if self.pending or self.result is None:
            return
        path = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".json", initialfile="nyx-sentinel-policy-draft.json",
            filetypes=[("Policy draft", "*.json")])
        if path:
            try:
                self.result.save_new(Path(path))
                self.status.set("Draft saved locally. No firewall changes.")
            except FileExistsError:
                self.status.set("Choose a new filename. The existing file was not replaced.")
            except (ListError, OSError) as exc:
                self.status.set(f"Could not save draft. {exc}")

    def close(self):
        if self.poll_id is not None:
            self.window.after_cancel(self.poll_id)
        self.window.destroy()

def launch(*, review_endpoint=None, native_lab=None):
    root = tk.Tk()
    Dashboard(root, review_endpoint=review_endpoint, native_lab=native_lab)
    root.mainloop()
