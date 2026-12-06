"""Nyx Sentinel unified desktop shell (Tk + native Windows DWM caption).

Unprivileged, monitor-only M0.14 preview. All country/legacy list matches are
indicators; neither downloads nor UI controls make firewall-rule changes.
"""
from __future__ import annotations
from collections import deque
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event, Thread
from importlib.resources import files
import sys
import tkinter as tk
from unicodedata import combining, normalize
from tkinter import filedialog, messagebox, simpledialog, ttk
from .countries_data import COUNTRIES
from .country import CountryError, CountryStore, CountryFeed
from .monitor import collect_connections
from .observations import FrequencyTracker
from .history import HistoryStore, export_rows, default_history_path
from .policy import validate_list
from .ranges import ListError, RangeIndex, parse_list
from .window_chrome import apply_caption_colors
from . import outbound_pilot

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
NAV = (("Overview", "overview"), ("Connections", "connections"),
       ("Country blocking", "countries"), ("IP blocklists", "lists"),
       ("Blocking pilot", "pilot"), ("History & privacy", "history"),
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
    def __init__(self, root: tk.Tk, *, review_endpoint=None):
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
        self.page = "overview"
        self.poll_id = None
        self.queue_id = None
        self.closed = False
        self.current_country = "US"
        self.download_busy = False
        self.pilot_running = False
        self.pilot_uncertain = False
        self.pilot_button = None
        self.pilot_off_button = None
        self.pilot_entries = []
        self.pilot_off = Event()
        self.pilot_queue = SimpleQueue()
        self.pilot_local = tk.StringVar(value=outbound_pilot.DEFAULT_MAIN)
        self.pilot_peer = tk.StringVar(value=outbound_pilot.DEFAULT_PEER)
        self.pilot_status = tk.StringVar(value="OFF. Country rules remain inactive.")
        self.country_queue: SimpleQueue = SimpleQueue()
        self.review_endpoint = review_endpoint
        self.review_queue: SimpleQueue = SimpleQueue()
        self.review_busy = False
        self.review_button = None
        self.review_status = tk.StringVar(value="Not configured; no service connection attempted." if review_endpoint is None
                                          else "Endpoint supplied by operator. No connection attempted.")
        self.country_store = CountryStore()
        self.country_indexes: dict[str, RangeIndex] = {}
        self.legacy_index: RangeIndex | None = None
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
        self.root.after(150, self._caption_theme)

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
        self.review_button = None
        self.pilot_button = None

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
        self._tk_label(heading, "PROJECT RESURRECTION  /  ENGINEERING M0.14", size=8,
                       color="muted").pack(anchor="w", pady=(1, 0))

        self._button(header, "Light theme" if self.dark else "Dark theme", self._toggle_theme).pack(
            side="right", padx=(0, 22))
        tag = tk.Frame(header, bg=p["subtle"], padx=10, pady=6)
        tag.pack(side="right", padx=14)
        self._tk_label(tag, "●  MONITOR ONLY", size=9, color="warning", bold=True).pack()

        body = tk.Frame(self.root, bg=p["base"])
        body.pack(fill="both", expand=True)
        sidebar = tk.Frame(body, bg=p["shell"], width=222)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._tk_label(sidebar, "WORKSPACE", size=8, color="muted", bold=True).pack(
            anchor="w", padx=22, pady=(26, 14))
        for title, key in NAV:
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
        elif self.page == "history":
            self._history_page()
        elif self.page == "pilot":
            self._pilot_page()
        else:
            self._about()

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
        self._stat_card(stats, "List matches", self.stat_matches, "Indicator only", "warning")
        self._stat_card(stats, "Country selections", self.stat_countries, "Staged, not enforcing", "success")
        self._stat_card(stats, "Verified blocked", self.stat_blocks, "Not available in M0.14", "muted")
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
            "Socket snapshots cannot prove blocking, direction or attempts. Frequency indicators are not attacks.",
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
        if outbound_pilot.enabled():
            self._tk_label(left, "Country feed downloads are off in the pilot build.", size=9,
                           color="muted").pack(anchor="w", pady=(0, 6))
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
        self._button(right, "Remove selected staged country", self._remove_staged).pack(
            fill="x", pady=(12, 5))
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
        if self.download_button and self.download_button.winfo_exists():
            self.download_button.configure(state="normal" if selected and not self.download_busy and not outbound_pilot.enabled() else "disabled")
        if self.stage_country_button and self.stage_country_button.winfo_exists():
            self.stage_country_button.configure(state="normal" if selected else "disabled")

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
        try:
            if not self._country_is_selected():
                self.country_preview.configure(text="Choose a country to preview its local data.")
                if self.country_status and self.country_status.winfo_exists():
                    self.country_status.configure(text=self.download_message)
                return
            feed = self.country_store.get(self.current_country)
            report = (f"{feed.name} ({feed.code})\n"
                      f"IPv4: {len(feed.ipv4):,} prefixes\n"
                      f"IPv6: {len(feed.ipv6):,} prefixes\n"
                      f"Excluded protected entries: {feed.discarded:,}\n"
                      f"Last successful download: {feed.retrieved_utc}\n"
                      f"SHA-256: {feed.digest[:20]}…")
        except CountryError:
            report = "No validated local country file yet.\nSelect Download / refresh to retrieve it."
        self.country_preview.configure(text=report)
        if self.country_status and self.country_status.winfo_exists():
            self.country_status.configure(text=self.download_message)

    def _refresh_staged_list(self):
        if not self.country_staged_list or not self.country_staged_list.winfo_exists():
            return
        self.country_staged_list.delete(0, "end")
        for code in sorted(self.staged):
            self.country_staged_list.insert("end", f"{COUNTRIES[code]} ({code}) — NOT ACTIVE")
        self.stat_countries.set(str(len(self.staged)))

    def _download_country(self):
        if self.download_busy or outbound_pilot.enabled() or not self._country_is_selected():
            return
        code = self.current_country
        self.download_busy = True
        self.download_message = f"Downloading {COUNTRIES[code]} ({code})..."
        self._refresh_country_preview()
        self.download_button.configure(state="disabled")
        def worker():
            try:
                feed = self.country_store.refresh(code)
                self.country_queue.put((code, feed, None))
            except Exception as exc:
                self.country_queue.put((code, None, f"{type(exc).__name__}: {exc}"))
        Thread(target=worker, daemon=True, name="sentinel-country-download").start()

    def _queue_check(self):
        if self.closed:
            return
        try:
            while True:
                code, feed, failure = self.country_queue.get_nowait()
                self.download_busy = False
                if failure:
                    self.download_message = f"Update rejected ({code}); retained last validated file. {failure}"
                else:
                    self.download_message = (f"Validated {feed.count:,} IPv4/IPv6 prefixes for {feed.name}. "
                                             "No firewall rule was changed.")
                    if code in self.staged:
                        self.country_indexes[code] = feed.index()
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
        try:
            while True:
                text, done, uncertain = self.pilot_queue.get_nowait()
                if done:
                    self.pilot_running = False
                    self.pilot_uncertain = uncertain
                if done or not self.pilot_off.is_set():
                    self.pilot_status.set(text)
                self._sync_pilot_button()
        except Empty:
            pass
        self.queue_id = self.root.after(250, self._queue_check)

    def _load_staged_indexes(self):
        self.country_indexes = self.country_store.load_indexes(self.staged)

    def _stage_country(self):
        if not self._country_is_selected():
            return
        code = self.current_country
        try:
            if code in self.staged:
                self.download_message = f"{COUNTRIES[code]} already staged; no firewall rule is active."
            else:
                self.country_store.get(code)
                updated = self.country_store.set_staged(tuple(self.staged | {code}))
                self.staged = set(updated)
                self.country_indexes[code] = self.country_store.get(code).index()
                self.download_message = f"{COUNTRIES[code]} staged for future blocking; NOT ACTIVE."
                self._refresh_staged_list()
            self._refresh_country_preview()
        except CountryError as exc:
            messagebox.showerror("Country stage rejected", f"Download a validated list first.\n\n{exc}")

    def _remove_staged(self):
        box = self.country_staged_list
        if not box or not box.curselection():
            return
        pos = box.curselection()[0]
        code = sorted(self.staged)[pos]
        try:
            self.staged = set(self.country_store.set_staged(tuple(self.staged - {code})))
        except CountryError as exc:
            self.download_message = f"Staged selection unchanged: {exc}"
            self._refresh_country_preview()
            messagebox.showerror("Country removal rejected", str(exc), parent=self.root)
            return
        self.country_indexes.pop(code, None)
        self.download_message = f"Removed staged policy for {COUNTRIES[code]}; firewall unchanged."
        self._refresh_staged_list()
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
        self._tk_label(frame, "Current session observations", size=12, bold=True).pack(anchor="w", pady=(0, 8))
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
            win.title("Saved observations — local only")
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
        if not messagebox.askyesno("Export local observations", "This export includes local and remote IP addresses and connection metadata. Store and share it carefully. Continue?", parent=self.root):
            return
        filename = filedialog.asksaveasfilename(parent=self.root, defaultextension=".jsonl", filetypes=[("JSON lines", "*.jsonl")], initialfile="nyx-sentinel-observations.jsonl")
        if not filename:
            return
        try:
            count = export_rows(filename, rows)
            messagebox.showinfo("Export complete", f"{count} observations exported locally.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)

    def _pilot_page(self):
        self._page_header("Windows blocking pilot",
                          "Try one temporary private IP range. Monitoring and country selections stay unchanged.")
        panel = self._panel(self.main, pad=20)
        panel.pack(fill="x")
        self._tk_label(panel, "Outbound IP range test", size=15, bold=True).pack(anchor="w")
        self._tk_label(panel,
                       "On Little Bro, open Start-Little-Bro.cmd and wait for PEER_READY.\n"
                       "Main tests one /30 around Little Bro on TCP 47836. Only the test helper is affected. "
                       "The rule turns off automatically after up to 20 seconds.",
                       size=10, color="muted", justify="left", wraplength=710).pack(anchor="w", pady=(7, 12))
        self.pilot_entries = []
        for label, var in (("Main IPv4", self.pilot_local), ("Little Bro IPv4", self.pilot_peer)):
            row = tk.Frame(panel, bg=panel["bg"])
            row.pack(fill="x", pady=4)
            self._tk_label(row, label, size=10, anchor="w").pack(side="left", padx=(0, 12))
            entry = ttk.Entry(row, textvariable=var, width=22)
            entry.pack(side="left")
            self.pilot_entries.append(entry)
        controls = tk.Frame(panel, bg=panel["bg"])
        controls.pack(anchor="w", pady=(12, 8))
        self.pilot_button = self._button(controls, "Turn on range test", self._start_pilot, primary=True)
        self.pilot_button.pack(side="left", padx=(0, 8))
        self.pilot_off_button = self._button(controls, "Turn off", self._stop_pilot)
        self.pilot_off_button.pack(side="left")
        self._sync_pilot_button()
        if not outbound_pilot.enabled():
            self._tk_label(panel, "The package-pinned Windows pilot is not bundled in this build.",
                           color="warning", size=9).pack(anchor="w")
        self._tk_label(panel, textvariable=self.pilot_status, size=10, justify="left",
                       wraplength=710).pack(anchor="w", pady=(5, 0))

    def _sync_pilot_button(self):
        for entry in self.pilot_entries:
            if entry.winfo_exists():
                entry.configure(state="disabled" if self.pilot_running else "normal")
        if self.pilot_button and self.pilot_button.winfo_exists():
            self.pilot_button.configure(state="disabled" if self.pilot_running or self.pilot_uncertain or not outbound_pilot.enabled() else "normal")
        if self.pilot_off_button and self.pilot_off_button.winfo_exists():
            self.pilot_off_button.configure(state="normal" if self.pilot_running and not self.pilot_off.is_set() else "disabled")

    def _stop_pilot(self):
        if self.pilot_running:
            self.pilot_off.set()
            self.pilot_status.set("Stopping. Waiting for the rule cleanup check…")
            self._sync_pilot_button()

    def _start_pilot(self):
        if self.pilot_running or self.pilot_uncertain or not outbound_pilot.enabled():
            return
        try:
            local, peer, network = outbound_pilot.range_scope(self.pilot_local.get(), self.pilot_peer.get())
        except ValueError:
            self.pilot_status.set("Use two different private IPv4 hosts. Little Bro must be inside a /30 that excludes Main.")
            return
        if not messagebox.askokcancel(
            "Turn on temporary range test?",
            f"Main {local} → Little Bro {peer} in {network}. Start the peer listener first.\n\n"
            "The rule covers only the test helper on IPv4/TCP 47836. TCP 47837 is the unblocked control. "
            "Select Turn off to stop early. No country list is applied.",
            parent=self.root,
        ):
            return
        self.pilot_off.clear()
        self.pilot_running = True
        self.pilot_status.set("Waiting for Windows approval and baseline checks…")
        self._sync_pilot_button()

        def on_state(active):
            text = (f"ACTIVE · {network}. Test blocked and control delivered. Select Turn off to stop early."
                    if active else "Checking cleanup and connection recovery…")
            self.pilot_queue.put((text, False, False))

        def worker():
            uncertain = False
            try:
                code = outbound_pilot.run_range(local, peer, self.pilot_off, on_state)
                text = {
                    0: "OFF · PASS. Range test blocked, control delivered, rule removal verified, and both connections restored.",
                    3: "OFF · Baseline failed. Start the Little Bro listener and try again. No rule was added.",
                    4: "OFF · Cleanup verified. At least one connection check did not match. The test did not pass.",
                    5: "OFF · Stopped before a blocking result was established. No pilot rule remains.",
                }.get(code, "STOP · No verified final state. This result does not establish blocking or cleanup.")
                uncertain = code not in (0, 3, 4, 5)
            except outbound_pilot.PilotCanceled:
                text = "OFF · Canceled at the Windows prompt. The helper did not run."
            except outbound_pilot.PilotUnconfirmed:
                uncertain = True
                text = "Unconfirmed. Wait for the helper to exit. Do not assume the rule is off."
            except (ValueError, OSError) as exc:
                text = f"OFF · Could not start the verified pilot. {exc}"
            self.pilot_queue.put((text, True, uncertain))

        Thread(target=worker, daemon=True, name="sentinel-outbound-range").start()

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
        self._tk_label(panel2, "Dietrich AI Labs  •  Project Resurrection", size=14,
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
            path = Path(filename)
            if path.stat().st_size > 64 * 1024 * 1024:
                raise ListError("file exceeds 64 MiB limit")
            records = parse_list(path.read_bytes(), "auto")
            report = validate_list(records)
            self.legacy_index = RangeIndex(records)
            self.legacy_name = f"{path.name}: {report.blocked:,} block ranges; indicator-only"
            if self.page == "lists":
                self.legacy_label.configure(text=self.legacy_name)
            self.notice_var.set(self.legacy_name + "; firewall unchanged")
        except (OSError, ListError, ValueError) as exc:
            messagebox.showerror("List rejected", str(exc))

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
                bursts = self.frequency.update(observations[:4000], complete=len(observations) <= 4000)
                fresh_rows = []
                current = set()
                matches_now = 0
                for obs in observations[:4000]:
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
                self.stat_matches.set(str(matches_now))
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
        if self.pilot_running:
            self._stop_pilot()
            messagebox.showinfo("Stopping range test", "Wait for the cleanup result before closing Sentinel.", parent=self.root)
            return
        self.closed = True
        self._disable_history()
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
        if self.queue_id is not None:
            self.root.after_cancel(self.queue_id)
        self.root.destroy()


def launch(*, review_endpoint=None):
    root = tk.Tk()
    Dashboard(root, review_endpoint=review_endpoint)
    root.mainloop()
