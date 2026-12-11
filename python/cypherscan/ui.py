from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Footer, Header, Input, Select, Static, Tree
from textual.widgets.tree import TreeNode

from .engine import SolverEngine
from .models import Artifact, Finding, SolveResult

_CHAMBER_BANNER = r"""
 ╔═╗╦ ╦╔═╗╦ ╦╔═╗╦═╗╔═╗╔═╗╔═╗╔╗╔
 ║  ╚╦╝╠═╝╠═╣║╣ ╠╦╝╚═╗║  ╠═╣║║║
 ╚═╝ ╩ ╩  ╩ ╩╚═╝╩╚═╚═╝╚═╝╩ ╩╝╚╝
"""

_CLOVE_BANNER = r"""
 ┏━╸╻ ╻┏━┓╻ ╻┏━╸┏━┓┏━┓┏━╸┏━┓┏┓╻
 ┃  ┗┳┛┣━┛┣━┫┣╸ ┣┳┛┗━┓┃  ┣━┫┃┗┫
 ┗━╸ ╹ ╹  ╹ ╹┗━╸╹┗╸┗━┛┗━╸╹ ╹╹ ╹
"""


@dataclass(frozen=True)
class ThemePalette:
    name: str
    primary: str
    background: str
    secondary: str
    accent: str
    solved: str
    warning: str
    danger: str
    banner: str
    tagline: str


THEMES: dict[str, ThemePalette] = {
    "chamber": ThemePalette(
        name="chamber",
        primary="#D4AF37",     # Crisp gold
        background="#0F172A",  # Deep navy
        secondary="#94A3B8",   # Slate steel
        accent="#D4AF37",
        solved="#10B981",      # Emerald solved banner
        warning="#F59E0B",
        danger="#EF4444",
        banner=_CHAMBER_BANNER.strip("\n"),
        tagline="Precision Hybrid CTF Triage Engine // Rust + Python",
    ),
    "clove": ThemePalette(
        name="clove",
        primary="#F472B6",     # Vibrant pink
        background="#13111C",  # Deep obsidian-violet
        secondary="#2DD4BF",   # Electric teal
        accent="#A78BFA",      # Violet accents
        solved="#EC4899",      # Magenta solved banner
        warning="#FBBF24",
        danger="#FB7185",
        banner=_CLOVE_BANNER.strip("\n"),
        tagline="Kinetic Multi-Layer CTF Solver // Rust + Python",
    ),
}


def get_theme(name: str = "chamber") -> ThemePalette:
    key = name.strip().lower()
    if key not in THEMES:
        raise ValueError(f"Unknown theme {name!r}; expected one of {sorted(THEMES)}")
    return THEMES[key]


class CypherScanTUI(App[None]):
    """Interactive Textual TUI for CypherScan with Chamber & Clove themes."""

    TITLE = "CypherScan"
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("c", "copy_flag", "Copy Flag"),
        Binding("t", "toggle_theme", "Toggle Theme"),
    ]

    CSS = """
    Screen {
        layout: vertical;
        padding: 1 2;
    }
    #tui-banner {
        height: auto;
        padding: 0 1;
        margin-bottom: 1;
        text-style: bold;
    }
    #controls-row {
        height: auto;
        margin-bottom: 1;
    }
    #target-input {
        width: 1fr;
        margin-right: 1;
    }
    #solve-btn {
        width: 14;
        margin-right: 1;
    }
    #theme-select {
        width: 24;
    }
    #main-split {
        height: 1fr;
        margin-bottom: 1;
    }
    #trace-tree {
        width: 1fr;
        border: round #94A3B8;
        margin-right: 1;
        padding: 0 1;
    }
    #findings-table {
        width: 2fr;
        border: round #94A3B8;
    }
    #solved-card {
        height: auto;
        min-height: 3;
        padding: 1 2;
        border: heavy #94A3B8;
    }
    """

    def __init__(
        self,
        initial_target: str | None = None,
        flag_prefix: str = "flag{",
        max_depth: int = 7,
        theme_name: str = "chamber",
        osint_enabled: bool = False,
        osint_timeout: float = 5.0,
        osint_concurrency: int = 4,
        osint_max_depth: int = 2,
    ) -> None:
        super().__init__()
        self.initial_target = initial_target
        self.flag_prefix = flag_prefix
        self.max_depth = max_depth
        self.palette = get_theme(theme_name)
        self.osint_enabled = osint_enabled
        self.osint_timeout = osint_timeout
        self.osint_concurrency = osint_concurrency
        self.osint_max_depth = osint_max_depth
        self.captured_flag: str | None = None
        self._scanning = False
        self._trace_nodes: dict[tuple[str, ...], TreeNode[str]] = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            f"{self.palette.banner}\n{self.palette.tagline}",
            id="tui-banner",
        )
        with Horizontal(id="controls-row"):
            yield Input(
                value=self.initial_target or "",
                placeholder="Enter file path, URL/IP, or encoded ciphertext...",
                id="target-input",
            )
            yield Button("Scan", id="solve-btn", variant="primary")
            yield Select(
                [("Chamber (Gold/Navy)", "chamber"), ("Clove (Pink/Teal)", "clove")],
                value=self.palette.name,
                id="theme-select",
                allow_blank=False,
            )
        with Horizontal(id="main-split"):
            yield Tree("Artifact Queue", id="trace-tree")
            yield DataTable(id="findings-table")
        yield Static("Ready. Enter a target and press Enter or Scan.", id="solved-card")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_columns("Plugin", "Severity", "Title", "Detail")
        tree = self.query_one("#trace-tree", Tree)
        tree.root.expand()
        self._apply_theme(self.palette)

        if self.initial_target:
            self._start_scan(self.initial_target)

    def _apply_theme(self, palette: ThemePalette) -> None:
        self.palette = palette
        self.sub_title = f"Theme: {palette.name.capitalize()}"
        self.screen.styles.background = palette.background

        banner = self.query_one("#tui-banner", Static)
        banner.update(f"{palette.banner}\n{palette.tagline}")
        banner.styles.color = palette.primary

        tree = self.query_one("#trace-tree", Tree)
        tree.styles.border = ("round", palette.secondary)

        table = self.query_one("#findings-table", DataTable)
        table.styles.border = ("round", palette.accent)

        solved_card = self.query_one("#solved-card", Static)
        if self.captured_flag:
            solved_card.styles.border = ("heavy", palette.solved)
            solved_card.styles.color = palette.solved
        else:
            solved_card.styles.border = ("round", palette.secondary)
            solved_card.styles.color = palette.secondary

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "theme-select" and isinstance(event.value, str):
            self._apply_theme(get_theme(event.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "solve-btn":
            target = self.query_one("#target-input", Input).value.strip()
            if target:
                self._start_scan(target)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "target-input":
            target = event.value.strip()
            if target:
                self._start_scan(target)

    def action_toggle_theme(self) -> None:
        next_name = "clove" if self.palette.name == "chamber" else "chamber"
        select = self.query_one("#theme-select", Select)
        select.value = next_name
        self._apply_theme(get_theme(next_name))

    def action_copy_flag(self) -> None:
        if not self.captured_flag:
            self.notify("No flag captured yet.", severity="warning")
            return
        try:
            self.copy_to_clipboard(self.captured_flag)
            self.notify(f"Copied: {self.captured_flag}")
        except Exception:
            self.notify(f"Flag: {self.captured_flag}")

    def _reset_results_view(self, target: str) -> None:
        self.captured_flag = None
        self._trace_nodes.clear()
        tree = self.query_one("#trace-tree", Tree)
        tree.clear()
        tree.root.set_label(f"Root: {target[:48]}")
        tree.root.expand()

        table = self.query_one("#findings-table", DataTable)
        table.clear()

        solved_card = self.query_one("#solved-card", Static)
        solved_card.update(f"Scanning {target}...")
        solved_card.styles.border = ("round", self.palette.primary)
        solved_card.styles.color = self.palette.primary

    def _add_trace_node(self, trace: tuple[str, ...]) -> None:
        if not trace or trace in self._trace_nodes:
            return
        tree = self.query_one("#trace-tree", Tree)
        parent = tree.root
        for i in range(1, len(trace) + 1):
            prefix = trace[:i]
            if prefix not in self._trace_nodes:
                node = parent.add(trace[i - 1], expand=True)
                self._trace_nodes[prefix] = node
            parent = self._trace_nodes[prefix]

    def _add_finding_row(self, finding: Finding) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_row(finding.plugin, finding.severity.upper(), finding.title, finding.detail[:120])

    def _finish_scan(self, result: SolveResult) -> None:
        self._scanning = False
        solved_card = self.query_one("#solved-card", Static)
        if result.found_flag:
            self.captured_flag = result.found_flag
            trace_str = " -> ".join(result.trace) if result.trace else "direct"
            solved_card.update(
                f"SOLVED: {result.found_flag}\n"
                f"Trace:  {trace_str}  ({result.artifacts_processed} artifacts, {result.elapsed_seconds:.3f}s)"
            )
            solved_card.styles.border = ("heavy", self.palette.solved)
            solved_card.styles.color = self.palette.solved
        elif result.decoded_answer:
            self.captured_flag = result.candidate_flag or result.decoded_answer
            trace_str = " -> ".join(result.candidate_trace) if result.candidate_trace else "direct"
            cand_line = f" | Candidate: {result.candidate_flag}" if result.candidate_flag else ""
            solved_card.update(
                f"DECODED: {result.decoded_answer}{cand_line}\n"
                f"Trace:   {trace_str}  ({result.artifacts_processed} artifacts, {result.elapsed_seconds:.3f}s)"
            )
            solved_card.styles.border = ("heavy", self.palette.solved)
            solved_card.styles.color = self.palette.solved
        else:
            solved_card.update(
                f"Scan complete ({result.artifacts_processed} artifacts in {result.elapsed_seconds:.3f}s). "
                "No flag pattern matched."
            )
            solved_card.styles.border = ("round", self.palette.warning)
            solved_card.styles.color = self.palette.warning

    def _start_scan(self, target: str) -> None:
        if self._scanning:
            return
        self._scanning = True
        self._reset_results_view(target)
        self.run_worker(lambda: self._worker_solve(target), thread=True, exclusive=True)

    def _worker_solve(self, target: str) -> None:
        def on_event(event_type: str, payload: Any) -> None:
            if event_type == "artifact" and isinstance(payload, Artifact):
                self.call_from_thread(self._add_trace_node, payload.trace)
            elif event_type == "finding" and isinstance(payload, Finding):
                self.call_from_thread(self._add_finding_row, payload)

        engine = SolverEngine(
            flag_prefix=self.flag_prefix,
            max_depth=self.max_depth,
            on_event=on_event,
            osint_enabled=self.osint_enabled,
            osint_timeout=self.osint_timeout,
            osint_concurrency=self.osint_concurrency,
            osint_max_depth=self.osint_max_depth,
        )
        try:
            result = engine.solve(target)
        except (FileNotFoundError, IsADirectoryError) as exc:
            def _show_err() -> None:
                self._scanning = False
                card = self.query_one("#solved-card", Static)
                card.update(f"Target error: {exc}")
                card.styles.border = ("heavy", self.palette.danger)
                card.styles.color = self.palette.danger

            self.call_from_thread(_show_err)
            return

        if result.trace:
            self.call_from_thread(self._add_trace_node, tuple(result.trace))
        self.call_from_thread(self._finish_scan, result)
