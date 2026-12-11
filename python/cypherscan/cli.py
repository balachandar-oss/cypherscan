from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from .classifier import looks_like_file_path
from .engine import SolverEngine
from .models import Artifact, Finding, SolveResult
from .ui import THEMES, CypherScanTUI, ThemePalette, get_theme

console = Console()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cypherscan",
        description="CypherScan — Automated CTF triage & multi-layer solver engine",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="File path, raw ciphertext/encoded text, or HTTP URL / IP target",
    )
    parser.add_argument(
        "-f",
        "--flag",
        default="flag{",
        help="Custom flag prefix to match (default: 'flag{'; also matches CTF{ and picoCTF{)",
    )
    parser.add_argument(
        "-d",
        "--max-depth",
        type=int,
        default=7,
        help="Maximum BFS recursion depth (default: 7)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show live artifact queue transitions",
    )
    parser.add_argument(
        "--theme",
        choices=sorted(THEMES.keys()),
        default="chamber",
        help="Select visual palette: 'chamber' or 'clove' (default: chamber)",
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch interactive Textual TUI workspace",
    )
    parser.add_argument(
        "--osint",
        "--heavy-osint",
        dest="osint",
        action="store_true",
        help="Enable opt-in network OSINT enrichment and pivoting (DNS, CT logs, Wayback, profiles, RDNS/ASN, hash reputation)",
    )
    parser.add_argument(
        "--osint-timeout",
        type=float,
        default=5.0,
        help="Per-request network OSINT timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--osint-concurrency",
        type=int,
        default=4,
        help="Maximum concurrent network OSINT lookups (default: 4)",
    )
    parser.add_argument(
        "--osint-depth",
        type=int,
        default=2,
        help="Maximum BFS hop depth for network OSINT pivots (default: 2)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in multi-layer CTF test (XOR -> Hex -> Base64) to verify the Rust-Python bridge",
    )
    return parser


def _severity_style(severity: str, palette: ThemePalette) -> str:
    return {
        "flag": f"bold {palette.solved}",
        "high": f"bold {palette.danger}",
        "medium": f"bold {palette.warning}",
        "info": palette.secondary,
    }.get(severity, "white")


def _print_banner(palette: ThemePalette) -> None:
    banner_text = Text(palette.banner, style=f"bold {palette.primary}")
    console.print(banner_text)
    console.print(f"[{palette.secondary}]{palette.tagline} [{palette.accent}](theme: {palette.name})[/{palette.accent}][/{palette.secondary}]\n")


def _render_result(result: SolveResult, palette: ThemePalette) -> None:
    if result.triage_summaries:
        summary_text = "\n".join(f"• {s}" for s in result.triage_summaries)
        console.print(
            Panel(
                summary_text,
                title=f"[{palette.primary}]Triage Summary[/{palette.primary}]",
                border_style=palette.accent,
            )
        )

    non_flag_findings = [f for f in result.findings if f.severity != "flag"]
    if non_flag_findings:
        table = Table(
            title=f"[{palette.primary}]Triage Findings[/{palette.primary}]",
            show_lines=False,
            expand=True,
            border_style=palette.secondary,
        )
        table.add_column("Plugin", style=palette.accent, width=12)
        table.add_column("Severity", width=9)
        table.add_column("Title", style="bold white", width=30)
        table.add_column("Detail")
        for f in non_flag_findings:
            sev = Text(f.severity.upper(), style=_severity_style(f.severity, palette))
            table.add_row(f.plugin, sev, f.title, f.detail)
        console.print(table)

    if result.found_flag:
        trace_str = " -> ".join(result.trace) if result.trace else "direct"
        banner = Text()
        banner.append("FLAG CAPTURED: ", style="bold white")
        banner.append(result.found_flag, style=f"bold {palette.solved}")
        banner.append("\nSolve Trace:   ", style="bold white")
        banner.append(trace_str, style=f"bold {palette.primary}")
        console.print(
            Panel(
                banner,
                title=f"[bold {palette.solved}]SOLVED[/bold {palette.solved}]",
                border_style=palette.solved,
                padding=(1, 2),
            )
        )
    elif result.decoded_answer:
        trace_str = " -> ".join(result.candidate_trace) if result.candidate_trace else "direct"
        banner = Text()
        banner.append("DECODED ANSWER: ", style="bold white")
        banner.append(result.decoded_answer, style=f"bold {palette.solved}")
        if result.candidate_flag:
            banner.append("\nFlag Candidate: ", style="bold white")
            banner.append(result.candidate_flag, style=f"bold {palette.solved}")
        banner.append("\nSolve Trace:    ", style="bold white")
        banner.append(trace_str, style=f"bold {palette.primary}")
        console.print(
            Panel(
                banner,
                title=f"[bold {palette.solved}]DECODED[/bold {palette.solved}]",
                border_style=palette.solved,
                padding=(1, 2),
            )
        )
    else:
        console.print(
            Panel(
                f"[{palette.warning}]No flag pattern matched within depth limit. Review triage findings above.[/{palette.warning}]",
                title="Scan Complete",
                border_style=palette.warning,
            )
        )

    console.print(
        f"[{palette.secondary}]Classification: {result.initial_classification} | "
        f"Artifacts processed: {result.artifacts_processed} | "
        f"Elapsed: {result.elapsed_seconds:.3f}s[/{palette.secondary}]"
    )


def _run_solve(
    target: str,
    flag_prefix: str,
    max_depth: int,
    verbose: bool,
    palette: ThemePalette,
    osint_enabled: bool = False,
    osint_timeout: float = 5.0,
    osint_concurrency: int = 4,
    osint_max_depth: int = 2,
) -> SolveResult:
    with Progress(
        SpinnerColumn(style=palette.primary),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Initializing CypherScan...", total=None)

        def on_event(event_type: str, payload: Any) -> None:
            if event_type == "classified":
                progress.update(task_id, description=f"Classified: {payload}")
            elif event_type == "processing" and isinstance(payload, Artifact):
                trace = " -> ".join(payload.trace) if payload.trace else "root"
                progress.update(
                    task_id,
                    description=f"Scanning depth={payload.depth} [{trace}]",
                )
            elif event_type == "finding" and isinstance(payload, Finding):
                if payload.severity != "flag":
                    style = _severity_style(payload.severity, palette)
                    progress.console.print(
                        f"  [{style}][{payload.plugin}][/{style}] {payload.title}: {payload.detail}"
                    )
            elif event_type == "artifact" and verbose and isinstance(payload, Artifact):
                trace = " -> ".join(payload.trace)
                progress.console.print(
                    f"  [{palette.secondary}]+ queued depth={payload.depth} ({trace})[/{palette.secondary}]"
                )

        engine = SolverEngine(
            flag_prefix=flag_prefix,
            max_depth=max_depth,
            on_event=on_event,
            verbose=verbose,
            osint_enabled=osint_enabled,
            osint_timeout=osint_timeout,
            osint_concurrency=osint_concurrency,
            osint_max_depth=osint_max_depth,
        )
        return engine.solve(target)


def _run_self_test(max_depth: int, verbose: bool, palette: ThemePalette) -> int:
    expected_flag = "flag{rust_bridge_active_0x42}"
    xored = bytes(b ^ 0x42 for b in expected_flag.encode("utf-8"))
    hexed = xored.hex().encode("ascii")
    payload = base64.b64encode(hexed).decode("ascii")

    console.print(
        Panel(
            f"[bold]Running CypherScan Self-Test[/bold]\n"
            f"Pipeline: [{palette.primary}]XOR(0x42) -> Hex -> Base64[/{palette.primary}]\n"
            f"Payload:  [{palette.secondary}]{payload}[/{palette.secondary}]",
            border_style=palette.accent,
        )
    )

    result = _run_solve(payload, flag_prefix="flag{", max_depth=max_depth, verbose=verbose, palette=palette)
    _render_result(result, palette)

    if result.found_flag == expected_flag:
        console.print(f"[bold {palette.solved}]Self-test PASSED: Rust-Python bridge verified.[/bold {palette.solved}]")
        return 0

    console.print(
        f"[bold {palette.danger}]Self-test FAILED:[/bold {palette.danger}] expected {expected_flag!r}, got {result.found_flag!r}"
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    palette = get_theme(args.theme)

    if args.tui:
        app = CypherScanTUI(
            initial_target=args.target,
            flag_prefix=args.flag,
            max_depth=args.max_depth,
            theme_name=palette.name,
            osint_enabled=args.osint,
            osint_timeout=max(0.5, args.osint_timeout),
            osint_concurrency=max(1, args.osint_concurrency),
            osint_max_depth=max(0, args.osint_depth),
        )
        app.run()
        return 0

    _print_banner(palette)

    if args.self_test:
        return _run_self_test(args.max_depth, args.verbose, palette)

    if not args.target:
        parser.print_help()
        return 2

    candidate_path = Path(args.target.strip()).expanduser()
    if candidate_path.exists() and not candidate_path.is_file():
        console.print(
            Panel(
                f"[bold {palette.danger}]Target path exists but is not a regular file:[/bold {palette.danger}] {candidate_path}",
                title="Invalid Target",
                border_style=palette.danger,
            )
        )
        return 2

    if not candidate_path.exists() and looks_like_file_path(args.target):
        console.print(
            Panel(
                f"[bold {palette.danger}]File not found:[/bold {palette.danger}] {candidate_path}",
                title="Target Error",
                border_style=palette.danger,
            )
        )
        return 2

    try:
        result = _run_solve(
            args.target,
            args.flag,
            args.max_depth,
            args.verbose,
            palette,
            osint_enabled=args.osint,
            osint_timeout=max(0.5, args.osint_timeout),
            osint_concurrency=max(1, args.osint_concurrency),
            osint_max_depth=max(0, args.osint_depth),
        )
    except (FileNotFoundError, IsADirectoryError) as exc:
        console.print(
            Panel(
                f"[bold {palette.danger}]{exc}[/bold {palette.danger}]",
                title="Target Error",
                border_style=palette.danger,
            )
        )
        return 2
    _render_result(result, palette)
    return 0


if __name__ == "__main__":
    sys.exit(main())
