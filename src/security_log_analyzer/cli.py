"""Command-line interface for offline SSH analysis."""

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import typer
from rich.console import Console
from rich.text import Text

from security_log_analyzer import __version__
from security_log_analyzer.analysis import analyze_files
from security_log_analyzer.config import RuleConfig
from security_log_analyzer.engine import StateLimitError
from security_log_analyzer.reporting import publish_json, safe_text, write_json, write_terminal
from security_log_analyzer.timestamps import TimestampContext

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


@app.callback(invoke_without_command=True)
def root(version: Annotated[bool, typer.Option("--version", is_eager=True)] = False) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()


@app.command()
def analyze(
    files: Annotated[list[Path], typer.Argument()],
    year: Annotated[int | None, typer.Option(min=1, max=9999)] = None,
    timezone: Annotated[str | None, typer.Option()] = None,
    failures_threshold: int = 10,
    failures_window: int = 300,
    accounts_threshold: int = 5,
    accounts_window: int = 600,
    success_failures_threshold: int = 5,
    success_window: int = 900,
    include_publickey_failures: bool = False,
    max_active_events: int = 100000,
    format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TERMINAL,
    json_output: Annotated[Path | None, typer.Option()] = None,
) -> None:
    try:
        config = RuleConfig(
            failures_threshold,
            failures_window,
            accounts_threshold,
            accounts_window,
            success_failures_threshold,
            success_window,
            include_publickey_failures,
            max_active_events,
        )
        if timezone is not None:
            try:
                ZoneInfo(timezone)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise ValueError("Unknown IANA timezone") from exc
        if json_output is not None:
            if format != OutputFormat.TERMINAL:
                raise ValueError("--json-output is only valid with terminal format")
            if json_output.exists() or json_output.is_symlink():
                raise ValueError("Output already exists; refusing to overwrite")
            if any(json_output.resolve() == path.resolve() for path in files):
                raise ValueError("Output must differ from sources")
        with analyze_files(files, config, TimestampContext(year, timezone)) as report:
            if json_output is not None:
                publish_json(report, json_output)
            if format == OutputFormat.JSON:
                write_json(report, sys.stdout)
            else:
                write_terminal(report, Console(color_system=None, markup=False, highlight=False))
            status = report.exit_code
    except (OSError, ValueError, StateLimitError) as exc:
        Console(stderr=True, color_system=None, markup=False).print(
            Text("Error: " + safe_text(exc))
        )
        raise typer.Exit(2) from None
    raise typer.Exit(status)


def main() -> None:
    app()
