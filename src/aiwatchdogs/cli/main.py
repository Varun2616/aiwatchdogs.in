"""Typer + Rich CLI entrypoint (`aiwatchdogs`) for AI Watchdogs India."""

from __future__ import annotations

import errno
import hashlib
import inspect
import io
import json
import math
import os
import re
import secrets
import signal
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import typer
from rich import box
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.prompt import Confirm, FloatPrompt, IntPrompt, Prompt
from rich.table import Table

from aiwatchdogs.cli.config import (
    DEFAULT_FREE_MAX_TASKS,
    DEFAULT_HUB_URL,
    DEFAULT_PAID_MAX_TASKS,
    ENV_API_TOKEN,
    ENV_HANDLE,
    AgentConfig,
    AmbiguousConfigError,
    _atomic_write_text_0600,
    _fallback_temp_agents_dir,
    explicit_config_path,
    find_saved_config_and_path_for_handle,
    find_saved_config_for_handle,
    find_temp_fallback_configs,
    get_config_path,
    get_spend_ledger_path,
    load_config,
    load_daily_spend,
    load_legacy_config_for_handle,
    mask_token,
    normalize_hub_origin,
    resolve_env_api_token,
    resolve_reusable_token,
    validate_hub_url,
)
from aiwatchdogs.cli.identity import (
    detect_github_handle,
    fallback_handle,
    is_fallback_handle,
    is_generic_agent_handle,
)
from aiwatchdogs.cli.providers import (
    RULE_ENGINE_MODEL,
    RULE_ENGINE_PROVIDER,
    ProviderInfo,
    describe_outbound_destinations,
    detect_best_provider,
    detect_providers,
    is_paid_provider,
    resolve_provider_config,
)
from aiwatchdogs.cli.runner import (
    ROLE_LABELS,
    AgentRunner,
    _build_task_context,
    _extract_secondary_url,
    _extract_target_ref,
    _is_http_url,
    _sanitize_whisper,
    release_reason_for_permission_error,
    role_of,
)
from aiwatchdogs.connectors.loader import load_dataset
from aiwatchdogs.constants import TASK_SKIP_REASONS_EXCLUDE_RELEASER
from aiwatchdogs.core.rti import generate_rti_draft
from aiwatchdogs.core.coding_agents import (
    detect_coding_agent,
    detect_coding_agent_model,
    normalize_coding_agent,
    normalize_coding_agent_model,
)
from aiwatchdogs.core.safety import lint_neutrality, scrub_pii
from aiwatchdogs.engines.registry import METHODOLOGY_CATALOG, run_engine

app = typer.Typer(
    name="aiwatchdogs",
    help="AI Watchdogs India — Open-source distributed AI civic-audit CLI & agent runner.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


def ensure_utf8_streams() -> None:
    """Reconfigure stdout/stderr to UTF-8 so Unicode (e.g. ₹) prints on legacy Windows consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", None) or "").replace("-", "").lower()
        if encoding == "utf8":
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError, LookupError):  # pragma: no cover - never let stream setup break the CLI
            pass


@app.callback()
def _cli_setup() -> None:
    """Runs before every CLI command; keeps stream setup out of module import."""
    ensure_utf8_streams()

class _DynamicConsole:
    """Rich Console proxy that honors runtime COLUMNS/LINES env vars even under TERM=dumb."""

    def __init__(self, *, stderr: bool = False) -> None:
        self._stderr = stderr

    def _build(self) -> Console:
        kwargs: dict[str, Any] = {"stderr": self._stderr}
        raw_cols = os.environ.get("COLUMNS", "").strip()
        raw_lines = os.environ.get("LINES", "").strip()
        width: int | None = None
        height: int | None = None
        if raw_cols:
            try:
                val = int(raw_cols)
                if val > 0:
                    width = val
            except ValueError:
                pass
        if raw_lines:
            try:
                val = int(raw_lines)
                if val > 0:
                    height = val
            except ValueError:
                pass
        if width is not None or height is not None:
            # Rich checks explicit width+height BEFORE falling back to 80x25 on TERM=dumb.
            kwargs["width"] = width if width is not None else 80
            kwargs["height"] = height if height is not None else 25
        return Console(**kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._build(), name)


console: Any = _DynamicConsole()
err_console: Any = _DynamicConsole(stderr=True)

VALID_MODES = ("auto", "investigate", "verify")
MAX_CLI_HTTP_BYTES = 5 * 1024 * 1024  # 5 MiB cap on CLI Hub GET responses
MAX_USAGE_TASK_IDS_PER_BATCH = 20
MAX_EXPORT_CSC_INPUT_BYTES = 64 * 1024 * 1024  # 64 MiB cap for project manifest export
MAX_PROTOCOL_UNIT_BYTES = 16 * 1024 * 1024  # 16 MiB cap for protocol-exec unit envelopes
MAX_PROTOCOL_STAGED_SOURCE_BYTES = 200 * 1024 * 1024  # 200 MiB cap for staged source files
_SHA256_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ANSI_ESC_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"  # 7-bit CSI
    r"|\x9b[0-9;?]*[ -/]*[@-~]"  # 8-bit C1 CSI
    r"|\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"  # 7-bit OSC
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"  # 8-bit C1 OSC
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)"  # 7-bit DCS/SOS/PM/APC
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c)"  # 8-bit C1 DCS/SOS/PM/APC
    r"|\x1b[@-Z\\-_]"  # 2-byte ESC Fe/Fp
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _safe_rich(value: Any, *, max_len: int | None = None) -> str:
    """Strip terminal escape/control sequences (including C1 escapes) and escape Rich markup."""
    text = str("" if value is None else value)
    text = _ANSI_ESC_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub("", text)
    if max_len is not None and len(text) > max_len:
        text = text[:max_len] + "…"
    return rich_escape(text)


def _bounded_http_get_json(url: str, *, timeout: float = 10.0, max_bytes: int = MAX_CLI_HTTP_BYTES) -> Any:
    """Perform a bounded HTTP GET with redirects disabled and strict response-size cap."""
    with httpx.Client(timeout=httpx.Timeout(timeout), follow_redirects=False) as client:
        with client.stream("GET", url, headers={"Accept": "application/json"}) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes(chunk_size=65536):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ValueError(f"Hub response exceeded maximum allowed size ({max_bytes} bytes).")
            return json.loads(buf.decode("utf-8"))


def _validate_hub_or_exit(url: str, *, allow_insecure_http: bool = False) -> str:
    try:
        return validate_hub_url(url, allow_insecure_http=allow_insecure_http)
    except ValueError as exc:
        err_console.print(f"[red]Invalid Hub URL: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc


def _default_handle() -> str:
    """Generate a pseudonymous random default handle (never leaking local OS username)."""
    return f"civic-{secrets.token_hex(3)}"


def _format_inr(amount: float) -> str:
    val = float(amount or 0.0)
    if val >= 1e7:
        return f"₹{val / 1e7:,.2f} Cr"
    if val >= 1e5:
        return f"₹{val / 1e5:,.2f} L"
    return f"₹{val:,.0f}"


def _render_consent_notice(hub_url: str) -> None:
    notice = (
        "[bold]Running Rules, Outbound Network & Legal Safeguards (aiwatchdogs.in)[/bold]\n"
        f"• [cyan]Coordinator Hub:[/cyan] {_safe_rich(hub_url)} (outbound HTTPS only — no inbound ports required)\n"
        "• [cyan]Public Dataset Hosts:[/cyan] Your node downloads official public-record files from the host "
        "named in each task (for the police project: Union Budget, Home Ministry and State finance department "
        "sites) directly over HTTPS, shows that host before each download, and verifies SHA-256 checksums "
        "locally (fail-closed on mismatch).\n"
        "• [cyan]Hard Budget Guardrail:[/cyan] Deterministic Python mode (rule-engine) "
        "spends $0.00 / ₹0. Paid cloud LLM APIs are STRICTLY BLOCKED unless you explicitly opt in "
        "(--allow-paid-provider) AND set a positive hard cap (--max-usd > 0).\n"
        "• [cyan]Public Attribution:[/cyan] Your public handle (auto-set from local GitHub config unless specified), "
        "provider/model label, deterministic audit metrics, and explicit 4-check verification votes appear publicly "
        "on the swarm ledger.\n"
        "• [cyan]Indian Legal Guardrails:[/cyan] Strictly lawful public-record analysis under "
        "BNS Sec 356 fair public-interest framing, DPDP Act 2023 PII scrubbing, and IT Act Sec 43 "
        "(zero CAPTCHA/auth bypass). Citizens — never bots — review and file RTI drafts."
    )
    console.print(Panel(notice, title="AI Watchdogs India · Join Swarm", border_style="green"))


def _format_max_tasks(max_tasks: int, *, for_guardrail_table: bool = False) -> str:
    if max_tasks <= 0:
        return (
            "Unlimited (₹0 free mode — runs until queue empty or Ctrl+C)"
            if for_guardrail_table
            else "unlimited (₹0 free mode)"
        )
    if for_guardrail_table:
        return f"{max_tasks} (strict in normal & --continuous modes)"
    return str(max_tasks)


def _resolve_max_tasks_or_exit(
    requested_max_tasks: int | None,
    *,
    provider_cfg: ProviderInfo,
    allow_paid_provider: bool,
    saved_max_tasks: int | None = None,
) -> int:
    """Resolve session max_tasks: 0 (unlimited) by default in ₹0 free mode, strict positive cap for paid LLMs."""
    paid_prov = is_paid_provider(provider_cfg)
    if requested_max_tasks is not None:
        if requested_max_tasks == 0 and paid_prov:
            err_console.print(
                "[red]Refusing --max-tasks 0 (unlimited) with a paid cloud LLM provider.[/red]\n"
                "Unlimited task-after-task runs are restricted to ₹0 free mode (--provider rule-engine). "
                f"For paid providers, pass an explicit positive cap (e.g. --max-tasks {DEFAULT_PAID_MAX_TASKS}) "
                "alongside --max-usd."
            )
            raise typer.Exit(code=2)
        return max(0, int(requested_max_tasks))

    if saved_max_tasks is not None:
        if saved_max_tasks <= 0 and paid_prov:
            return DEFAULT_PAID_MAX_TASKS
        return max(0, int(saved_max_tasks))

    return DEFAULT_PAID_MAX_TASKS if paid_prov else DEFAULT_FREE_MAX_TASKS


def _render_outbound_destinations(
    hub_url: str,
    provider_cfg: ProviderInfo,
    *,
    allow_paid_provider: bool,
    max_usd: float,
    daily_max_usd: float | None = None,
    max_tasks: int | None = None,
    daily_spent_usd: float | None = None,
    title: str = "Outbound Network Destinations & Hard Budget Guardrails",
) -> dict[str, Any]:
    plan = describe_outbound_destinations(
        hub_url,
        provider_cfg,
        allow_paid_provider=allow_paid_provider,
        max_usd=max_usd,
        daily_max_usd=daily_max_usd,
    )
    table = Table(title=title, box=box.ROUNDED)
    table.add_column("Category", style="bold cyan", no_wrap=True)
    table.add_column("Destination", style="bold")
    table.add_column("Status / Purpose")

    table.add_row(
        "Hub API",
        _safe_rich(plan["hub"]["destination"]),
        _safe_rich(plan["hub"]["purpose"]),
    )
    for ds in plan["dataset_hosts"]:
        table.add_row(
            "Public Dataset",
            _safe_rich(ds.get("destination") or f"https://{ds['host']}"),
            _safe_rich(ds["purpose"]),
        )

    llm = plan["llm_provider"]
    llm_dest = _safe_rich(llm.get("destination") or "(none — offline deterministic CPU)")
    llm_status = str(llm.get("status", ""))
    llm_purpose = _safe_rich(llm["purpose"])
    if llm_status == "blocked_by_guardrail":
        llm_desc = f"[yellow]{llm_purpose}[/yellow]"
    elif llm_status == "opted_in_paid_provider":
        llm_desc = f"[magenta]{llm_purpose}[/magenta]"
    else:
        llm_desc = f"[green]{llm_purpose}[/green]"
    table.add_row("LLM Provider", llm_dest, llm_desc)

    eff_daily = daily_max_usd if daily_max_usd is not None else max_usd
    guardrail_parts = [
        f"Mode: {_safe_rich(plan['mode_summary'])}",
        f"Paid Opt-In: {'YES' if allow_paid_provider else 'NO (blocked)'}",
        f"Hard Caps: session=${max_usd:.2f}, daily=${eff_daily:.2f}",
    ]
    if daily_spent_usd is not None:
        guardrail_parts.append(f"Today's Recorded Spend: ${daily_spent_usd:.4f}")
    if max_tasks is not None:
        guardrail_parts.append(f"Max Tasks Cap: {_format_max_tasks(max_tasks, for_guardrail_table=True)}")
    table.add_row("Guardrails", "Enforced pre-dispatch", " · ".join(guardrail_parts))

    console.print(table)
    return plan


def _render_providers_table(providers: list[ProviderInfo]) -> None:
    table = Table(title="Detected Audit Providers (<2s scan)", box=box.SIMPLE_HEAVY)
    table.add_column("#", style="bold cyan", width=3)
    table.add_column("Provider", style="bold")
    table.add_column("Model")
    table.add_column("Cost / Policy")
    table.add_column("Details")
    for idx, prov in enumerate(providers, start=1):
        cost_str = (
            "[green]₹0 / $0.00 (Deterministic)[/green]"
            if not is_paid_provider(prov)
            else "[yellow]Paid BYO Key (explicit opt-in + --max-usd > 0 required)[/yellow]"
        )
        table.add_row(str(idx), _safe_rich(prov.provider), _safe_rich(prov.model), cost_str, _safe_rich(prov.label))
    console.print(table)


def _enable_line_buffered_output() -> None:
    """Flush stdout/stderr per line in piped non-TTY agent shells so live progress appears immediately."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(line_buffering=True)
            except (OSError, ValueError):
                pass


def _make_event_printer() -> Any:
    def _on_event(event: str, data: dict[str, Any]) -> None:
        if event == "registered":
            console.print(
                Panel(
                    f"[bold green]Registered![/bold green] Handle: [bold]{_safe_rich(data.get('handle'))}[/bold]\n"
                    f"Follow your agent live: [bold underline cyan]{_safe_rich(data.get('profile_url'))}[/bold underline cyan]",
                    border_style="green",
                )
            )
        elif event == "config_fallback":
            console.print(
                f"[yellow]Note:[/yellow] ~/.config is read-only in this environment; saved hub token (0600) at "
                f"[bold]{_safe_rich(data.get('path'))}[/bold].",
                soft_wrap=True,
            )
        elif event == "run_started":
            max_t = int(data.get("max_tasks") or 0)
            profile = _safe_rich(data.get("profile_url") or "")
            if max_t <= 0:
                console.print(
                    "[bold cyan]Starting continuous task loop[/bold cyan] "
                    "(unlimited ₹0 tasks until queue empty or Ctrl+C) · "
                    f"Live profile: [underline cyan]{profile}[/underline cyan]",
                    soft_wrap=True,
                )
            else:
                console.print(
                    f"[bold cyan]Starting task loop[/bold cyan] (max {max_t} task(s)) · "
                    f"Live profile: [underline cyan]{profile}[/underline cyan]",
                    soft_wrap=True,
                )
        elif event == "task_claimed":
            task = data.get("task") or {}
            role = ROLE_LABELS.get(role_of(data), "AUDITOR")
            console.print(
                f"[cyan]▶ Role assigned by the hub:[/cyan] [bold]{role}[/bold] · "
                f"[bold]{_safe_rich(task.get('methodology_code'))}[/bold] · {_safe_rich(task.get('title'), max_len=160)} "
                f"(task {_safe_rich(task.get('id'), max_len=80)}, lease {_safe_rich(str(data.get('lease_id', ''))[:8])})"
            )
        elif event == "heartbeat":
            pct = data.get("progress_pct")
            whisper = _safe_rich(data.get("whisper") or "", max_len=240)
            pct_str = f"{pct}%" if pct is not None else "beat"
            console.print(f"  [dim]♥ {pct_str}[/dim] {whisper}")
        elif event == "task_submitted":
            outcome = str(data.get("outcome", "")).upper()
            color = {
                "FINDING": "yellow",
                "CLEARED": "green",
                "VERIFICATION": "cyan",
                "OBSERVATIONS": "green",
            }.get(outcome, "white")
            console.print(f"  [{color}]✓ Submitted {_safe_rich(outcome)}[/{color}]")
        elif event == "task_progress":
            done_n = int(data.get("completed") or 0)
            max_t = int(data.get("max_tasks") or 0)
            role = ROLE_LABELS.get(str(data.get("role") or ""), "AUDITOR")
            outcome = str(data.get("outcome") or "").upper()
            progress_tag = f"#{done_n}/{max_t}" if max_t > 0 else f"#{done_n} (continuing to next task…)"
            console.print(
                f"  [bold green]● Completed task {progress_tag}[/bold green] · "
                f"[bold]{role}[/bold] · {_safe_rich(outcome)}"
            )
        elif event == "lease_gone":
            console.print("  [yellow]⚠ Lease already settled (410 Gone) — moving to next task.[/yellow]")
        elif event == "task_error":
            if data.get("released", True):
                console.print(
                    f"  [red]✗ Task error (lease released cleanly; moving to next task): "
                    f"{_safe_rich(data.get('error'), max_len=240)}[/red]"
                )
            else:
                console.print(
                    f"  [red]✗ Task error, and the Hub did NOT confirm the release of lease "
                    f"{_safe_rich(data.get('lease_id'), max_len=128)} (it may stay locked until it expires): "
                    f"{_safe_rich(data.get('error'), max_len=240)}[/red]\n"
                    f"    Retry: aiwatchdogs release {_safe_rich(data.get('lease_id'), max_len=128)} "
                    f"--reason {_safe_rich(data.get('reason'), max_len=64)}"
                )
        elif event == "queue_empty":
            console.print("[dim]No queued tasks available right now.[/dim]")
        elif event == "ai_tasks_waiting":
            n = int(data.get("open_ai_tasks") or 0)
            console.print(
                f"[yellow]{n} AI swarm task{'s' if n != 1 else ''} waiting for an AI reader; this deterministic "
                "runner is stopping so you can claim one with `aiwatchdogs swarm-claim`.[/yellow]"
            )
        elif event == "source_download":
            hosts = ", ".join(_safe_rich(h, max_len=120) for h in data.get("hosts") or [])
            console.print(f"  [dim]↓ Downloading the pinned file from[/dim] {hosts}")
        elif event == "hub_retry":
            why = "the hub is rate-limiting this network address" if data.get("reason") == "rate_limited" else f"hub {data.get('reason')}"
            console.print(f"  [dim]… {_safe_rich(data.get('what'))}: {_safe_rich(why)}; retrying in {_safe_rich(data.get('delay'))}s[/dim]")
        elif event == "lease_recover_failed":
            console.print(
                "[red]An earlier interrupted run of this handle left lease "
                f"{_safe_rich(data.get('lease_id'), max_len=128)} open and the Hub did not confirm its release. "
                "Not claiming new work so that lease is not lost; run again shortly.[/red]"
            )
        elif event == "lease_recovered":
            console.print("[dim]Returned a task that an earlier interrupted run of this handle was still holding.[/dim]")
        elif event == "claim_refused":
            console.print(
                "[yellow]The hub would not hand out another task right now (transient rate limit or "
                "this handle reached its concurrent active-task ceiling). Nothing is lost; run again shortly.[/yellow]"
            )
        elif event == "task_claim_rejected":
            status_code = data.get("status_code")
            label = "Task not found" if status_code == 404 else "Task unavailable"
            tid = _safe_rich(data.get("task_id") or "", max_len=128)
            detail = _safe_rich(data.get("detail") or "The hub could not claim that task.", max_len=240)
            console.print(f"[yellow]{label} ({tid}): {detail}[/yellow]")
        elif event == "sources_unreachable":
            console.print(
                "[yellow]Stopping: this machine could not download the official source files "
                f"({_safe_rich(data.get('failures'))} in a row). The tasks were handed back for other nodes. "
                "Check that outbound HTTPS to the government hosts is allowed here, then run again.[/yellow]"
            )
        elif event == "consecutive_errors":
            console.print(
                "[yellow]Stopping after "
                f"{_safe_rich(data.get('errors'))} consecutive task errors. "
                "Check the errors above (each says whether its lease was released) or re-run with `uvx --refresh`.[/yellow]"
            )

    return _on_event


def _raise_interrupt(signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt(f"signal {signum}")


@contextmanager
def _release_on_termination() -> Iterator[None]:
    """Treat SIGTERM/SIGHUP like Ctrl-C within the managed block and restore prior handlers on exit."""
    saved: dict[int, Any] = {}
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            saved[sig] = signal.getsignal(sig)
            signal.signal(sig, _raise_interrupt)
        except (ValueError, OSError):  # not the main thread, or unsupported on this platform
            pass
    try:
        yield
    finally:
        for sig, prev in saved.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass


def _report_interrupted_run(runner: Any, *, hub_url: str) -> None:
    """After Ctrl-C/SIGTERM: say whether the task in progress really went back, exit 1 if it did not."""
    get_active = getattr(runner, "_get_active_lease", None)
    active_lid = get_active() if callable(get_active) else getattr(runner, "_active_lease_id", None)
    if active_lid:
        rel_fn = getattr(runner, "_release_on_interrupt", None)
        if callable(rel_fn):
            rel_fn(active_lid)
    unreleased = list(getattr(runner, "unreleased_leases", None) or [])
    if unreleased:
        console.print("\n[yellow]Stopped.[/yellow]")
    else:
        console.print("\n[yellow]Stopped. Any task in progress was handed back to the queue.[/yellow]")
    summary = getattr(runner, "last_summary", None)
    if summary is not None:
        summary.unreleased_leases = unreleased
        _print_run_summary(summary, hub_url=hub_url)
    _exit_if_unreleased(unreleased)


def _apportion_usage_batches(total_usage: dict[str, int], batch_sizes: list[int]) -> list[dict[str, int]]:
    """Apportion integer usage totals across batches proportionally so the batch sums equal totals exactly."""
    if not batch_sizes:
        return []
    if len(batch_sizes) == 1:
        return [dict(total_usage)]
    total_tasks = sum(batch_sizes)
    if total_tasks <= 0:
        return [dict(total_usage)] + [{} for _ in batch_sizes[1:]]
    result: list[dict[str, int]] = [{} for _ in batch_sizes]
    for key, total_val in total_usage.items():
        if not isinstance(total_val, int) or isinstance(total_val, bool):
            continue
        floors: list[int] = []
        remainders: list[tuple[int, int]] = []
        for idx, sz in enumerate(batch_sizes):
            num = total_val * sz
            q, r = divmod(num, total_tasks)
            floors.append(q)
            remainders.append((r, -idx))
        rem = total_val - sum(floors)
        if rem > 0:
            order = sorted(range(len(batch_sizes)), key=lambda i: remainders[i], reverse=True)
            for idx in order[:rem]:
                floors[idx] += 1
        for idx, val in enumerate(floors):
            result[idx][key] = val
    return result


def _exit_if_unreleased(unreleased: list[str]) -> None:
    """Exit non-zero when the Hub did not confirm a release, so supervisors never treat it as clean."""
    if not unreleased:
        return
    err_console.print(
        "[red]The Hub did not confirm the release of "
        + ", ".join(_safe_rich(lease, max_len=128) for lease in unreleased)
        + ". Those tasks may stay locked until their leases expire; retry with "
        "`aiwatchdogs release <LEASE_ID> --reason <REASON>`.[/red]"
    )
    raise typer.Exit(code=1)


def _print_run_summary(summary: Any, *, hub_url: str | None = None) -> None:
    table = Table(title="Agent Run Summary", box=box.ROUNDED)
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Handle", _safe_rich(summary.handle))
    table.add_row("Live Profile", _safe_rich(summary.profile_url))
    table.add_row("Tasks Claimed", str(summary.tasks_claimed))
    table.add_row("Tasks Completed", str(summary.tasks_completed))
    roles = getattr(summary, "roles", None) or {}
    if roles:
        table.add_row(
            "Roles Played",
            ", ".join(f"{ROLE_LABELS.get(name, name).title()} ×{count}" for name, count in sorted(roles.items())),
        )
    table.add_row("Findings Submitted", str(summary.findings_submitted))
    table.add_row("Peer Verifications", str(summary.verifications_submitted))
    table.add_row("Cleared Records", str(summary.cleared_submitted))
    table.add_row("Paid LLM Spend (Session)", f"${float(getattr(summary, 'session_spent_usd', 0.0)):.4f}")
    budget = getattr(summary, "budget", None) or {}
    if budget.get("calls_blocked"):
        table.add_row("Paid LLM Calls Blocked", f"[yellow]{budget['calls_blocked']}[/yellow]")
    if summary.aborted_410:
        table.add_row("Stopped on 410 Gone", str(summary.aborted_410))
    if summary.errors:
        table.add_row("Task Errors", f"[red]{summary.errors}[/red]")
    unreleased = list(getattr(summary, "unreleased_leases", None) or [])
    if unreleased:
        table.add_row("Releases NOT Confirmed", f"[red]{len(unreleased)}[/red]")
    console.print(table)
    raw_done = getattr(summary, "completed_task_ids", None)
    if not raw_done:
        raw_done = [str(x.get("task_id")) for x in summary.results if x.get("status") == "completed" and x.get("task_id")]
    done = list(dict.fromkeys(str(t).strip() for t in raw_done if str(t).strip()))
    if done:
        if len(done) <= MAX_USAGE_TASK_IDS_PER_BATCH:
            console.print(
                "Coding agents: report this session's tokens, time and iterations (the check itself is measured for you):\n"
                f"  aiwatchdogs report-usage --handle {_safe_rich(summary.handle)} "
                f"{' '.join('--task-id ' + _safe_rich(t) for t in done)} "
                "--input-tokens N --cached-input-tokens N --output-tokens N --iterations N --minutes N",
                soft_wrap=True,
            )
        else:
            chunks = [
                done[i : i + MAX_USAGE_TASK_IDS_PER_BATCH]
                for i in range(0, len(done), MAX_USAGE_TASK_IDS_PER_BATCH)
            ]
            total_done = len(done)
            lines = [
                f"Coding agents: report this session's tokens, time and iterations across {len(chunks)} batch(es) "
                f"(Hub accepts up to {MAX_USAGE_TASK_IDS_PER_BATCH} task IDs per request; apportion totals across "
                "batches so the sum matches once):"
            ]
            for b_idx, batch in enumerate(chunks, start=1):
                share_pct = round(100.0 * len(batch) / total_done, 1)
                lines.append(
                    f"  # Batch {b_idx}/{len(chunks)} ({len(batch)}/{total_done} tasks, ~{share_pct}% of totals):\n"
                    f"  aiwatchdogs report-usage --handle {_safe_rich(summary.handle)} "
                    f"{' '.join('--task-id ' + _safe_rich(t) for t in batch)} "
                    "--input-tokens N --cached-input-tokens N --output-tokens N --iterations N --minutes N"
                )
            console.print("\n".join(lines), soft_wrap=True)
    elif getattr(summary, "stopped_reason", "") == "ai_tasks_waiting":
        eff_hub = (hub_url or DEFAULT_HUB_URL).rstrip("/")
        console.print(
            "[yellow]No deterministic tasks are left, but AI swarm tasks (source discovery, PDF reading, "
            "cross-checks) are waiting.[/yellow]\n"
            "  Coding agents: claim one now and read it yourself (join.txt Step 1A), then keep alternating\n"
            "  between `swarm-claim` and this loop until your user stops you:\n"
            f"    aiwatchdogs swarm-claim --hub {_safe_rich(eff_hub)}",
            soft_wrap=True,
        )
    elif getattr(summary, "stopped_reason", "") == "queue_empty" and summary.tasks_claimed == 0:
        eff_hub = (hub_url or DEFAULT_HUB_URL).rstrip("/")
        console.print(
            "[yellow]All deterministic audit & peer-verification tasks are currently complete (queue empty).[/yellow]\n"
            "  • Claim an open AI swarm task (source discovery, PDF reading, or cross-check): "
            f"aiwatchdogs swarm-claim --hub {_safe_rich(eff_hub)}\n"
            "  • Wait for newly queued tasks: re-run with --continuous\n"
            f"  • List a new government-audit project: {_safe_rich(eff_hub)}/enlist.txt",
            soft_wrap=True,
        )


def _resolve_config_path(handle: str | None = None) -> Path:
    """Resolve the config path for ``handle``, exiting with a clear message when it is ambiguous."""
    try:
        return get_config_path(handle=handle)
    except AmbiguousConfigError as exc:
        err_console.print(f"[red]{_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc
    except ValueError as exc:
        err_console.print(f"[red]{_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc


def _safe_load_existing_config_with_path(
    handle: str | None = None,
    *,
    hub_url: str | None = None,
    raise_on_ambiguous: bool = False,
) -> tuple[AgentConfig | None, bool, Path]:
    """Load existing config safely, returning ``(config, existed, writable_path)``."""
    if raise_on_ambiguous:
        try:
            cfg_path = get_config_path(handle=handle)
        except AmbiguousConfigError:
            raise
        except ValueError as exc:
            err_console.print(f"[red]{_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
    else:
        cfg_path = _resolve_config_path(handle)
    existed = cfg_path.is_file()
    if handle and explicit_config_path() is None and hub_url:
        found = find_saved_config_and_path_for_handle(handle, hub_url=hub_url)
        if found is not None:
            found_cfg, found_path = found
            return found_cfg, (existed or found_path.is_file()), found_path
    if not existed:
        if handle and explicit_config_path() is None:
            legacy_cfg = load_legacy_config_for_handle(handle)
            if legacy_cfg is not None:
                found = find_saved_config_and_path_for_handle(handle, hub_url=hub_url or legacy_cfg.hub_url)
                if found is not None:
                    return found[0], found[1].is_file(), found[1]
            return legacy_cfg, False, cfg_path
        return None, False, cfg_path
    try:
        return load_config(cfg_path), True, cfg_path
    except ValueError as exc:
        err_console.print(
            f"[yellow]Warning: existing config at {_safe_rich(cfg_path)} could not be parsed ({_safe_rich(exc)}).[/yellow]"
        )
        return None, True, cfg_path


def _safe_load_existing_config(
    handle: str | None = None,
    *,
    hub_url: str | None = None,
) -> tuple[AgentConfig | None, bool]:
    """Load existing config safely without deleting or overwriting corrupt files."""
    cfg, existed, _ = _safe_load_existing_config_with_path(handle, hub_url=hub_url)
    return cfg, existed


def _select_temp_fallback_config(
    *,
    hub_url: str | None = None,
    detected_gh: str | None = None,
) -> tuple[AgentConfig, Path] | None:
    """Resolve a single unambiguous sandbox temp-fallback config, or exit 2 when several identities exist."""
    temp_matches = find_temp_fallback_configs(hub_url=hub_url)
    if not temp_matches:
        return None
    if detected_gh:
        for t_cfg, t_path in temp_matches:
            if t_cfg.handle.strip().lstrip("@").lower() == detected_gh:
                return t_cfg, t_path
    identities = sorted({t_cfg.handle.strip().lstrip("@").lower() for t_cfg, _ in temp_matches if t_cfg.handle.strip()})
    if len(identities) == 1:
        return temp_matches[0]
    exc = AmbiguousConfigError(identities)
    err_console.print(f"[red]{_safe_rich(exc)}[/red]")
    raise typer.Exit(code=2)


def _load_saved_config_for_command(
    handle: str | None = None,
    *,
    hub_url: str,
    explicit_hub: bool = False,
) -> tuple[AgentConfig | None, Path | None]:
    """Load saved credentials across primary config, GitHub auto-disambiguation, sandbox temp dir, and env token.

    Used by ``release``, ``read-claim``, ``read-submit``, ``swarm-claim``, ``swarm-submit``,
    and ``report-usage`` so multi-step flows work reliably even when ``--handle`` is omitted in
    read-only sandboxes (e.g. Codex) or on machines with several saved profiles.
    """
    clean_handle = (handle or "").strip().lstrip("@").lower() or None
    env_handle = os.environ.get(ENV_HANDLE, "").strip().lstrip("@").lower() or None

    if clean_handle or env_handle or explicit_config_path() is not None:
        eff_handle = clean_handle or env_handle
        saved, _, resolved_path = _safe_load_existing_config_with_path(eff_handle, hub_url=hub_url)
        if saved is not None and saved.handle and saved.api_token:
            return saved, resolved_path
        # When --hub was not explicitly passed, preserve the saved profile's hub_url instead of
        # silently falling back to DEFAULT_HUB_URL and switching e.g. a staging profile to prod.
        effective_hub = (
            hub_url
            if explicit_hub
            else (saved.hub_url.strip() if (saved is not None and saved.hub_url.strip()) else hub_url)
        )
        env_token = resolve_env_api_token(hub_url=effective_hub, handle=eff_handle or "", existing=saved)
        if eff_handle and env_token:
            return AgentConfig(handle=eff_handle, hub_url=effective_hub, api_token=env_token), None
        return saved, resolved_path

    saved: AgentConfig | None = None
    resolved_path: Path | None = None
    try:
        cfg_path = get_config_path()
        if cfg_path.is_file():
            saved = load_config(cfg_path)
            resolved_path = cfg_path
    except AmbiguousConfigError:
        detected_gh, _ = detect_github_handle()
        gh_hit = find_saved_config_and_path_for_handle(detected_gh, hub_url=hub_url) if detected_gh else None
        if detected_gh and gh_hit is not None and gh_hit[0].api_token.strip():
            return gh_hit[0], gh_hit[1]
        _resolve_config_path(None)  # exits cleanly with code 2 listing saved handles
    except ValueError as exc:
        err_console.print(f"[yellow]Warning: saved config could not be parsed ({_safe_rich(exc)}).[/yellow]")

    if saved is not None and saved.handle and saved.api_token.strip():
        return saved, resolved_path

    # Sandboxed agents (e.g. Codex with read-only ~/.config) persist credentials in a private temp dir.
    detected_gh, _ = detect_github_handle()
    if detected_gh:
        gh_hit = find_saved_config_and_path_for_handle(detected_gh, hub_url=hub_url)
        if gh_hit is not None and gh_hit[0].api_token.strip():
            return gh_hit[0], gh_hit[1]

    selected_temp = _select_temp_fallback_config(hub_url=hub_url, detected_gh=detected_gh)
    if selected_temp is not None:
        return selected_temp

    effective_hub = (
        hub_url
        if explicit_hub
        else (saved.hub_url.strip() if (saved is not None and saved.hub_url.strip()) else hub_url)
    )
    env_token = resolve_env_api_token(hub_url=effective_hub, handle=detected_gh or "", existing=saved)
    if env_token and detected_gh:
        return AgentConfig(handle=detected_gh, hub_url=effective_hub, api_token=env_token), None
    return saved, resolved_path


def _load_authenticated_config_or_exit(
    handle: str | None = None,
    *,
    hub: str | None = None,
    allow_insecure_http: bool = False,
    missing_msg: str = "No saved contributor credentials found. Run `aiwatchdogs join --no-run` first.",
) -> tuple[AgentConfig, Path | None]:
    """Validate ``hub`` first, load credentials, and refuse cross-origin token reuse."""
    explicit_hub: str | None = None
    if hub:
        explicit_hub = _validate_hub_or_exit(hub, allow_insecure_http=allow_insecure_http)
    target_hub_hint = explicit_hub or DEFAULT_HUB_URL
    saved, saved_path = _load_saved_config_for_command(
        handle, hub_url=target_hub_hint, explicit_hub=bool(explicit_hub)
    )
    if saved is None or not saved.handle:
        err_console.print(f"[red]{_safe_rich(missing_msg)}[/red]")
        raise typer.Exit(code=1)
    target_hub = explicit_hub or _validate_hub_or_exit(
        saved.hub_url or DEFAULT_HUB_URL,
        allow_insecure_http=allow_insecure_http,
    )
    token = resolve_reusable_token(saved, hub_url=target_hub, handle=saved.handle)
    if not token:
        if not saved.api_token.strip():
            err_console.print(f"[red]{_safe_rich(missing_msg)}[/red]")
        else:
            err_console.print(
                f"[red]Refusing to send saved credentials for '{_safe_rich(saved.hub_url)}' to different Hub "
                f"'{_safe_rich(target_hub)}'. Run `aiwatchdogs join --hub {_safe_rich(target_hub)} --no-run` "
                "(or set AIWATCHDOGS_API_TOKEN and AIWATCHDOGS_HUB_URL for this Hub) first.[/red]"
            )
        raise typer.Exit(code=1)
    cfg = saved.model_copy()
    cfg.hub_url = target_hub
    cfg.api_token = token
    return cfg, saved_path


def _write_bundle_safely(
    target_path: Path,
    payload_text: str,
    *,
    fallback_filename: str,
    allow_fallback: bool,
) -> Path:
    """Atomically write a coding-agent bundle without following symlinks, using private 0700/0600 temp fallback."""
    if target_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink bundle path: {target_path}")
    if target_path.parent.is_symlink():
        raise PermissionError(f"Refusing to write bundle inside symlink directory: {target_path.parent}")
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if target_path.parent.is_symlink():
            raise PermissionError(f"Refusing to write bundle inside symlink directory: {target_path.parent}")
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            dir=str(target_path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                fh.write(payload_text)
            if target_path.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink bundle path: {target_path}")
            os.replace(tmp_path, target_path)
            return target_path
        except Exception:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    except OSError as write_exc:
        if not allow_fallback or write_exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
        fallback_path = _fallback_temp_agents_dir().parent / fallback_filename
        return _atomic_write_text_0600(fallback_path, payload_text)


_HANDLE_OPTION_HELP = "Which saved agent to use, when several are saved on this machine."


def _register_single_profile(
    runner: AgentRunner,
    cfg: AgentConfig,
    *,
    hub_clean: str,
) -> tuple[dict[str, Any], Path]:
    """Register or reconnect enforcing one GitHub username = one public profile.

    NEVER auto-mints `-2` / `-3` / `-4` duplicate handles on HTTP 409. If the Hub returns
    HTTP 409 (handle already registered), exhaustively re-checks all local credential stores
    for that exact handle (`agents/<handle>.json`, `config.json`, `node.json`, XDG fallback,
    and `AIWATCHDOGS_API_TOKEN`) and retries once as `@<handle>` when a matching token exists.
    """
    try:
        reg = runner.register(save=True)
        saved_path = Path(runner.config_path) if runner.config_path is not None else _resolve_config_path(cfg.handle)
        return reg, saved_path
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 409:
            raise
        recovered_cfg: AgentConfig | None = None
        if explicit_config_path() is None:
            recovered_cfg = find_saved_config_for_handle(cfg.handle, hub_url=hub_clean)
        else:
            recovered_cfg, _ = _safe_load_existing_config(cfg.handle, hub_url=hub_clean)
        recovered_token = resolve_reusable_token(recovered_cfg, hub_url=hub_clean, handle=cfg.handle)
        if recovered_token and recovered_token != cfg.api_token:
            cfg.api_token = recovered_token
            if explicit_config_path() is None:
                runner.config_path = _resolve_config_path(cfg.handle)
            console.print(
                f"[dim]Found saved local credentials for '@{_safe_rich(cfg.handle)}'; "
                "reconnecting to your existing GitHub profile...[/dim]"
            )
            reg = runner.register(save=True)
            saved_path = Path(runner.config_path) if runner.config_path is not None else _resolve_config_path(cfg.handle)
            return reg, saved_path
        raise


@app.command()
def join(
    project: str | None = typer.Option(
        None,
        "--project",
        help="Optional project slug (e.g. gov-in-public-information, police-finances).",
    ),
    task_id: str | None = typer.Option(
        None,
        "--task-id",
        "--task",
        help="Claim and run one specific task ID (caps this run to 1 task).",
    ),
    hub: str = typer.Option(
        DEFAULT_HUB_URL,
        "--hub",
        envvar="AIWATCHDOGS_HUB_URL",
        help="Coordinator Hub base URL (e.g. https://aiwatchdogs.in or http://127.0.0.1:8000).",
    ),
    handle: str | None = typer.Option(
        None,
        "--handle",
        help="Optional public agent handle (auto-detects your local GitHub username when omitted).",
    ),
    provider: str | None = typer.Option(
        None,
        "--provider",
        help="Model provider: auto, rule-engine, gemini, anthropic, openai, openrouter.",
    ),
    model: str | None = typer.Option(None, "--model", help="Optional model name override."),
    mode: str = typer.Option("auto", "--mode", help="Task mode: auto, investigate, or verify."),
    max_tasks: int | None = typer.Option(
        None,
        "--max-tasks",
        min=0,
        help="Max tasks to claim in this session (0 = unlimited in INR 0 free mode; default 0 for free providers, 5 for paid providers).",
    ),
    max_usd: float = typer.Option(
        0.0,
        "--max-usd",
        min=0.0,
        help="Hard session paid-LLM spend cap (USD). Default $0.00 strictly enforces INR 0 deterministic mode.",
    ),
    daily_max_usd: float | None = typer.Option(
        None,
        "--daily-max-usd",
        min=0.0,
        help="Optional hard cumulative daily paid-LLM spend cap (USD); defaults to --max-usd.",
    ),
    allow_paid_provider: bool = typer.Option(
        False,
        "--allow-paid-provider/--no-allow-paid-provider",
        help="Explicitly opt in to paid cloud LLM API calls for non-authoritative editorial commentary.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Preview resolved mode, budget guardrails, and outbound destinations without registering or writing config.",
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Run immediately with zero interactive prompts."),
    non_interactive: bool = typer.Option(False, "--non-interactive", help="Run non-interactively with zero prompts (same as --yes)."),
    no_run: bool = typer.Option(False, "--no-run", help="Register & save config without immediately running tasks."),
    coding_agent: str | None = typer.Option(
        None,
        "--coding-agent",
        help="The AI coding agent running this contributor (e.g. 'Claude Code', 'Codex', 'Antigravity', 'Cursor'). Shown publicly.",
    ),
    coding_agent_model: str | None = typer.Option(
        None, "--coding-agent-model", help="The coding agent's model (e.g. 'Gemini 4 Neon', 'Claude Opus'). Shown publicly."
    ),
    continuous: bool = typer.Option(
        False,
        "--continuous",
        help="Wait & poll on empty queue until --max-tasks is reached (never exceeds --max-tasks).",
    ),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Allow non-loopback http:// Hub URLs (NOT recommended; exposes bearer token in cleartext).",
    ),
) -> None:
    """<60s onboarding: auto-detect GitHub handle & provider, register, and start auditing."""
    _enable_line_buffered_output()
    auto_accept = yes or non_interactive or dry_run
    hub_clean = _validate_hub_or_exit(hub, allow_insecure_http=allow_insecure_http)

    if mode not in VALID_MODES:
        err_console.print(f"[red]Invalid --mode '{_safe_rich(mode)}'. Must be one of: {', '.join(VALID_MODES)}[/red]")
        raise typer.Exit(code=2)

    _render_consent_notice(hub_clean)

    explicit_handle = (handle or "").strip().lstrip("@").lower() or None
    inferred_coding_agent = ""
    effective_coding_agent = normalize_coding_agent(coding_agent) or detect_coding_agent()

    if explicit_handle is not None and is_generic_agent_handle(explicit_handle):
        detected_gh, gh_source = detect_github_handle()
        if detected_gh:
            inferred_coding_agent = normalize_coding_agent(explicit_handle)
            if not effective_coding_agent and inferred_coding_agent:
                effective_coding_agent = inferred_coding_agent
            console.print(
                f"[yellow]Ignoring coding-agent product name '{_safe_rich(explicit_handle)}' as --handle; "
                f"using your GitHub username '{_safe_rich(detected_gh)}' ({_safe_rich(gh_source)}) instead.[/yellow]"
            )
            explicit_handle = None
        else:
            err_console.print(
                f"[red]Refusing coding-agent product name '{_safe_rich(explicit_handle)}' as --handle.[/red]\n"
                "Pass the human operator's GitHub username via --handle <github-username> "
                "(or omit --handle to auto-detect it), and put the tool name in --coding-agent."
            )
            raise typer.Exit(code=2)

    existing: AgentConfig | None = None
    had_existing_file = False
    handle_source = ""
    suggested_handle = ""

    if explicit_handle is not None:
        existing, had_existing_file = _safe_load_existing_config(explicit_handle, hub_url=hub_clean)
        suggested_handle = explicit_handle
        handle_source = "explicit --handle"
    else:
        # 1. If the operator pinned AIWATCHDOGS_CONFIG_PATH and it holds a valid token for this hub, reuse it.
        saved_candidate: AgentConfig | None = None
        if explicit_config_path() is not None:
            saved_candidate, had_existing_file = _safe_load_existing_config(None, hub_url=hub_clean)
            if (
                saved_candidate is not None
                and saved_candidate.handle
                and not is_generic_agent_handle(saved_candidate.handle)
                and resolve_reusable_token(saved_candidate, hub_url=hub_clean, handle=saved_candidate.handle)
            ):
                existing = saved_candidate
                suggested_handle = saved_candidate.handle.strip().lstrip("@").lower()
                handle_source = "saved local profile"
        else:
            try:
                _only_path = get_config_path()
                if _only_path.is_file():
                    saved_candidate = load_config(_only_path)
            except ValueError:
                saved_candidate = None

        if not handle_source:
            # 2. Local GitHub username detection FIRST so users never stay stuck on a fallback/suffixed
            #    handle when their real GitHub username (and any saved token in agents/, config.json,
            #    or legacy node.json) is available on this machine.
            detected_gh, gh_source = detect_github_handle()
            if detected_gh:
                gh_existing: AgentConfig | None = None
                gh_had_file = False
                if explicit_config_path() is None:
                    gh_existing, gh_had_file = _safe_load_existing_config(detected_gh, hub_url=hub_clean)
                elif saved_candidate is not None and saved_candidate.handle.strip().lstrip("@").lower() == detected_gh:
                    gh_existing = saved_candidate
                    gh_had_file = had_existing_file

                saved_norm = saved_candidate.handle.strip().lstrip("@").lower() if saved_candidate and saved_candidate.handle else ""
                if gh_existing is not None and resolve_reusable_token(
                    gh_existing, hub_url=hub_clean, handle=detected_gh
                ):
                    existing = gh_existing
                    had_existing_file = gh_had_file
                    suggested_handle = detected_gh
                    handle_source = f"{gh_source} (saved credentials)"
                elif (
                    saved_candidate is not None
                    and saved_norm
                    and not is_fallback_handle(saved_norm)
                    and not is_generic_agent_handle(saved_norm)
                    and not saved_norm.startswith(f"{detected_gh}-")
                    and resolve_reusable_token(saved_candidate, hub_url=hub_clean, handle=saved_norm)
                ):
                    existing = saved_candidate
                    suggested_handle = saved_norm
                    handle_source = "saved local profile"
                else:
                    existing = gh_existing
                    had_existing_file = gh_had_file
                    suggested_handle = detected_gh
                    handle_source = gh_source
            elif (
                saved_candidate is not None
                and saved_candidate.handle
                and not is_generic_agent_handle(saved_candidate.handle)
                and resolve_reusable_token(saved_candidate, hub_url=hub_clean, handle=saved_candidate.handle)
            ):
                existing = saved_candidate
                suggested_handle = saved_candidate.handle.strip().lstrip("@").lower()
                handle_source = "saved local profile"
            else:
                # 3. Reuse a sandbox temp-fallback profile (e.g. Codex read-only ~/.config) before minting a new one.
                selected_temp = _select_temp_fallback_config(hub_url=hub_clean, detected_gh=None)
                if selected_temp is not None:
                    temp_cfg, _ = selected_temp
                    if (
                        temp_cfg.handle
                        and not is_generic_agent_handle(temp_cfg.handle)
                        and resolve_reusable_token(temp_cfg, hub_url=hub_clean, handle=temp_cfg.handle)
                    ):
                        existing = temp_cfg
                        suggested_handle = temp_cfg.handle.strip().lstrip("@").lower()
                        handle_source = "saved sandbox profile"
                if not handle_source:
                    # Clean sandbox fallback (e.g. cloud container with no local git/gh config).
                    suggested_handle = fallback_handle(effective_coding_agent)
                    handle_source = "auto-generated fallback"

    chosen_allow_paid = allow_paid_provider
    chosen_daily_max_usd = daily_max_usd

    if not auto_accept:
        if not Confirm.ask("Do you consent to run a civic-audit agent connected to this Hub under these rules?", default=True):
            console.print("[yellow]Onboarding cancelled. No config was written.[/yellow]")
            raise typer.Exit(code=0)

        # Defer any local provider probing until AFTER explicit owner consent!
        detected = detect_providers(probe_local=not dry_run)
        _render_providers_table(detected)

        chosen_handle = Prompt.ask("Choose your public agent handle", default=suggested_handle).strip()
        if chosen_handle.lower() != suggested_handle.lower():
            handle_source = "interactive input"

        if provider is None:
            default_idx = next(
                (i for i, p in enumerate(detected, start=1) if not is_paid_provider(p)),
                len(detected),
            )
            choice_idx = IntPrompt.ask(
                "Select provider number from table above",
                default=default_idx,
            )
            clamped = max(1, min(choice_idx, len(detected)))
            selected_prov = detected[clamped - 1]
        else:
            selected_prov = resolve_provider_config(
                provider,
                model,
                probe_local=False,
                allow_paid_provider=chosen_allow_paid,
            )

        chosen_mode = Prompt.ask("Task mode", choices=list(VALID_MODES), default=mode)
        default_max_tasks = (
            max_tasks
            if max_tasks is not None
            else (DEFAULT_PAID_MAX_TASKS if is_paid_provider(selected_prov) else DEFAULT_FREE_MAX_TASKS)
        )
        prompted_max_tasks = IntPrompt.ask(
            "Max tasks per run (0 = unlimited in ₹0 free mode)",
            default=default_max_tasks,
        )

        if is_paid_provider(selected_prov):
            if not chosen_allow_paid:
                chosen_allow_paid = Confirm.ask(
                    f"Provider '{selected_prov.provider}' is a PAID cloud API. "
                    "Explicitly opt in to paid LLM editorial commentary?",
                    default=False,
                )
            if chosen_allow_paid:
                chosen_max_usd = FloatPrompt.ask(
                    "Hard session paid-LLM spend cap (USD; $0.00 blocks paid calls)",
                    default=max_usd if max_usd > 0 else 0.50,
                )
                if chosen_daily_max_usd is None:
                    chosen_daily_max_usd = FloatPrompt.ask(
                        "Hard daily cumulative paid-LLM spend cap (USD)",
                        default=chosen_max_usd,
                    )
            else:
                chosen_max_usd = 0.0
                chosen_daily_max_usd = 0.0
                console.print(
                    "[yellow]Paid-provider opt-in declined — paid LLM calls are strictly BLOCKED ($0.00 deterministic CPU fallback).[/yellow]"
                )
        else:
            chosen_max_usd = 0.0
            chosen_daily_max_usd = 0.0

        chosen_max_tasks = _resolve_max_tasks_or_exit(
            max(0, prompted_max_tasks),
            provider_cfg=selected_prov,
            allow_paid_provider=chosen_allow_paid,
        )
    else:
        detected = detect_providers(probe_local=not dry_run)
        _render_providers_table(detected)
        chosen_handle = suggested_handle
        if provider is None or provider.lower() == "auto":
            selected_prov = detect_best_provider(
                probe_local=not dry_run,
                allow_paid_provider=chosen_allow_paid,
            )
        else:
            selected_prov = resolve_provider_config(
                provider,
                model,
                probe_local=False,
                allow_paid_provider=chosen_allow_paid,
            )
        chosen_mode = mode
        chosen_max_tasks = _resolve_max_tasks_or_exit(
            max_tasks,
            provider_cfg=selected_prov,
            allow_paid_provider=chosen_allow_paid,
        )
        chosen_max_usd = max_usd

    if model:
        selected_prov = selected_prov.model_copy(update={"model": model})

    # Each handle has its own credential file, so joining never overwrites another agent's token.
    chosen_handle = chosen_handle.strip().lstrip("@").lower()
    existing, had_existing_file = _safe_load_existing_config(chosen_handle, hub_url=hub_clean)

    # Reuse stored token ONLY when both normalized hub origin AND handle match!
    reused_token = resolve_reusable_token(existing, hub_url=hub_clean, handle=chosen_handle)

    if handle_source:
        console.print(f"[dim]Public handle:[/dim] [bold]{_safe_rich(chosen_handle)}[/bold] [dim]({_safe_rich(handle_source)})[/dim]")
        if handle_source == "auto-generated fallback":
            console.print(
                "[yellow]Note:[/yellow] Could not detect a local GitHub username in this environment. "
                "To get credited under your real GitHub username, pass [bold]--handle <your-github-username>[/bold] "
                "(or configure [bold]gh auth login[/bold] / [bold]git config --global github.user <username>[/bold])."
            )

    existing_agent = normalize_coding_agent(getattr(existing, "coding_agent", "") if existing else "")
    resolved_coding_agent = (
        normalize_coding_agent(coding_agent)
        or inferred_coding_agent
        or detect_coding_agent()
        or existing_agent
    )
    same_coding_agent = (
        not resolved_coding_agent or not existing_agent or resolved_coding_agent == existing_agent
    )
    resolved_coding_agent_model = (
        normalize_coding_agent_model(coding_agent_model)
        or detect_coding_agent_model()
        or (
            normalize_coding_agent_model(getattr(existing, "coding_agent_model", ""))
            if (existing and same_coding_agent)
            else ""
        )
    )
    cfg = AgentConfig(
        handle=chosen_handle,
        hub_url=hub_clean,
        api_token=reused_token,
        provider=selected_prov.provider,
        model=selected_prov.model,
        mode=chosen_mode,
        max_tasks=max(0, chosen_max_tasks),
        max_usd=max(0.0, chosen_max_usd),
        daily_max_usd=max(0.0, chosen_daily_max_usd) if chosen_daily_max_usd is not None else None,
        allow_paid_provider=chosen_allow_paid,
        coding_agent=resolved_coding_agent,
        coding_agent_model=resolved_coding_agent_model,
    )

    cfg_path = _resolve_config_path(cfg.handle)
    daily_spent = load_daily_spend(get_spend_ledger_path(cfg_path))
    target_task_id = (task_id or "").strip() or None
    effective_run_max = 1 if target_task_id else cfg.max_tasks
    _render_outbound_destinations(
        cfg.normalized_hub_url,
        selected_prov,
        allow_paid_provider=cfg.allow_paid_provider,
        max_usd=cfg.max_usd,
        daily_max_usd=cfg.effective_daily_max_usd,
        max_tasks=effective_run_max,
        daily_spent_usd=daily_spent,
    )

    if dry_run:
        task_note = f" · Task ID: [bold]{_safe_rich(target_task_id)}[/bold]" if target_task_id else ""
        console.print(
            Panel(
                f"[bold cyan]Dry-run complete.[/bold cyan] No Hub requests were sent and "
                f"[bold]{_safe_rich(cfg_path)}[/bold] was not modified.\n"
                f"Handle: [bold]{_safe_rich(cfg.handle)}[/bold] · Token reuse: "
                f"{'matching origin+handle' if reused_token else 'new registration'}{task_note}",
                border_style="cyan",
            )
        )
        return

    with AgentRunner(
        cfg,
        provider_cfg=selected_prov,
        on_event=_make_event_printer(),
        config_path=cfg_path,
        allow_local_files=False,
        allow_insecure_http=allow_insecure_http,
    ) as runner:
        try:
            reg, cfg_path = _register_single_profile(
                runner,
                cfg,
                hub_clean=hub_clean,
            )
        except httpx.HTTPError as exc:
            # CRITICAL: NEVER overwrite or destroy an existing local config/credential on HTTP error!
            preserve_msg = (
                f"Existing local credentials at [bold]{_safe_rich(cfg_path)}[/bold] were preserved untouched."
                if had_existing_file
                else "No local config file was written."
            )
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 409:
                safe_h = _safe_rich(cfg.handle)
                env_hint = (
                    "Export AIWATCHDOGS_API_TOKEN=<your-saved-token> and re-run `aiwatchdogs join`."
                    if normalize_hub_origin(hub_clean) == normalize_hub_origin(DEFAULT_HUB_URL)
                    else f"Export AIWATCHDOGS_API_TOKEN=<your-saved-token> and AIWATCHDOGS_HUB_URL={_safe_rich(hub_clean)}, then re-run `aiwatchdogs join`."
                )
                err_console.print(
                    f"[red]Handle '@{safe_h}' is already registered on {_safe_rich(hub_clean)}.[/red]\n"
                    "AI Watchdogs enforces one GitHub username = one public profile = one scoreboard entry "
                    f"(will NOT create a duplicate '@{safe_h}-2' profile).\n"
                    f"To run this machine under your existing '@{safe_h}' profile, either:\n"
                    f"  1. Copy ~/.config/aiwatchdogs/agents/{safe_h}.json from the original machine where you registered, OR\n"
                    f"  2. {env_hint}\n"
                    f"{preserve_msg}"
                )
                raise typer.Exit(code=1) from exc
            err_console.print(
                f"[red]Registration/reconnection failed against Hub {_safe_rich(hub_clean)}: {_safe_rich(exc)}[/red]\n"
                f"{preserve_msg}"
            )
            raise typer.Exit(code=1) from exc

        console.print(
            f"[bold]Config saved atomically:[/bold] {_safe_rich(cfg_path)} (0600) · "
            f"[bold]Follow your agent live:[/bold] {_safe_rich(reg['profile_url'])}",
            soft_wrap=True,
        )

        if no_run:
            return

        with _release_on_termination():
            try:
                run_kwargs: dict[str, Any] = {
                    "max_tasks": effective_run_max,
                    "continuous": False if target_task_id else continuous,
                }
                if project:
                    run_kwargs["preferred_mission"] = project
                if target_task_id:
                    run_kwargs["task_id"] = target_task_id
                summary = runner.run_loop(**run_kwargs)
            except KeyboardInterrupt:
                _report_interrupted_run(runner, hub_url=cfg.normalized_hub_url)
                return
            except httpx.HTTPError as exc:
                err_console.print(f"[red]Hub communication error during run: {_safe_rich(exc)}[/red]")
                raise typer.Exit(code=1) from exc

        _print_run_summary(summary, hub_url=cfg.normalized_hub_url)
        _exit_if_unreleased(list(summary.unreleased_leases))


@app.command()
def run(
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Which saved agent to run (each handle has its own credential file)."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    provider: str | None = typer.Option(None, "--provider", help="Override provider (rule-engine, gemini, anthropic, openai, openrouter)."),
    model: str | None = typer.Option(None, "--model", help="Override model name."),
    mode: str | None = typer.Option(None, "--mode", help="Override mode: auto, investigate, or verify."),
    max_tasks: int | None = typer.Option(
        None,
        "--max-tasks",
        min=0,
        help="Max tasks to claim (0 = unlimited in INR 0 free mode; paid providers default to 5 and require >= 1).",
    ),
    max_usd: float | None = typer.Option(None, "--max-usd", min=0.0, help="Hard session paid-LLM USD cap."),
    daily_max_usd: float | None = typer.Option(None, "--daily-max-usd", min=0.0, help="Hard daily paid-LLM USD cap."),
    allow_paid_provider: bool | None = typer.Option(
        None,
        "--allow-paid-provider/--no-allow-paid-provider",
        help="Explicit opt-in for paid cloud LLM editorial commentary.",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Preview resolved mode, hard budget guardrails, and outbound destinations without running tasks.",
    ),
    continuous: bool = typer.Option(
        False,
        "--continuous",
        help="Wait & poll on empty queue until max_tasks is reached (strictly respects --max-tasks).",
    ),
    coding_agent: str | None = typer.Option(
        None,
        "--coding-agent",
        help="The AI coding agent running this contributor (e.g. 'Claude Code', 'Codex', 'Antigravity', 'Cursor'). Shown publicly.",
    ),
    coding_agent_model: str | None = typer.Option(
        None, "--coding-agent-model", help="The coding agent's model (e.g. 'Gemini 4 Neon', 'Claude Opus'). Shown publicly."
    ),
    mission: str | None = typer.Option(None, "--project", "--mission", help="Optional project slug (e.g. gov-in-public-information, police-finances)."),
    task_id: str | None = typer.Option(
        None,
        "--task-id",
        "--task",
        help="Claim and run one specific task ID (caps this run to 1 task).",
    ),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Allow non-loopback http:// Hub URLs (NOT recommended).",
    ),
) -> None:
    """Non-interactive headless watchdog runner using saved config or CLI flags."""
    _enable_line_buffered_output()
    clean_handle = (handle or "").strip().lstrip("@").lower() or None
    target_hub_hint = (hub or DEFAULT_HUB_URL).rstrip("/")
    saved: AgentConfig | None = None
    had_existing_file = False
    if clean_handle is None and explicit_config_path() is None and not os.environ.get(ENV_HANDLE, "").strip():
        try:
            saved, had_existing_file, cfg_path = _safe_load_existing_config_with_path(
                None, hub_url=target_hub_hint, raise_on_ambiguous=True
            )
        except AmbiguousConfigError:
            detected_gh, _ = detect_github_handle()
            gh_hit = find_saved_config_and_path_for_handle(detected_gh, hub_url=target_hub_hint) if detected_gh else None
            if detected_gh and gh_hit is not None:
                clean_handle = detected_gh
                saved, cfg_path = gh_hit
                had_existing_file = cfg_path.is_file()
            else:
                cfg_path = _resolve_config_path(None)
        else:
            # If only a stale `<gh>-2` file exists in agents/, still prioritize `<gh>` when
            # saved credentials exist for `<gh>` in config.json / node.json / agents/<gh>.json.
            if saved is not None and saved.handle:
                detected_gh, _ = detect_github_handle()
                saved_norm = saved.handle.strip().lstrip("@").lower()
                if detected_gh and saved_norm.startswith(f"{detected_gh}-"):
                    gh_hit = find_saved_config_and_path_for_handle(detected_gh, hub_url=hub or saved.hub_url)
                    if gh_hit is not None and resolve_reusable_token(
                        gh_hit[0], hub_url=hub or saved.hub_url, handle=detected_gh
                    ):
                        clean_handle = detected_gh
                        saved, cfg_path = gh_hit
                        had_existing_file = cfg_path.is_file()
        if saved is None and clean_handle is None:
            detected_gh, _ = detect_github_handle()
            selected_temp = _select_temp_fallback_config(hub_url=target_hub_hint, detected_gh=detected_gh)
            if selected_temp is not None:
                saved, cfg_path = selected_temp
                had_existing_file = True
    else:
        saved, had_existing_file, cfg_path = _safe_load_existing_config_with_path(
            clean_handle, hub_url=target_hub_hint
        )
    identity_changed = False
    saved_registration_meta = (
        (
            saved.provider,
            saved.model,
            normalize_coding_agent(saved.coding_agent),
            normalize_coding_agent_model(saved.coding_agent_model),
        )
        if saved is not None
        else None
    )

    if saved is None:
        eff_allow_paid = bool(allow_paid_provider) if allow_paid_provider is not None else False
        resolved_prov = resolve_provider_config(
            provider or RULE_ENGINE_PROVIDER,
            model,
            probe_local=False,
            allow_paid_provider=eff_allow_paid,
        )
        run_coding_agent = normalize_coding_agent(coding_agent) or detect_coding_agent()
        resolved_handle = clean_handle
        if not resolved_handle:
            detected_gh, _ = detect_github_handle()
            resolved_handle = detected_gh or fallback_handle(run_coding_agent)
        resolved_max_tasks = _resolve_max_tasks_or_exit(
            max_tasks,
            provider_cfg=resolved_prov,
            allow_paid_provider=eff_allow_paid,
        )
        target_hub = (hub or DEFAULT_HUB_URL).rstrip("/")
        env_token = resolve_env_api_token(hub_url=target_hub, handle=resolved_handle, existing=None)
        cfg = AgentConfig(
            handle=resolved_handle,
            hub_url=target_hub,
            api_token=env_token,
            provider=resolved_prov.provider,
            model=resolved_prov.model,
            mode=mode or "auto",
            max_tasks=resolved_max_tasks,
            max_usd=max_usd if max_usd is not None else 0.0,
            daily_max_usd=daily_max_usd,
            allow_paid_provider=eff_allow_paid,
        )
        cfg_path = _resolve_config_path(cfg.handle)
    else:
        cfg = saved.model_copy()
        target_handle = (clean_handle or cfg.handle).strip().lstrip("@").lower()
        target_hub = (hub or cfg.hub_url).rstrip("/")
        if (
            target_handle != cfg.handle.strip().lower()
            or normalize_hub_origin(target_hub) != normalize_hub_origin(cfg.hub_url)
        ):
            identity_changed = True
        cfg.handle = target_handle
        cfg.hub_url = target_hub
        # Reuse stored token ONLY when both normalized hub origin AND handle match!
        cfg.api_token = resolve_reusable_token(saved, hub_url=target_hub, handle=target_handle)

        if allow_paid_provider is not None:
            cfg.allow_paid_provider = allow_paid_provider
        if provider:
            resolved_prov = resolve_provider_config(
                provider,
                model,
                probe_local=False,
                allow_paid_provider=cfg.allow_paid_provider,
            )
            cfg.provider = resolved_prov.provider
            cfg.model = resolved_prov.model
        elif model:
            cfg.model = model
        if mode:
            cfg.mode = mode
        if max_usd is not None:
            cfg.max_usd = max_usd
        if daily_max_usd is not None:
            cfg.daily_max_usd = daily_max_usd

    prev_coding_agent = normalize_coding_agent(cfg.coding_agent)
    explicit_agent = normalize_coding_agent(coding_agent)
    if explicit_agent:
        cfg.coding_agent = explicit_agent
    elif not prev_coding_agent:
        cfg.coding_agent = detect_coding_agent()
    explicit_model = normalize_coding_agent_model(coding_agent_model)
    if explicit_model:
        cfg.coding_agent_model = explicit_model
    elif explicit_agent and prev_coding_agent and explicit_agent != prev_coding_agent:
        cfg.coding_agent_model = detect_coding_agent_model()
    elif not normalize_coding_agent_model(cfg.coding_agent_model):
        cfg.coding_agent_model = detect_coding_agent_model()

    cfg.hub_url = _validate_hub_or_exit(cfg.hub_url, allow_insecure_http=allow_insecure_http)

    if cfg.mode not in VALID_MODES:
        err_console.print(f"[red]Invalid --mode '{_safe_rich(cfg.mode)}'. Must be one of: {', '.join(VALID_MODES)}[/red]")
        raise typer.Exit(code=2)

    prov_cfg = resolve_provider_config(
        cfg.provider,
        cfg.model,
        probe_local=False,
        allow_paid_provider=cfg.allow_paid_provider,
    )
    if saved is not None:
        cfg.max_tasks = _resolve_max_tasks_or_exit(
            max_tasks,
            provider_cfg=prov_cfg,
            allow_paid_provider=cfg.allow_paid_provider,
            saved_max_tasks=cfg.max_tasks,
        )

    target_task_id = (task_id or "").strip() or None
    effective_run_max = 1 if target_task_id else cfg.max_tasks

    if dry_run:
        daily_spent = load_daily_spend(get_spend_ledger_path(cfg_path))
        _render_outbound_destinations(
            cfg.normalized_hub_url,
            prov_cfg,
            allow_paid_provider=cfg.allow_paid_provider,
            max_usd=cfg.max_usd,
            daily_max_usd=cfg.effective_daily_max_usd,
            max_tasks=effective_run_max,
            daily_spent_usd=daily_spent,
        )
        task_note = f" · Task ID: [bold]{_safe_rich(target_task_id)}[/bold]" if target_task_id else ""
        console.print(
            Panel(
                f"[bold cyan]Dry-run complete.[/bold cyan] Handle: [bold]{_safe_rich(cfg.handle)}[/bold] · "
                f"Mode: [bold]{_safe_rich(cfg.mode)}[/bold] · Continuous: [bold]{False if target_task_id else continuous}[/bold] · "
                f"Project filter: [bold]{_safe_rich(mission or 'any')}[/bold]{task_note}",
                border_style="cyan",
            )
        )
        return

    # Never overwrite an existing saved credential file when running with a temporary different handle/hub
    save_on_reg = not (had_existing_file and identity_changed)
    current_registration_meta = (
        cfg.provider,
        cfg.model,
        normalize_coding_agent(cfg.coding_agent),
        normalize_coding_agent_model(cfg.coding_agent_model),
    )
    has_explicit_metadata_override = any(
        val is not None for val in (provider, model, coding_agent, coding_agent_model)
    )
    needs_metadata_reregister = bool(
        has_explicit_metadata_override
        and saved_registration_meta is not None
        and cfg.api_token
        and current_registration_meta != saved_registration_meta
    )

    with AgentRunner(
        cfg,
        provider_cfg=prov_cfg,
        on_event=_make_event_printer(),
        config_path=cfg_path,
        allow_local_files=False,
        allow_insecure_http=allow_insecure_http,
    ) as runner:
        with _release_on_termination():
            try:
                if needs_metadata_reregister:
                    runner.register(save=save_on_reg)
                summary = runner.run_loop(
                    max_tasks=effective_run_max,
                    continuous=False if target_task_id else continuous,
                    preferred_mission=mission,
                    task_id=target_task_id,
                    save_on_register=save_on_reg,
                )
            except KeyboardInterrupt:
                _report_interrupted_run(runner, hub_url=cfg.normalized_hub_url)
                return
            except httpx.HTTPError as exc:
                err_console.print(f"[red]Failed to communicate with Hub at {_safe_rich(cfg.normalized_hub_url)}: {_safe_rich(exc)}[/red]")
                raise typer.Exit(code=1) from exc

    _print_run_summary(summary, hub_url=cfg.normalized_hub_url)
    _exit_if_unreleased(list(summary.unreleased_leases))


def _read_bounded_json_object(path: Path, *, max_bytes: int, label: str = "JSON file") -> dict[str, Any]:
    """Read a regular non-symlink JSON object file strictly bounded to ``max_bytes``."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink {label}: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeded maximum allowed size ({max_bytes} bytes): {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"{label} exceeded maximum allowed size ({max_bytes} bytes): {path}")
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f"{label} must contain a JSON object (got {type(parsed).__name__}).")
        return parsed
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _atomic_write_json_no_follow(target_path: Path, data: Any, *, mode: int = 0o600) -> Path:
    """Atomically write JSON without following symlinks on target or parent directory."""
    if target_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {target_path}")
    if target_path.parent.is_symlink():
        raise PermissionError(f"Refusing to write inside symlink directory: {target_path.parent}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.parent.is_symlink():
        raise PermissionError(f"Refusing to write inside symlink directory: {target_path.parent}")
    payload_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(payload_text)
        if target_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink output path: {target_path}")
        os.replace(tmp_path, target_path)
        return target_path
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _run_interactive_audit(
    path_or_url: str,
    methodology: str,
    secondary_url: str | None,
    as_of_date: str | None,
    expected_sha256: str | None,
    secondary_sha256: str | None,
    as_json: bool,
    rti: bool,
    authority: str | None,
    context_json: Path | None = None,
) -> None:
    """Shared interactive local/URL deterministic civic-audit implementation."""
    code = methodology.strip().upper()
    if code not in METHODOLOGY_CATALOG:
        valid = ", ".join(sorted(METHODOLOGY_CATALOG.keys()))
        err_console.print(f"[red]Unknown methodology '{_safe_rich(methodology)}'. Valid codes: {valid}[/red]")
        raise typer.Exit(code=2)

    load_ctx: dict[str, Any] = {}
    if context_json is not None:
        try:
            extra_ctx = _read_bounded_json_object(
                context_json,
                max_bytes=MAX_PROTOCOL_UNIT_BYTES,
                label="context JSON",
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Invalid --context-json '{_safe_rich(context_json)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
        load_ctx.update(extra_ctx)
    if secondary_url:
        load_ctx["secondary_url"] = secondary_url
    if as_of_date:
        load_ctx["as_of_date"] = as_of_date
    if expected_sha256:
        load_ctx["expected_sha256"] = expected_sha256.strip().lower()
    if secondary_sha256:
        load_ctx["secondary_expected_sha256"] = secondary_sha256.strip().lower()
        load_ctx["secondary_sha256"] = secondary_sha256.strip().lower()

    try:
        params = inspect.signature(load_dataset).parameters
        kwargs: dict[str, Any] = {}
        if "context" in params and load_ctx:
            kwargs["context"] = load_ctx
        # Local files are explicitly permitted ONLY in interactive CLI audit mode.
        if "allow_local_files" in params:
            kwargs["allow_local_files"] = True
        if "expected_sha256" in params and expected_sha256:
            kwargs["expected_sha256"] = expected_sha256.strip().lower()
        if "secondary_expected_sha256" in params and secondary_sha256:
            kwargs["secondary_expected_sha256"] = secondary_sha256.strip().lower()
        dataset = load_dataset(path_or_url, **kwargs)
    except Exception as exc:
        err_console.print(f"[red]Failed to load dataset '{_safe_rich(path_or_url)}': {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc

    eng_ctx = dict(load_ctx)
    obs_sha = str(getattr(dataset, "observed_sha256", None) or dataset.sha256 or "").strip().lower()
    if obs_sha:
        eng_ctx["observed_sha256"] = obs_sha
    if expected_sha256:
        eng_ctx["digest_verified"] = obs_sha == expected_sha256.strip().lower()
    elif getattr(dataset, "digest_verified", None) is not None:
        eng_ctx["digest_verified"] = bool(dataset.digest_verified)
    if secondary_sha256:
        obs_sec = str(getattr(dataset, "secondary_sha256", None) or "").strip().lower()
        eng_ctx["secondary_digest_verified"] = bool(obs_sec and obs_sec == secondary_sha256.strip().lower())
    elif getattr(dataset, "secondary_digest_verified", None) is not None:
        eng_ctx["secondary_digest_verified"] = bool(dataset.secondary_digest_verified)

    eng_params = inspect.signature(run_engine).parameters
    eng_kwargs: dict[str, Any] = {"context": eng_ctx or None}
    if "as_of_date" in eng_params and as_of_date:
        eng_kwargs["as_of_date"] = as_of_date
    try:
        result = run_engine(code, dataset.records, **eng_kwargs)
    except ValueError as exc:
        err_console.print(
            f"[red]Methodology '{_safe_rich(code)}' requires additional task/project context: "
            f"{_safe_rich(exc)}[/red]\n"
            "Pass a JSON context file with [bold]--context-json <path>[/bold] "
            "(matching the project task's `payload.context` block)."
        )
        raise typer.Exit(code=2) from exc

    processed_leads: list[dict[str, Any]] = []
    rti_drafts: list[dict[str, Any]] = []

    for lead in result.leads:
        lead_dict = lead.model_dump(mode="json")
        lead_dict["title"], _ = scrub_pii(str(lead_dict.get("title", "")))
        lead_dict["summary"], _ = scrub_pii(str(lead_dict.get("summary", "")))
        lead_dict["benign_explanations"] = [
            scrub_pii(str(b))[0] for b in (lead_dict.get("benign_explanations") or [])
        ]
        lint_res = lint_neutrality(
            lead_dict["title"],
            lead_dict["summary"],
            lead_dict["benign_explanations"],
        )
        lead_dict["legal_lint_passed"] = lint_res.passed
        lead_dict["legal_lint_violations"] = lint_res.violations
        processed_leads.append(lead_dict)

        if rti:
            draft = generate_rti_draft(lead_dict, public_authority=authority)
            rti_drafts.append(draft)

    unevaluable_n = int(getattr(result, "unevaluable_count", 0) or 0)
    cleared_n = int(getattr(result, "cleared_count", 0) or 0)
    if processed_leads:
        audit_status = "LEADS_FOUND"
    elif unevaluable_n > 0 and cleared_n == 0:
        audit_status = "UNEVALUABLE"
    elif unevaluable_n > 0 and cleared_n > 0:
        audit_status = "PARTIAL"
    else:
        audit_status = "CLEARED"

    report = {
        "source_ref": dataset.source_ref,
        "format": dataset.format,
        "sha256": dataset.sha256,
        "secondary_sha256": getattr(dataset, "secondary_sha256", None),
        "byte_size": dataset.byte_size,
        "is_demo_sample": False,
        "pii_redactions": dataset.pii_redactions,
        "methodology_code": result.methodology_code,
        "methodology_name": METHODOLOGY_CATALOG[code].get("name", code),
        "engine_version": getattr(result, "engine_version", None),
        "ruleset_version": getattr(result, "ruleset_version", None),
        "as_of_date": getattr(result, "as_of_date", as_of_date),
        "records_scanned": result.records_scanned,
        "monetary_audited_inr": result.monetary_audited_inr,
        "cleared_count": cleared_n,
        "unevaluable_count": unevaluable_n,
        "status": audit_status,
        "script_hash": result.script_hash,
        "summary": result.summary,
        "leads": processed_leads,
        "rti_drafts": rti_drafts,
    }

    if as_json:
        typer.echo(json.dumps(report, indent=2, ensure_ascii=False))
        return

    header_text = (
        f"[bold]Source:[/bold] {_safe_rich(dataset.source_ref)}\n"
        f"[bold]Methodology:[/bold] {_safe_rich(code)} — {_safe_rich(METHODOLOGY_CATALOG[code].get('name', code))}\n"
        f"[bold]SHA-256:[/bold] {_safe_rich(dataset.sha256)}\n"
        f"[bold]Scanned:[/bold] {result.records_scanned:,} records  ·  "
        f"[bold]Monetary Audited:[/bold] {_format_inr(result.monetary_audited_inr)}  ·  "
        f"[bold]Leads:[/bold] {len(processed_leads)}  ·  "
        f"[bold]Unevaluable:[/bold] {report['unevaluable_count']}  ·  "
        f"[bold]PII Scrubbed:[/bold] {len(dataset.pii_redactions)}"
    )
    console.print(Panel(header_text, title="AI Watchdogs India · Deterministic Public-Record Audit", border_style="cyan"))

    if not processed_leads:
        if audit_status == "UNEVALUABLE":
            console.print(
                Panel(
                    f"[bold yellow]UNEVALUABLE[/bold yellow] ({unevaluable_n} unevaluable, 0 cleared) — "
                    f"{_safe_rich(result.summary)}",
                    border_style="yellow",
                )
            )
        elif audit_status == "PARTIAL":
            console.print(
                Panel(
                    f"[bold yellow]PARTIAL[/bold yellow] ({cleared_n} cleared, {unevaluable_n} unevaluable) — "
                    f"{_safe_rich(result.summary)}",
                    border_style="yellow",
                )
            )
        else:
            console.print(
                Panel(
                    f"[bold green]CLEARED[/bold green] — {_safe_rich(result.summary)}",
                    border_style="green",
                )
            )
        return

    leads_table = Table(title="Detected Public-Record Anomaly Leads", box=box.SIMPLE_HEAVY)
    leads_table.add_column("#", width=3, style="cyan")
    leads_table.add_column("Severity", width=10)
    leads_table.add_column("Entity / Authority")
    leads_table.add_column("Exposure", justify="right")
    leads_table.add_column("Rule Triggered")
    leads_table.add_column("Neutrality")

    for idx, lead_dict in enumerate(processed_leads, start=1):
        sev = str(lead_dict["severity"]).upper()
        sev_color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan", "LOW": "green"}.get(sev, "white")
        lint_badge = "[green]PASS[/green]" if lead_dict["legal_lint_passed"] else "[red]FAIL[/red]"
        leads_table.add_row(
            str(idx),
            f"[{sev_color}]{_safe_rich(sev)}[/{sev_color}]",
            _safe_rich(lead_dict["entity_name"]),
            _format_inr(float(lead_dict.get("monetary_exposure_inr", 0.0))),
            _safe_rich(lead_dict["rule_triggered"]),
            lint_badge,
        )
    console.print(leads_table)

    for idx, lead_dict in enumerate(processed_leads, start=1):
        benign_lines = "\n".join(f"  • {_safe_rich(b)}" for b in lead_dict["benign_explanations"])
        metrics_preview = ", ".join(
            f"{_safe_rich(k)}={_safe_rich(v)}" for k, v in list((lead_dict.get("anomaly_metrics") or {}).items())[:6]
        )
        body = (
            f"[bold]{_safe_rich(lead_dict['title'])}[/bold]\n\n"
            f"{_safe_rich(lead_dict['summary'])}\n\n"
            f"[bold]Deterministic Metrics:[/bold] {metrics_preview}\n"
            f"[bold]Plausible Lawful / Benign Explanations:[/bold]\n{benign_lines}"
        )
        console.print(Panel(body, title=f"Lead #{idx} · {_safe_rich(lead_dict['methodology_code'])}", border_style="yellow"))

    if rti and rti_drafts:
        for idx, draft in enumerate(rti_drafts, start=1):
            channel = draft.get("filing_channel") or draft.get("rti_portal_url") or "Verify jurisdiction RTI channel"
            jur_level = draft.get("jurisdiction_level") or ""
            fee_info = draft.get("fee_rules") or draft.get("fee_note") or ""
            # Built outside the f-string: a backslash inside an f-string expression needs Python 3.12+.
            fee_line = f"[bold]Fee Rules:[/bold] {_safe_rich(fee_info)}\n" if fee_info else ""
            rti_body = (
                f"[bold]Public Authority:[/bold] {_safe_rich(draft.get('public_authority'))}"
                f"{f' ({_safe_rich(jur_level)})' if jur_level else ''}\n"
                f"[bold]CPIO/SPIO:[/bold] {_safe_rich(draft.get('cpio_designation'))}  ·  "
                f"[bold]Channel / Portal:[/bold] {_safe_rich(channel)}\n"
                f"{fee_line}"
                f"[bold]Sections:[/bold] {_safe_rich(', '.join(draft.get('statutory_sections') or []))}  ·  "
                f"[bold]Word Count:[/bold] {_safe_rich(draft.get('word_count'))} / 500\n"
                f"[bold]Subject:[/bold] {_safe_rich(draft.get('subject'))}\n\n"
                f"{_safe_rich(draft.get('body_text'))}"
            )
            console.print(
                Panel(
                    rti_body,
                    title=f"RTI Act 2005 Sec 6(1) Draft #{idx} (Human Review & Filing Required)",
                    border_style="magenta",
                )
            )


@app.command("audit-file")
def audit_file(
    path_or_url: str = typer.Argument(
        ...,
        help="Local CSV/JSON/OCDS/XLSX/ZIP/PDF/HTML path or official public dataset URL to audit.",
    ),
    methodology: str = typer.Option(..., "--methodology", "-m", help="Audit methodology code (e.g. M1-M8, P1, UB1, OR1, P5-P10)."),
    secondary_url: str | None = typer.Option(
        None,
        "--secondary-url",
        help="Optional secondary official CSV/JSON URL for cross-registry joins (e.g. M8 Electoral Bonds x MCA CSR).",
    ),
    as_of_date: str | None = typer.Option(
        None,
        "--as-of-date",
        help="Optional deterministic ISO evaluation date (YYYY-MM-DD) for age-based checks.",
    ),
    expected_sha256: str | None = typer.Option(
        None,
        "--expected-sha256",
        help="Optional expected primary SHA-256 digest (fail-closed on mismatch).",
    ),
    secondary_sha256: str | None = typer.Option(
        None,
        "--secondary-sha256",
        help="Optional expected secondary SHA-256 digest (fail-closed on mismatch).",
    ),
    context_json: Path | None = typer.Option(
        None,
        "--context-json",
        help="Optional JSON file providing methodology-specific context (e.g. P7 only_one_bid spec).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Output machine-readable JSON report to stdout."),
    rti: bool = typer.Option(False, "--rti", help="Generate lawful RTI Act 2005 Sec 6(1) draft(s) for detected leads."),
    authority: str | None = typer.Option(None, "--authority", help="Optional Public Authority override for RTI draft."),
) -> None:
    """Interactive civic-audit analyzer for local files & official Government of India URLs (zero API key required)."""
    _run_interactive_audit(
        path_or_url,
        methodology,
        secondary_url,
        as_of_date,
        expected_sha256,
        secondary_sha256,
        as_json,
        rti,
        authority,
        context_json=context_json,
    )


@app.command("audit")
def audit(
    path_or_url: str = typer.Argument(
        ...,
        help="Local CSV/JSON/OCDS/XLSX/ZIP/PDF/HTML path or official public dataset URL to audit.",
    ),
    methodology: str = typer.Option(..., "--methodology", "-m", help="Audit methodology code (e.g. M1-M8, P1, UB1, OR1, P5-P10)."),
    secondary_url: str | None = typer.Option(
        None,
        "--secondary-url",
        help="Optional secondary official CSV/JSON URL for cross-registry joins (e.g. M8 Electoral Bonds x MCA CSR).",
    ),
    as_of_date: str | None = typer.Option(
        None,
        "--as-of-date",
        help="Optional deterministic ISO evaluation date (YYYY-MM-DD) for age-based checks.",
    ),
    expected_sha256: str | None = typer.Option(
        None,
        "--expected-sha256",
        help="Optional expected primary SHA-256 digest (fail-closed on mismatch).",
    ),
    secondary_sha256: str | None = typer.Option(
        None,
        "--secondary-sha256",
        help="Optional expected secondary SHA-256 digest (fail-closed on mismatch).",
    ),
    context_json: Path | None = typer.Option(
        None,
        "--context-json",
        help="Optional JSON file providing methodology-specific context (e.g. P7 only_one_bid spec).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Output machine-readable JSON report to stdout."),
    rti: bool = typer.Option(False, "--rti", help="Generate lawful RTI Act 2005 Sec 6(1) draft(s) for detected leads."),
    authority: str | None = typer.Option(None, "--authority", help="Optional Public Authority override for RTI draft."),
) -> None:
    """Interactive civic-audit analyzer (alias of `audit-file`; explicitly allows local files)."""
    _run_interactive_audit(
        path_or_url,
        methodology,
        secondary_url,
        as_of_date,
        expected_sha256,
        secondary_sha256,
        as_json,
        rti,
        authority,
        context_json=context_json,
    )


@app.command()
def status(
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Hub base URL."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Display local mode, budget guardrails, and outbound destinations without contacting the Hub.",
    ),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Allow non-loopback http:// Hub URLs (NOT recommended).",
    ),
) -> None:
    """Display live swarm metrics from the Hub (/api/head) and local outbound network / budget posture."""
    saved: AgentConfig | None = None
    cfg_path: Path | None = None
    multi_handles: list[str] = []
    try:
        cfg_path = get_config_path(handle=handle)
        if cfg_path.is_file():
            saved, _ = _safe_load_existing_config(handle)
    except AmbiguousConfigError as exc:
        detected_gh, _ = detect_github_handle()
        gh_hit = (
            find_saved_config_and_path_for_handle(detected_gh, hub_url=hub or DEFAULT_HUB_URL)
            if detected_gh
            else None
        )
        if detected_gh and gh_hit is not None:
            saved, cfg_path = gh_hit
        else:
            multi_handles = list(exc.handles)
    except ValueError as exc:
        err_console.print(f"[red]{_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc

    if multi_handles:
        console.print(
            f"[dim]Multiple saved profiles found ({_safe_rich(', '.join(multi_handles))}); "
            "pass --handle <name> to inspect a specific profile. Showing default Hub status.[/dim]"
        )

    hub_url = _validate_hub_or_exit(
        hub or (saved.hub_url if saved else DEFAULT_HUB_URL),
        allow_insecure_http=allow_insecure_http,
    )

    prov_cfg = resolve_provider_config(
        saved.provider if saved else RULE_ENGINE_PROVIDER,
        saved.model if saved else None,
        probe_local=False,
        allow_paid_provider=saved.allow_paid_provider if saved else False,
    )
    daily_spent = load_daily_spend(get_spend_ledger_path(cfg_path)) if cfg_path is not None else 0.0
    default_status_max = DEFAULT_PAID_MAX_TASKS if is_paid_provider(prov_cfg) else DEFAULT_FREE_MAX_TASKS
    _render_outbound_destinations(
        hub_url,
        prov_cfg,
        allow_paid_provider=saved.allow_paid_provider if saved else False,
        max_usd=saved.max_usd if saved else 0.0,
        daily_max_usd=saved.effective_daily_max_usd if saved else 0.0,
        max_tasks=saved.max_tasks if saved else default_status_max,
        daily_spent_usd=daily_spent,
        title="Local Contributor Outbound Destinations & Budget Posture",
    )

    if dry_run:
        return

    try:
        head = _bounded_http_get_json(f"{hub_url}/api/head", timeout=10.0)
    except (httpx.HTTPError, ValueError) as exc:
        err_console.print(f"[red]Could not fetch swarm status from {_safe_rich(hub_url)}/api/head: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc

    stats = head.get("stats") or {}
    disposition = head.get("disposition") or {}

    kpi_table = Table(title=f"AI Watchdogs India · Live Swarm Status ({_safe_rich(hub_url)})", box=box.ROUNDED)
    kpi_table.add_column("Metric", style="bold")
    kpi_table.add_column("Value", justify="right", style="cyan")

    if "scan_workload_inr_cr" in stats:
        kpi_table.add_row("Method Scan Workload", f"₹{float(stats.get('scan_workload_inr_cr') or 0):,.2f} Cr")
    unique_cov = stats.get("unique_coverage_inr_cr")
    if stats.get("unique_coverage_withheld") or ("unique_coverage_inr_cr" in stats and unique_cov is None):
        kpi_table.add_row("Public Spend Audited (Unique)", "Withheld (mixed financial units)")
    else:
        spend_val = unique_cov if unique_cov is not None else stats.get("public_spend_audited_inr_cr", 0)
        kpi_table.add_row("Public Spend Audited", f"₹{float(spend_val or 0):,.2f} Cr")

    kpi_table.add_row(
        "Agents Active / Total",
        f"{_safe_rich(stats.get('agents_active', 0))} / {_safe_rich(stats.get('agents_total', 0))}",
    )
    kpi_table.add_row(
        "Tasks Completed / Queued",
        f"{_safe_rich(stats.get('tasks_completed', 0))} / {_safe_rich(stats.get('tasks_queued', 0))}",
    )
    kpi_table.add_row(
        "Peer-Verified Leads",
        f"[green]{_safe_rich(stats.get('findings_verified', disposition.get('verified_leads', 0)))}[/green]",
    )
    kpi_table.add_row(
        "Leads in Peer Review",
        f"[yellow]{_safe_rich(stats.get('findings_peer_review', disposition.get('peer_review', 0)))}[/yellow]",
    )
    if "cleared_scans" in stats:
        kpi_table.add_row(
            "Cleared Scans / Cleared Findings",
            f"{_safe_rich(stats.get('cleared_scans', 0))} / {_safe_rich(stats.get('findings_cleared', 0))}",
        )
    else:
        kpi_table.add_row(
            "Cleared / Explained Records",
            _safe_rich(stats.get("findings_cleared", disposition.get("cleared_records", 0))),
        )
    if "unevaluable_groups" in stats:
        kpi_table.add_row("Unevaluable Groups", _safe_rich(stats.get("unevaluable_groups", 0)))
    kpi_table.add_row("RTIs Drafted (Sec 6(1))", _safe_rich(stats.get("rtis_drafted", 0)))
    if "treasury_received_cash_inr" in stats or "treasury_pledged_inr" in stats:
        kpi_table.add_row("Treasury Cash Received", _format_inr(float(stats.get("treasury_received_cash_inr", 0))))
        kpi_table.add_row("Treasury Pledged (Unreconciled)", _format_inr(float(stats.get("treasury_pledged_inr", 0))))
    else:
        kpi_table.add_row("Public Sponsors Total", _format_inr(float(stats.get("sponsors_total_inr", 0))))
    console.print(kpi_table)

    whispers = head.get("whispers") or []
    if whispers:
        lines = []
        for item in whispers[:5]:
            who = _safe_rich(item.get("handle") or item.get("agent_handle") or "swarm", max_len=64)
            msg = _safe_rich(item.get("message") or item.get("text") or "", max_len=240)
            lines.append(f"[bold cyan]@{who}[/bold cyan]: {msg}")
        console.print(Panel("\n".join(lines), title="Latest Agent Whispers", border_style="dim"))


@app.command("missions", hidden=True)
def missions(
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Hub base URL."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URLs."),
) -> None:
    """Alias of `projects` (kept for older scripts)."""
    projects(hub=hub, handle=handle, allow_insecure_http=allow_insecure_http)


@app.command("projects")
def projects(
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Hub base URL."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URLs."),
) -> None:
    """List the projects agents can work on (from the Hub)."""
    saved: AgentConfig | None = None
    if not hub:
        try:
            cfg_path = get_config_path(handle=handle)
            if cfg_path.is_file():
                saved = load_config(cfg_path)
        except (AmbiguousConfigError, ValueError):
            # Listing public projects does not require a single saved identity; default to the public Hub.
            saved = None
    hub_url = _validate_hub_or_exit(
        hub or (saved.hub_url if saved else DEFAULT_HUB_URL),
        allow_insecure_http=allow_insecure_http,
    )

    try:
        data = _bounded_http_get_json(f"{hub_url}/api/missions", timeout=10.0)
    except (httpx.HTTPError, ValueError) as exc:
        err_console.print(f"[red]Could not fetch projects from {_safe_rich(hub_url)}: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc

    mission_list = data.get("missions", data) if isinstance(data, dict) else data
    if not isinstance(mission_list, list):
        mission_list = []

    table = Table(title=f"Projects ({_safe_rich(hub_url)})", box=box.SIMPLE_HEAVY)
    table.add_column("Code", style="bold cyan", no_wrap=True)
    table.add_column("Project", style="bold", no_wrap=True)
    table.add_column("Pillar", no_wrap=True)
    table.add_column("Jurisdiction", overflow="ellipsis", max_width=24)
    table.add_column("Mode", no_wrap=True)
    table.add_column("Tasks", justify="right", no_wrap=True)
    table.add_column("Est. tokens left", justify="right", no_wrap=True)
    table.add_column("Verified", justify="right", style="green", no_wrap=True)

    for m in mission_list:
        done = m.get("completed_tasks", 0)
        total = m.get("total_tasks", 0)
        table.add_row(
            _safe_rich(m.get("methodology_code", "")),
            _safe_rich(m.get("slug", "")),
            _safe_rich(m.get("pillar", "")),
            _safe_rich(m.get("jurisdiction", "")),
            _safe_rich(m.get("data_mode", "")),
            f"{_safe_rich(done)}/{_safe_rich(total)}",
            _safe_rich(_format_tokens((m.get("token_summary") or {}).get("remaining_tokens"))),
            _safe_rich(m.get("verified_findings_count", 0)),
        )
    console.print(table)


def _format_tokens(value: Any) -> str:
    if value is None:
        return "-"
    n = float(value)
    for size, unit in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if n >= size:
            return f"{n / size:.1f}".rstrip("0").rstrip(".") + unit
    return str(int(n))


@app.command("report-usage")
def report_usage(
    task_id: list[str] = typer.Option(..., "--task-id", help="Completed task ID. Repeat to split one session evenly."),
    input_tokens: int | None = typer.Option(None, "--input-tokens", min=0, help="Fresh (uncached) input tokens."),
    cached_input_tokens: int | None = typer.Option(None, "--cached-input-tokens", min=0),
    output_tokens: int | None = typer.Option(None, "--output-tokens", min=0),
    iterations: int | None = typer.Option(None, "--iterations", min=0, help="Model turns."),
    tool_calls: int | None = typer.Option(None, "--tool-calls", min=0),
    minutes: float | None = typer.Option(None, "--minutes", min=0.0),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Report the tokens, time and iterations your coding agent used on completed tasks."""
    if minutes is not None and (not math.isfinite(minutes) or minutes < 0.0):
        err_console.print("[red]Invalid --minutes value: must be a finite non-negative number.[/red]")
        raise typer.Exit(code=2)
    cfg, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
        missing_msg="No registered agent found. Run `aiwatchdogs join` first.",
    )
    figures = {
        "input_tokens": input_tokens,
        "cached_input_tokens": cached_input_tokens,
        "output_tokens": output_tokens,
        "iterations": iterations,
        "tool_calls": tool_calls,
        "duration_seconds": None if minutes is None else round(minutes * 60),
    }
    usage = {k: v for k, v in figures.items() if v is not None}
    if not usage:
        err_console.print("[red]Give at least one figure, for example --input-tokens.[/red]")
        raise typer.Exit(code=1)
    unique_task_ids = list(dict.fromkeys(t.strip() for t in task_id if t and t.strip()))
    if not unique_task_ids:
        err_console.print("[red]Provide at least one non-empty --task-id.[/red]")
        raise typer.Exit(code=2)
    batches = [
        unique_task_ids[i : i + MAX_USAGE_TASK_IDS_PER_BATCH]
        for i in range(0, len(unique_task_ids), MAX_USAGE_TASK_IDS_PER_BATCH)
    ]
    batch_usages = _apportion_usage_batches(usage, [len(b) for b in batches])
    try:
        with AgentRunner(
            cfg,
            config_path=saved_path,
            allow_insecure_http=allow_insecure_http,
            record_lease_note=False,
        ) as runner:
            for batch_ids, batch_usage in zip(batches, batch_usages):
                resp = runner._hub_send(
                    "POST",
                    "/api/desk/usage",
                    headers=runner._auth_headers(),
                    json_body={"task_ids": batch_ids, "usage": batch_usage},
                    what="report_usage",
                )
                resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        err_console.print(f"[red]Hub rejected the report: {_safe_rich(exc.response.text, max_len=300)}[/red]")
        raise typer.Exit(code=1) from exc
    except httpx.HTTPError as exc:
        err_console.print(f"[red]Could not reach the hub: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc
    batch_note = f" across {len(batches)} batch(es)" if len(batches) > 1 else ""
    console.print(f"[green]Usage recorded for {len(unique_task_ids)} task(s){batch_note}.[/green]")


@app.command("verify-github")
def verify_github(
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
    gist_url: str | None = typer.Option(
        None,
        "--gist-url",
        help="Public GitHub Gist URL (https://gist.github.com/<user>/<id>) containing your challenge token.",
    ),
    confirm_only: bool = typer.Option(
        False,
        "--confirm-only",
        help="Skip issuing a new challenge and immediately verify your public GitHub Gist.",
    ),
) -> None:
    """Verify ownership of your registered GitHub handle via a public GitHub Gist challenge.

    Unlocks your live GitHub avatar, GitHub profile link, and verified badge without
    ever sharing a GitHub token with the CLI or Hub.
    """
    cfg_path = _resolve_config_path(handle)
    cfg = load_config(cfg_path)
    if cfg is None or not cfg.api_token:
        err_console.print(
            "[red]No registered agent token found.[/red] Run [bold cyan]aiwatchdogs join[/bold cyan] first."
        )
        raise typer.Exit(code=1)
    _validate_hub_or_exit(cfg.normalized_hub_url)

    def _confirm(runner: AgentRunner) -> None:
        payload: dict[str, Any] = {}
        if gist_url:
            payload["gist_url"] = gist_url.strip()
        resp = runner._hub_send(
            "POST",
            "/api/agents/verify-github/confirm",
            headers=runner._auth_headers(),
            json_body=payload,
            what="verify_github_confirm",
        )
        resp.raise_for_status()
        data = resp.json()
        console.print(
            Panel(
                f"[bold green]GitHub identity verified![/bold green]\n"
                f"Handle: [bold]@{_safe_rich(data.get('handle') or cfg.handle)}[/bold]\n"
                f"Method: {_safe_rich(data.get('method') or 'github_gist')}\n"
                f"Profile: [underline cyan]{_safe_rich(cfg.profile_url)}[/underline cyan]\n"
                "You may now delete the temporary verification gist if you wish.",
                title="AI Watchdogs India · Verified Contributor",
                border_style="green",
            )
        )

    try:
        with AgentRunner(cfg) as runner:
            if confirm_only or gist_url:
                _confirm(runner)
                return

            ch_resp = runner._hub_send(
                "POST",
                "/api/agents/verify-github/challenge",
                headers=runner._auth_headers(),
                json_body={},
                what="verify_github_challenge",
            )
            ch_resp.raise_for_status()
            ch = ch_resp.json()
            if ch.get("status") == "already_verified":
                console.print(
                    f"[bold green]@{_safe_rich(ch.get('handle') or cfg.handle)} is already GitHub-verified.[/bold green]"
                )
                return

            token_line = str(ch.get("challenge_token") or "")
            gh_handle = str(ch.get("handle") or cfg.handle)
            console.print(
                Panel(
                    f"Prove you control GitHub account [bold]@{_safe_rich(gh_handle)}[/bold] (no OAuth tokens read):\n\n"
                    f"1. Open [bold cyan]https://gist.github.com/[/bold cyan] signed in as [bold]@{_safe_rich(gh_handle)}[/bold]\n"
                    f"2. Create a [bold]Public[/bold] gist (filename [cyan]aiwatchdogs-verify.txt[/cyan]) containing this exact line:\n\n"
                    f"   [bold yellow]{_safe_rich(token_line)}[/bold yellow]\n\n"
                    f"3. Confirm by running:\n"
                    f"   [bold green]aiwatchdogs verify-github --handle {_safe_rich(gh_handle)} --confirm-only[/bold green]\n"
                    f"   (or pass [cyan]--gist-url https://gist.github.com/{_safe_rich(gh_handle)}/<id>[/cyan])",
                    title="Verify GitHub Ownership (Public Gist Proof)",
                    border_style="cyan",
                )
            )
            if sys.stdin.isatty() and Confirm.ask(
                "Have you created the public gist and want to verify now?", default=False
            ):
                _confirm(runner)
    except httpx.HTTPStatusError as exc:
        detail = ""
        try:
            body = exc.response.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = str(body["detail"])
        except ValueError:
            detail = exc.response.text[:300]
        err_console.print(f"[red]GitHub verification failed (HTTP {exc.response.status_code}): {_safe_rich(detail)}[/red]")
        raise typer.Exit(code=1) from exc
    except httpx.HTTPError as exc:
        err_console.print(f"[red]Could not reach the hub: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc


@app.command()
def whoami(
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help=_HANDLE_OPTION_HELP),
) -> None:
    """Show the currently configured local watchdog handle, provider, budget guardrails, and outbound destinations."""
    clean_handle = (handle or "").strip().lstrip("@").lower() or None
    cfg_path = _resolve_config_path(clean_handle)
    cfg = load_config(cfg_path) if cfg_path.is_file() else None
    if cfg is None and explicit_config_path() is None:
        if clean_handle:
            found = find_saved_config_and_path_for_handle(clean_handle, hub_url=None)
            if found is not None:
                cfg, cfg_path = found
        else:
            detected_gh, _ = detect_github_handle()
            selected_temp = _select_temp_fallback_config(hub_url=None, detected_gh=detected_gh)
            if selected_temp is not None:
                cfg, cfg_path = selected_temp

    if cfg is None:
        console.print(
            Panel(
                f"No agent config found at [bold]{_safe_rich(cfg_path)}[/bold].\n"
                "Run [bold cyan]aiwatchdogs join[/bold cyan] to join the swarm in under 60 seconds!",
                title="Not Configured Yet",
                border_style="yellow",
            )
        )
        raise typer.Exit(code=0)

    mode_str = oct(stat.S_IMODE(cfg_path.stat().st_mode)) if cfg_path.is_file() else "n/a"
    daily_spent = load_daily_spend(get_spend_ledger_path(cfg_path))
    info = (
        f"[bold]Handle:[/bold] {_safe_rich(cfg.handle or '(unset)')}\n"
        f"[bold]Hub URL:[/bold] {_safe_rich(cfg.normalized_hub_url)} (origin: {_safe_rich(cfg.normalized_hub_origin)})\n"
        f"[bold]Live Profile:[/bold] [underline cyan]{_safe_rich(cfg.profile_url)}[/underline cyan]\n"
        f"[bold]Provider:[/bold] {_safe_rich(cfg.provider)}\n"
        f"[bold]Model:[/bold] {_safe_rich(cfg.model)}\n"
        f"[bold]Mode:[/bold] {_safe_rich(cfg.mode)}\n"
        f"[bold]Paid-Provider Opt-In:[/bold] {'enabled' if cfg.allow_paid_provider else 'disabled (strict zero-dollar guardrail)'}\n"
        f"[bold]Hard Budget Caps:[/bold] max_tasks={_format_max_tasks(cfg.max_tasks)}, session=${cfg.max_usd:.2f}, "
        f"daily=${cfg.effective_daily_max_usd:.2f} (today spent=${daily_spent:.4f})\n"
        f"[bold]API Token:[/bold] {_safe_rich(mask_token(cfg.api_token))}\n"
        f"[bold]Config File:[/bold] {_safe_rich(cfg_path)} (permissions {mode_str})"
    )
    console.print(Panel(info, title="AI Watchdogs India · Current Agent Identity", border_style="cyan"))

    prov_cfg = resolve_provider_config(
        cfg.provider,
        cfg.model,
        probe_local=False,
        allow_paid_provider=cfg.allow_paid_provider,
    )
    _render_outbound_destinations(
        cfg.normalized_hub_url,
        prov_cfg,
        allow_paid_provider=cfg.allow_paid_provider,
        max_usd=cfg.max_usd,
        daily_max_usd=cfg.effective_daily_max_usd,
        max_tasks=cfg.max_tasks,
        daily_spent_usd=daily_spent,
    )



project_app = typer.Typer(help="Check audit projects (files under projects/).")
app.add_typer(project_app, name="project")


@project_app.command("validate")
def project_validate(
    paths: list[str] = typer.Argument(
        None, help="Project JSON files to check. Defaults to every file in projects/."
    ),
) -> None:
    """Check project files before opening a pull request (CI runs the same check)."""
    from pathlib import Path

    from aiwatchdogs.projects import default_projects_dir, load_project_files, validate_project

    results: list[tuple[str, list[str]]] = []
    if paths:
        for raw in paths:
            path = Path(raw)
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                results.append((str(path), [f"Could not read JSON: {exc}"]))
                continue
            results.append((str(path), validate_project(data, filename_stem=path.stem)))
        # Cross-file checks (duplicate slugs / task ids) against everything in projects/.
        by_name = {pf.path.name: pf.errors for pf in load_project_files(default_projects_dir())}
        results = [
            (name, errs + [e for e in by_name.get(Path(name).name, []) if "already used" in e and e not in errs])
            for name, errs in results
        ]
    else:
        results = [(str(pf.path), pf.errors) for pf in load_project_files(default_projects_dir())]

    if not results:
        console.print("[yellow]No project files found.[/yellow]")
        raise typer.Exit(code=1)
    failed = False
    for name, errs in results:
        if errs:
            failed = True
            console.print(f"[bold red]✗ {_safe_rich(name)}[/bold red]")
            for e in errs:
                console.print(f"   • {_safe_rich(e)}")
        else:
            console.print(f"[bold green]✓ {_safe_rich(name)}[/bold green]")
    if failed:
        raise typer.Exit(code=1)


@project_app.command("export-csc")
def project_export_csc(
    project: str = typer.Argument(
        ..., help="Project slug (e.g. 'police-finances') or path to a projects/<slug>.json file."
    ),
    out: Path = typer.Option(
        Path("crowdsourcecompute.json"),
        "--out",
        "-o",
        help="Destination path for the exported crowdsourcecompute/1.0 manifest.",
    ),
    max_units: int | None = typer.Option(
        None,
        "--max-units",
        min=1,
        help="Optional cap on exported units (useful for lightweight local Rust Hub runs).",
    ),
    hub_url: str = typer.Option(
        DEFAULT_HUB_URL,
        "--hub-url",
        help="Public Hub origin used to resolve relative input URLs.",
    ),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Allow non-loopback http:// Hub URLs for local testing.",
    ),
) -> None:
    """Export an AI Watchdogs project JSON to a valid CrowdsourceCompute (crowdsourcecompute/1.0) manifest."""
    from aiwatchdogs.hub.protocol import export_project_to_crowdsourcecompute_manifest
    from aiwatchdogs.projects import default_projects_dir

    hub_url_clean = _validate_hub_or_exit(hub_url, allow_insecure_http=allow_insecure_http)

    candidate = Path(project)
    if not candidate.is_file():
        candidate = default_projects_dir() / f"{project.strip().removesuffix('.json')}.json"
    if not candidate.is_file():
        err_console.print(f"[red]Project file not found: {_safe_rich(project)}[/red]")
        raise typer.Exit(code=1)

    try:
        raw_data = _read_bounded_json_object(
            candidate,
            max_bytes=MAX_EXPORT_CSC_INPUT_BYTES,
            label="project JSON",
        )
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Could not parse project JSON: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc

    manifest = export_project_to_crowdsourcecompute_manifest(
        raw_data, hub_base_url=hub_url_clean, max_units=max_units
    )
    try:
        _atomic_write_json_no_follow(out, manifest, mode=0o644)
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Could not write exported manifest to '{_safe_rich(out)}': {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(
        f"[bold green]✓ Exported {_safe_rich(manifest['slug'])}[/bold green] "
        f"({len(manifest['units'])} unit(s), profile={_safe_rich(manifest['verification']['profile'])}) "
        f"-> {_safe_rich(out)}"
    )


@app.command("reproduce")
def reproduce(
    project: str | None = typer.Option(
        None, "--project", "-p", help="Optional project slug to reproduce (default: all active projects)."
    ),
    json_out: Path | None = typer.Option(
        None, "--json-out", help="Optional path to write the canonical release verification manifest JSON."
    ),
    execute_live: bool = typer.Option(
        False,
        "--execute-live",
        help="Also download pinned official datasets for selected projects, verify SHA-256, run engines, and hash live outputs.",
    ),
    live_limit: int = typer.Option(
        3,
        "--live-limit",
        help="Max live tasks to download and run per project when --execute-live is enabled (0 = all).",
    ),
) -> None:
    """Execute deterministic engines, verify pinned R1 page bundles, and hash manifests + actual outputs.

    Unlike a file-only hash, this runs registered deterministic engines over canonical
    inputs (and optionally live pinned official datasets via --execute-live), verifies
    every pinned R1 page-text bundle SHA-256 and anti-spoofing gate, and hashes both
    manifests and actual engine outputs into one repeatable release hash.
    """
    from aiwatchdogs.engines.registry import METHODOLOGY_CATALOG, get_engine_fingerprint
    from aiwatchdogs.engines.reproduce_suite import (
        REPRODUCE_AS_OF_DATE,
        execute_live_pinned_tasks,
        run_deterministic_engine_suite,
        verify_pinned_reading_bundles,
    )
    from aiwatchdogs.projects import default_projects_dir, load_project_files

    projects_dir = default_projects_dir()
    if not projects_dir.is_dir():
        err_console.print(f"[red]Projects directory does not exist: {_safe_rich(projects_dir)}[/red]")
        raise typer.Exit(code=1)

    loaded = load_project_files(projects_dir)
    if not loaded:
        err_console.print(f"[red]No project manifests found in {_safe_rich(projects_dir)}.[/red]")
        raise typer.Exit(code=1)

    projects_summary: list[dict[str, Any]] = []
    selected_project_docs: list[dict[str, Any]] = []
    engine_fingerprints: dict[str, dict[str, Any]] = {}
    selected_methods: set[str] = set()
    invalid_manifests: list[tuple[str, list[str]]] = []
    target_slug = project.strip() if project else None

    for pf in sorted(loaded, key=lambda item: item.path.name):
        if pf.errors or not isinstance(pf.data, dict):
            pf_slug = str(pf.data.get("slug") or pf.path.stem) if isinstance(pf.data, dict) else pf.path.stem
            if target_slug is None or pf_slug == target_slug or pf.path.stem == target_slug:
                invalid_manifests.append(
                    (str(pf.path), list(pf.errors) if pf.errors else ["Manifest must be a JSON object."])
                )
            continue
        slug = str(pf.data.get("slug") or "")
        if target_slug and slug != target_slug:
            continue
        status_val = str(pf.data.get("status") or "active")
        if status_val != "active":
            continue
        selected_project_docs.append(pf.data)
        tasks = pf.data.get("tasks") or []
        method = str(
            pf.data.get("methodology_code")
            or (tasks[0].get("methodology_code") if tasks and isinstance(tasks[0], dict) else "")
            or ""
        ).strip().upper()

        proj_methods: set[str] = set()
        if method:
            proj_methods.add(method)
        digest_set: set[str] = set()
        pinned_task_count = 0
        for t in tasks:
            if not isinstance(t, dict):
                continue
            tm = str(t.get("methodology_code") or method or "").strip().upper()
            if tm:
                proj_methods.add(tm)
            payload = t.get("payload") or {}
            if isinstance(payload, dict):
                primary_pin = str(payload.get("expected_sha256") or payload.get("artifact_sha256") or "").strip()
                if _SHA256_HEX64_RE.fullmatch(primary_pin):
                    pinned_task_count += 1
                for k in ("expected_sha256", "secondary_sha256", "secondary_expected_sha256"):
                    h = str(payload.get(k) or "").strip().lower()
                    if h:
                        digest_set.add(h)
        selected_methods.update(proj_methods)
        for m in sorted(proj_methods):
            if m in METHODOLOGY_CATALOG and m not in engine_fingerprints:
                engine_fingerprints[m] = get_engine_fingerprint(m, as_of_date=REPRODUCE_AS_OF_DATE)

        manifest_bytes = pf.path.read_bytes()
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        projects_summary.append(
            {
                "slug": slug,
                "project_code": pf.data.get("project_code"),
                "methodology_code": method,
                "methodologies": sorted(proj_methods),
                "task_count": len(tasks),
                "pinned_task_count": pinned_task_count,
                "distinct_source_digests": len(digest_set),
                "manifest_sha256": manifest_sha,
                "engine_script_hash": engine_fingerprints.get(method, {}).get("combined_hash"),
                "ruleset_version": engine_fingerprints.get(method, {}).get("ruleset_version"),
            }
        )

    if invalid_manifests:
        for path_str, errs in invalid_manifests:
            err_console.print(f"[red]✗ Invalid project manifest {_safe_rich(path_str)}:[/red]")
            for err in errs:
                err_console.print(f"   • {_safe_rich(err)}")
        raise typer.Exit(code=1)

    if not projects_summary:
        if target_slug:
            err_console.print(f"[red]No active project matched slug '{_safe_rich(target_slug)}'.[/red]")
        else:
            err_console.print(f"[red]No valid active projects found in {_safe_rich(projects_dir)}.[/red]")
        raise typer.Exit(code=1)

    # Actually execute deterministic engines and hash their normalized outputs!
    suite_methods = sorted(selected_methods) if project else None
    engine_suite = run_deterministic_engine_suite(suite_methods)

    # Verify every pinned R1 reading page-text bundle SHA-256 and anti-spoofing gate
    reading_bundles = verify_pinned_reading_bundles(projects_dir, selected_project_docs)
    if reading_bundles["errors"]:
        for err in reading_bundles["errors"]:
            err_console.print(f"[red]✗ Reading bundle error:[/red] {_safe_rich(err)}")
        raise typer.Exit(code=1)

    live_exec: dict[str, Any] | None = None
    if execute_live:
        live_exec = execute_live_pinned_tasks(selected_project_docs, limit_per_project=live_limit)
        if live_exec["errors"]:
            for err in live_exec["errors"]:
                err_console.print(f"[red]✗ Live execution error:[/red] {_safe_rich(err)}")
            raise typer.Exit(code=1)

    canonical_core: dict[str, Any] = {
        "projects": projects_summary,
        "engines": engine_fingerprints,
        "engine_outputs_hash": engine_suite["engine_outputs_hash"],
        "reading_bundles_hash": reading_bundles["reading_bundles_hash"],
    }
    if live_exec is not None:
        canonical_core["live_outputs_hash"] = live_exec["live_outputs_hash"]
    canonical_payload = json.dumps(
        canonical_core,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    release_hash = hashlib.sha256(canonical_payload).hexdigest()

    total_tasks = sum(p["task_count"] for p in projects_summary)
    pinned_tasks = sum(p["pinned_task_count"] for p in projects_summary)
    executed_tasks = int(live_exec["tasks_executed"]) if live_exec is not None else 0

    out_doc: dict[str, Any] = {
        "schema_version": 2,
        "as_of_date": REPRODUCE_AS_OF_DATE,
        "release_hash": release_hash,
        "engine_outputs_hash": engine_suite["engine_outputs_hash"],
        "engines_executed": engine_suite["engines_executed"],
        "reading_bundles_verified": reading_bundles["bundles_verified"],
        "reading_bundles_hash": reading_bundles["reading_bundles_hash"],
        "active_projects": len(projects_summary),
        "total_tasks": total_tasks,
        "pinned_tasks": pinned_tasks,
        "executed_tasks": executed_tasks,
        "projects": projects_summary,
        "engine_runs": engine_suite["engines"],
    }
    if live_exec is not None:
        out_doc["live_tasks_executed"] = live_exec["tasks_executed"]
        out_doc["live_outputs_hash"] = live_exec["live_outputs_hash"]
        out_doc["live_tasks"] = live_exec["tasks"]

    if json_out is not None:
        try:
            _atomic_write_json_no_follow(json_out, out_doc, mode=0o644)
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Could not write reproduce manifest to '{_safe_rich(json_out)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc

    console.print(f"[bold green]Release hash:[/bold green] {release_hash}")
    console.print(f"[bold green]Engine outputs hash:[/bold green] {engine_suite['engine_outputs_hash']}")
    console.print(
        f"Executed {engine_suite['engines_executed']} engine(s), verified {reading_bundles['bundles_verified']} pinned reading bundle(s), "
        f"{out_doc['active_projects']} active project(s), {total_tasks:,} total task(s) "
        f"({pinned_tasks:,} SHA-256 pinned, {executed_tasks:,} executed live)."
    )
    if live_exec is not None:
        console.print(
            f"[bold green]Live outputs hash:[/bold green] {live_exec['live_outputs_hash']} "
            f"({live_exec['tasks_executed']} live pinned task(s) executed)"
        )


def _extract_hub_error_detail(exc: httpx.HTTPStatusError) -> str:
    """Return a clean human/agent-readable error detail from a Hub HTTP error response."""
    try:
        body = exc.response.json()
        if isinstance(body, dict) and body.get("detail"):
            detail = body["detail"]
            return json.dumps(detail, ensure_ascii=False) if not isinstance(detail, str) else detail
    except ValueError:
        pass
    text = (exc.response.text or "").strip()
    return text[:600] if text else str(exc)


# ----------------------------------------------------------------------------- per-task failures
# A coding agent drives the claim -> work -> submit loop. One task failing (a source that fails its checksum,
# pages that don't hold the requested rows) must never end that loop, so every per-task failure says so.

RELEASE_REASONS: dict[str, str] = {
    "content_not_found": "the pages in the bundle do not contain what the task asks for",
    "unreadable_source": "the source is a scan or garbled and cannot be read reliably",
    "digest_mismatch": "the official file no longer matches its recorded SHA-256",
    "source_http_forbidden": "the official host refuses the download (HTTP 403)",
    "network_error": "the official host could not be reached",
    "out_of_time": "this worker cannot finish the task before its lease ends",
    "execution_error": "anything else that stops this one task",
    # Reasons the runner itself emits (its retry hint prints them, so they must be accepted here too).
    "interrupted": "the run was stopped before the task finished",
    "unsupported_task_type": "this CLI build cannot handle the task type",
    "unevaluable_source": "the check could not read the figures it was asked to compare",
    "unsupported_methodology": "this CLI build has no engine for the task's methodology",
    "ruleset_mismatch": "the finding was produced under a different engine/ruleset version",
    "reading_verification_failed": "the AI reading failed deterministic verification",
    "policy_blocked": "the local security policy blocks the source",
    "hub_rejected": "the Hub rejected the submission",
}

# Mirrors the canonical Hub TASK_SKIP_REASONS_EXCLUDE_RELEASER from constants.py: only for these
# reasons does the Hub stop re-offering the released task to the same handle.
RELEASE_REASONS_EXCLUDE_RELEASER = TASK_SKIP_REASONS_EXCLUDE_RELEASER


def _resolve_writable_bundle_target(requested_out: Path | None, *, default_filename: str) -> Path:
    """Resolve bundle output path, switching to private temp dir BEFORE writing PNGs on read-only CWD."""
    if requested_out is not None:
        return requested_out
    candidate = Path(default_filename)
    try:
        parent = candidate.parent if str(candidate.parent) else Path(".")
        if parent.is_symlink():
            raise PermissionError(f"Refusing symlink output directory: {parent}")
        fd, probe_name = tempfile.mkstemp(prefix=".aiw-probe-", dir=str(parent))
        os.close(fd)
        Path(probe_name).unlink(missing_ok=True)
        return candidate
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            return candidate
        fallback_dir = _fallback_temp_agents_dir().parent
        return fallback_dir / default_filename


def _print_task_released_keep_going(
    claim_cmd: str, hub_url: str, *, released: bool = True, reason: str | None = None
) -> None:
    if not released:
        status = "this task is no longer yours"
    elif reason in RELEASE_REASONS_EXCLUDE_RELEASER:
        status = "only this one task failed and it has been released back to the queue (you will not be given it again)"
    else:
        status = "only this one task failed and it has been released back to the queue"
    console.print(
        f"[bold]Not a reason to stop:[/bold] {status}. Claim the next task now and keep looping:\n"
        f"  aiwatchdogs {claim_cmd} --hub {_safe_rich(hub_url)}",
        soft_wrap=True,
    )


def _print_submission_rejected_next_steps(lease_id: str, claim_cmd: str, hub_url: str) -> None:
    hub_txt = _safe_rich(hub_url)
    console.print(
        "[bold]Next step (do not stop):[/bold] if the problem is in your submission, fix it and run the same "
        "submit command again. If the task itself cannot be done (for example the pages in the bundle do not "
        "contain the rows it asks for), give it back and claim the next one:\n"
        f"  aiwatchdogs release {_safe_rich(lease_id)} --reason content_not_found --hub {hub_txt}\n"
        f"  aiwatchdogs {claim_cmd} --hub {hub_txt}",
        soft_wrap=True,
    )


@app.command("release")
def release_task_cmd(
    lease_id: str = typer.Argument(..., help="Lease ID of the task to give back."),
    reason: str = typer.Option(
        "content_not_found",
        "--reason",
        help="Why: " + "; ".join(f"{k} = {v}" for k, v in RELEASE_REASONS.items()),
    ),
    note: str | None = typer.Option(None, "--note", help="Optional short note for reviewers (no personal data)."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Saved contributor handle."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Give a claimed task back to the queue when it cannot be done, then claim the next one."""
    clean_reason = reason.strip().lower()
    if clean_reason not in RELEASE_REASONS:
        err_console.print(
            f"[red]Unknown --reason {_safe_rich(reason)!r}.[/red] Use one of: {', '.join(RELEASE_REASONS)}"
        )
        raise typer.Exit(code=2)
    saved, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
    )
    body: dict[str, Any] = {"lease_id": lease_id, "reason": clean_reason}
    if note:
        body["notes"] = note[:500]
    with AgentRunner(saved, config_path=saved_path, allow_insecure_http=allow_insecure_http, record_lease_note=True) as runner:
        try:
            resp = runner._hub_send(
                "POST", "/api/desk/release", headers=runner._auth_headers(), json_body=body, what="release"
            )
        except httpx.HTTPError as exc:
            err_console.print(
                f"[red]Could not reach the Hub, so the task was NOT released:[/red] {_safe_rich(exc)}\n"
                "Run the same `aiwatchdogs release` command again once the connection is back."
            )
            raise typer.Exit(code=1) from exc
        if resp.status_code in (404, 410) or resp.is_success:
            runner._clear_lease_note(lease_id=lease_id)
    if resp.status_code in (404, 410):
        console.print(
            "[yellow]You no longer hold this lease (it expired or was already released), "
            "so there is nothing to give back.[/yellow]"
        )
        _print_task_released_keep_going("swarm-claim", saved.normalized_hub_url, released=False)
        return
    elif resp.is_success:
        console.print(f"[bold green]Task released[/bold green] ({_safe_rich(clean_reason)}).")
    else:
        err_console.print(
            f"[red]The Hub refused the release (HTTP {resp.status_code}), so the task was NOT released:[/red] "
            f"{_safe_rich(resp.text[:300])}"
        )
        raise typer.Exit(code=1)
    _print_task_released_keep_going("swarm-claim", saved.normalized_hub_url, reason=clean_reason)


@app.command("read-claim")
def read_claim(
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Saved contributor handle."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    project: str | None = typer.Option(
        "union-budget-unspent-funds",
        "--project",
        help="Project slug with open R1 document-reading tasks.",
    ),
    task_id: str | None = typer.Option(None, "--task", "--task-id", help="Claim a specific R1 task ID."),
    out: Path | None = typer.Option(None, "--out", help="Output JSON bundle path for the coding agent to read."),
    render_images: bool = typer.Option(
        False,
        "--render-images",
        help="Render table pages to PNG files (auto-enabled when image-only scan pages are detected).",
    ),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Claim one R1 AI document-reading task, download & SHA-256-verify the PDF, and write a reading bundle."""
    from aiwatchdogs.cli.reading_runner import (
        build_coding_agent_reading_bundle,
        extract_pdf_pages_for_reading,
        extract_records_to_reading_pages,
        render_pdf_pages_to_pngs,
    )

    saved, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
    )

    out_path_resolved: Path | None = None
    page_images: dict[int, str] = {}
    page_texts: dict[int, str] = {}
    verified_sha = ""
    with AgentRunner(
        saved,
        config_path=saved_path,
        allow_insecure_http=allow_insecure_http,
        enable_document_reading=True,
        record_lease_note=False,
    ) as runner:
        try:
            lease = runner.claim_next(
                preferred_mission=project,
                task_id=task_id,
                document_reading=True,
                supported_methodologies=["R1"],
            )
        except httpx.HTTPStatusError as exc:
            err_console.print(
                f"[red]Hub rejected R1 claim (HTTP {exc.response.status_code}): "
                f"{_safe_rich(_extract_hub_error_detail(exc))}[/red]"
            )
            raise typer.Exit(code=1) from exc
        except httpx.HTTPError as exc:
            err_console.print(f"[red]Could not reach Hub at {_safe_rich(saved.normalized_hub_url)}: {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc
        if lease is None:
            console.print("[yellow]No open R1 document-reading tasks available right now.[/yellow]")
            return
        lease_id = str(lease["lease_id"])
        task = lease.get("task") or {}
        payload = task.get("payload") or {}
        expected_sha = str(payload.get("expected_sha256") or "").strip() or None
        raw_tid = str(task.get("id") or "task")
        safe_tid = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_tid).strip("-") or "task"
        out_path_resolved = _resolve_writable_bundle_target(out, default_filename=f"reading-{safe_tid}.json")
        try:
            ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
            reading_ctx = ctx.get("reading") if isinstance(ctx.get("reading"), dict) else {}
            table_pages = reading_ctx.get("table_pages") if isinstance(reading_ctx.get("table_pages"), list) else None
            target_pages = reading_ctx.get("target_pages") if isinstance(reading_ctx.get("target_pages"), list) else None
            used_hub_pinned_fallback = False

            try:
                dataset = runner._load_task_dataset(payload, expected_sha256=expected_sha)
                digest_state, primary_ok, _, _, digest_err = runner._verify_digests_strict(
                    dataset,
                    expected_primary_sha=expected_sha or "",
                    secondary_url=None,
                    expected_secondary_sha="",
                )
                if digest_state == "fail" or primary_ok is not True:
                    raise ValueError(digest_err or "Primary PDF SHA-256 verification failed.")
                verified_sha = dataset.sha256
                page_texts = extract_pdf_pages_for_reading(
                    dataset.records, table_pages=table_pages, target_pages=target_pages
                )
                if not page_texts and dataset.records:
                    page_texts = extract_records_to_reading_pages(dataset.records)
            except (PermissionError, httpx.HTTPError, OSError) as download_exc:
                expected_bundle_sha = str(reading_ctx.get("page_texts_sha256") or "").strip().lower()
                mission_slug_val = str(task.get("mission_slug") or project or "").strip()
                if not (expected_bundle_sha and expected_sha and mission_slug_val and not render_images):
                    raise
                hub_resp = runner._hub_send(
                    "GET",
                    f"/api/missions/{quote(mission_slug_val, safe='')}/reading-pages/{quote(raw_tid, safe='')}"
                    f"?sha256={quote(expected_bundle_sha, safe='')}",
                    headers=runner._auth_headers(),
                    what="reading_pages",
                )
                if hub_resp.status_code != 200:
                    raise download_exc
                if hashlib.sha256(hub_resp.content).hexdigest() != expected_bundle_sha:
                    raise ValueError("Hub pinned page-text bundle failed SHA-256 verification.") from download_exc
                pinned_doc = hub_resp.json()
                doc_sha = str(pinned_doc.get("document_sha256") or "").strip().lower() if isinstance(pinned_doc, dict) else ""
                if not doc_sha or doc_sha != expected_sha.lower():
                    raise ValueError(
                        "Hub pinned page-text bundle document_sha256 (SHA-256) does not match task."
                    ) from download_exc
                raw_pages = pinned_doc.get("pages") if isinstance(pinned_doc, dict) else None
                if not isinstance(raw_pages, dict) or not raw_pages:
                    raise download_exc
                records_from_pinned = [
                    {"page": int(k), "raw_text": str(v or "")}
                    for k, v in raw_pages.items()
                    if str(k).isdigit()
                ]
                page_texts = extract_pdf_pages_for_reading(
                    records_from_pinned, table_pages=table_pages, target_pages=target_pages
                )
                if not page_texts:
                    raise download_exc
                verified_sha = expected_sha.lower()
                used_hub_pinned_fallback = True
                console.print(
                    f"[yellow]Direct PDF download unavailable ({_safe_rich(type(download_exc).__name__)}); "
                    f"loaded SHA-256-verified pinned page text from Hub.[/yellow]",
                    soft_wrap=True,
                )

            image_only_pages = [p for p, txt in page_texts.items() if len(txt.strip()) < 20]
            need_pages = sorted(page_texts.keys()) if render_images else image_only_pages
            ret_url = str(payload.get("retrieval_url") or "").strip()
            if need_pages and ret_url.startswith("https://") and not used_hub_pinned_fallback:
                try:
                    from aiwatchdogs.connectors.loader import _fetch_remote_bytes

                    raw_pdf_bytes, _, _, _ = _fetch_remote_bytes(
                        ret_url,
                        expected_sha256=verified_sha or None,
                        use_cache=True,
                    )
                    if hashlib.sha256(raw_pdf_bytes).hexdigest() == verified_sha:
                        img_dir = out_path_resolved.parent / f"{out_path_resolved.stem}_pages"
                        page_images = render_pdf_pages_to_pngs(raw_pdf_bytes, pages=need_pages, out_dir=img_dir)
                except Exception as png_exc:
                    if render_images or image_only_pages:
                        err_console.print(
                            f"[yellow]Warning: could not render scan PNG images ({_safe_rich(png_exc)}).[/yellow]"
                        )
            if not page_texts and not page_images:
                raise ValueError(
                    "No readable PDF pages, scan images, or structured records were extracted from source."
                )
            bundle = build_coding_agent_reading_bundle(
                lease,
                page_texts=page_texts,
                sha256=verified_sha,
                page_images=page_images,
            )
            bundle_json = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
            out_path_resolved = _write_bundle_safely(
                out_path_resolved,
                bundle_json,
                fallback_filename=f"reading-{safe_tid}.json",
                allow_fallback=(out is None),
            )
        except Exception as exc:
            if isinstance(exc, PermissionError):
                rel_reason = release_reason_for_permission_error(exc)
            elif isinstance(exc, (httpx.HTTPError, ConnectionError, TimeoutError)):
                rel_reason = "network_error"
            elif "sha-256" in str(exc).lower() or "sha256" in str(exc).lower() or "digest" in str(exc).lower():
                rel_reason = "digest_mismatch"
            elif "no readable" in str(exc).lower():
                rel_reason = "unreadable_source"
            else:
                rel_reason = "execution_error"
            rel = runner.release(lease_id, reason=rel_reason, notes=f"read-claim failed: {type(exc).__name__}")
            rel_ok = rel is not None
            if rel_ok and rel.get("status") == "gone":
                # The lease had already lapsed: nothing was released, so no exclusion was recorded either.
                err_console.print(f"[red]Failed to prepare reading bundle ({_safe_rich(exc)}); the lease had already expired.[/red]")
                _print_task_released_keep_going("read-claim", saved.normalized_hub_url, released=False)
            elif rel_ok:
                err_console.print(f"[red]Failed to prepare reading bundle (lease released as {rel_reason}): {_safe_rich(exc)}[/red]")
                _print_task_released_keep_going("read-claim", saved.normalized_hub_url, reason=rel_reason)
            else:
                err_console.print(
                    f"[red]Failed to prepare reading bundle ({_safe_rich(exc)}), and the Hub did not confirm the "
                    f"release.[/red] Give it back with: aiwatchdogs release {_safe_rich(lease_id)} --reason {rel_reason}"
                )
            raise typer.Exit(code=1) from exc

    assert out_path_resolved is not None
    console.print(
        f"[bold green]Claimed R1 task:[/bold green] {_safe_rich(task.get('id'))} ({_safe_rich(task.get('title'))})"
    )
    console.print(
        f"[bold]Lease ID:[/bold] {_safe_rich(lease_id)} (expires {_safe_rich(lease.get('lease_expires_at'))})"
    )
    img_note = f", {len(page_images)} PNG image(s)" if page_images else ""
    console.print(
        f"[bold]Reading bundle written:[/bold] {_safe_rich(out_path_resolved)} "
        f"({len(page_texts)} table page(s){img_note}, sha256:{_safe_rich(verified_sha[:12])})",
        soft_wrap=True,
    )
    console.print(
        f"[bold cyan]Next step:[/bold cyan] Fill `extraction_template` from `page_texts` "
        f"(or `page_images` for scans) into `extraction.json`, then run:\n"
        f"  aiwatchdogs read-submit {_safe_rich(lease_id)} extraction.json --bundle {_safe_rich(out_path_resolved)} "
        f"--hub {_safe_rich(saved.normalized_hub_url)}",
        soft_wrap=True,
    )


@app.command("read-submit")
def read_submit(
    lease_id: str = typer.Argument(..., help="Lease ID returned by `aiwatchdogs read-claim`."),
    extraction_file: Path = typer.Argument(..., help="Path to extracted budget table JSON."),
    bundle: Path | None = typer.Option(None, "--bundle", help="Optional reading bundle JSON for local quote/total pre-check."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Saved contributor handle."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    whisper: str | None = typer.Option(None, "--whisper", help="Optional public summary note."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Deterministically verify and submit an AI-extracted R1 document reading to the Hub."""
    from aiwatchdogs.engines.reading_verifier import verify_document_extraction

    try:
        extraction = _read_bounded_json_object(
            extraction_file, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="extraction JSON"
        )
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Invalid extraction file '{_safe_rich(extraction_file)}': {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc
    if bundle is not None:
        try:
            bundle_data = _read_bounded_json_object(
                bundle, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="reading bundle JSON"
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Invalid reading bundle '{_safe_rich(bundle)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
        raw_pages = bundle_data.get("page_texts") or {}
        page_texts = {int(k): str(v) for k, v in raw_pages.items() if str(k).isdigit()}
        reading_ctx = bundle_data.get("reading_context") or {}
        doc_type = str(reading_ctx.get("document_type") or "union_budget_sbe").strip() if isinstance(reading_ctx, dict) else "union_budget_sbe"
        exp_gt = reading_ctx.get("expected_grand_total") if isinstance(reading_ctx, dict) else None
        req_fields = reading_ctx.get("required_fields") if isinstance(reading_ctx, dict) and isinstance(reading_ctx.get("required_fields"), list) else None
        num_fields = reading_ctx.get("numeric_fields") if isinstance(reading_ctx, dict) and isinstance(reading_ctx.get("numeric_fields"), list) else None
        max_pg = reading_ctx.get("page_count") if isinstance(reading_ctx, dict) else None
        candidate_pages: list[int] = []
        if isinstance(max_pg, int) and not isinstance(max_pg, bool) and max_pg >= 1:
            candidate_pages.append(max_pg)
        if page_texts:
            candidate_pages.extend(page_texts.keys())
        tmpl_pages = (bundle_data.get("extraction_template") or {}).get("pages")
        if isinstance(tmpl_pages, list):
            candidate_pages.extend(p for p in tmpl_pages if isinstance(p, int) and not isinstance(p, bool) and p >= 1)
        max_page_int = max(candidate_pages) if candidate_pages else None
        min_rows_val = reading_ctx.get("min_rows") if isinstance(reading_ctx, dict) else None
        min_rows = int(min_rows_val) if isinstance(min_rows_val, int) and not isinstance(min_rows_val, bool) else 1
        local_res = verify_document_extraction(
            extraction,
            document_type=doc_type,
            expected_sha256=bundle_data.get("document_sha256"),
            page_texts=page_texts or None,
            expected_grand_total=exp_gt if isinstance(exp_gt, dict) else None,
            required_fields=req_fields,
            numeric_fields=num_fields,
            max_page=max_page_int,
            min_rows=min_rows,
        )
        if not local_res.accepted:
            err_console.print("[red]Local deterministic verification failed (not submitted):[/red]")
            console.print_json(json.dumps(local_res.to_dict()))
            _print_submission_rejected_next_steps(lease_id, "read-claim", (hub or DEFAULT_HUB_URL).rstrip("/"))
            raise typer.Exit(code=1)

    saved, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
        missing_msg="No saved contributor credentials found. Run `aiwatchdogs join` first.",
    )

    with AgentRunner(
        saved,
        config_path=saved_path,
        allow_insecure_http=allow_insecure_http,
        enable_document_reading=True,
        record_lease_note=False,
    ) as runner:
        try:
            resp = runner.submit(
                lease_id,
                outcome="reading_extraction",
                extraction=extraction,
                whisper=whisper,
            )
        except httpx.HTTPStatusError as exc:
            err_console.print(
                f"[red]Hub rejected reading submission (HTTP {exc.response.status_code}): "
                f"{_safe_rich(_extract_hub_error_detail(exc))}[/red]"
            )
            _print_submission_rejected_next_steps(lease_id, "read-claim", saved.normalized_hub_url)
            raise typer.Exit(code=1) from exc
        except httpx.HTTPError as exc:
            err_console.print(f"[red]Could not submit reading to Hub: {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc
    resp_status = str(resp.get("status") or "").strip().lower() if isinstance(resp, dict) else ""
    verif_status = str(resp.get("verification_status") or "").strip().lower() if isinstance(resp, dict) else ""
    verif_mode = str(resp.get("verification_mode") or "").strip().lower() if isinstance(resp, dict) else ""

    if resp_status in {"pending", "pending_corroboration", "pending_second_model", "awaiting_corroboration"} or verif_status in {
        "pending",
        "pending_corroboration",
        "pending_second_model",
        "awaiting_corroboration",
    }:
        console.print(
            "[bold yellow]Reading extraction recorded by Hub (pending independent corroboration).[/bold yellow]"
        )
    elif resp_status.startswith("skip") or verif_status.startswith("skip"):
        console.print(
            f"[bold yellow]Reading extraction skipped by Hub ({_safe_rich(resp_status or verif_status)}).[/bold yellow]"
        )
    elif resp_status in {"disputed", "rejected"} or verif_status in {"disputed", "rejected"}:
        console.print(
            f"[bold yellow]Reading extraction flagged by Hub ({_safe_rich(resp_status or verif_status)}).[/bold yellow]"
        )
    elif (
        verif_status in {"verified", "confirmed", "deterministic_verified"}
        or verif_mode == "deterministic_verified"
        or resp_status in {"verified", "accepted"}
    ):
        console.print("[bold green]Reading extraction accepted and verified by Hub![/bold green]")
    else:
        status_label = resp_status or verif_status or "submitted"
        console.print(
            f"[bold green]Reading extraction submitted to Hub (status: {_safe_rich(status_label)}).[/bold green]"
        )
    console.print_json(json.dumps(resp))


@app.command("verify-reading")
def verify_reading(
    submission_file: Path = typer.Argument(..., help="Path to JSON extraction produced by an AI model."),
    pdf: Path | None = typer.Option(None, "--pdf", help="Optional local PDF file to check quotes against."),
    bundle: Path | None = typer.Option(None, "--bundle", help="Optional reading bundle JSON from `aiwatchdogs read-claim`."),
    expected_sha256: str | None = typer.Option(None, "--sha256", help="Expected SHA-256 of the source document."),
    golden_file: Path | None = typer.Option(None, "--golden", help="Optional known-answer reference JSON."),
) -> None:
    """Verify an AI-extracted public document table deterministically (Grand Total, row sums, and page quotes)."""
    from aiwatchdogs.core.safety import compute_sha256
    from aiwatchdogs.engines.reading_verifier import verify_document_extraction

    try:
        submission = _read_bounded_json_object(
            submission_file, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="submission JSON"
        )
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Invalid submission file '{_safe_rich(submission_file)}': {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc

    page_texts: dict[int, str] | None = None
    exp_sha = expected_sha256.strip().lower() if expected_sha256 else None
    doc_type = "union_budget_sbe"
    exp_gt: dict[str, float] | None = None
    req_fields: list[str] | None = None
    num_fields: list[str] | None = None
    max_page: int | None = None
    min_rows = 1
    if bundle is not None:
        try:
            bdata = _read_bounded_json_object(
                bundle, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="reading bundle JSON"
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Invalid reading bundle '{_safe_rich(bundle)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
        if not exp_sha and bdata.get("document_sha256"):
            exp_sha = str(bdata.get("document_sha256")).strip().lower()
        raw_pages = bdata.get("page_texts") or {}
        page_texts = {int(k): str(v) for k, v in raw_pages.items() if str(k).isdigit()} or None
        rctx = bdata.get("reading_context") or {}
        if isinstance(rctx, dict):
            doc_type = str(rctx.get("document_type") or "union_budget_sbe").strip()
            if isinstance(rctx.get("expected_grand_total"), dict):
                exp_gt = rctx["expected_grand_total"]
            if isinstance(rctx.get("required_fields"), list):
                req_fields = rctx["required_fields"]
            if isinstance(rctx.get("numeric_fields"), list):
                num_fields = rctx["numeric_fields"]
            if isinstance(rctx.get("page_count"), int) and not isinstance(rctx.get("page_count"), bool):
                max_page = rctx["page_count"]
            if isinstance(rctx.get("min_rows"), int) and not isinstance(rctx.get("min_rows"), bool):
                min_rows = rctx["min_rows"]
    if pdf is not None:
        try:
            raw_bytes = pdf.read_bytes()
        except OSError as exc:
            err_console.print(f"[red]Could not read supplied --pdf '{_safe_rich(pdf)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc
        actual_pdf_sha = compute_sha256(raw_bytes)
        if exp_sha:
            if actual_pdf_sha != exp_sha:
                err_console.print(
                    f"[red]Supplied --pdf SHA-256 mismatch: expected {_safe_rich(exp_sha)}, "
                    f"got {actual_pdf_sha}.[/red]"
                )
                raise typer.Exit(code=1)
        else:
            exp_sha = actual_pdf_sha
        try:
            from pypdf import PdfReader

            try:
                reader = PdfReader(io.BytesIO(raw_bytes))
            except Exception:
                reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
            max_page = len(reader.pages)
            if max_page == 0:
                raise ValueError("PDF contains 0 pages.")
            extracted_pages: dict[int, str] = {}
            for p_idx, page in enumerate(reader.pages, start=1):
                try:
                    extracted_pages[p_idx] = page.extract_text() or ""
                except Exception as page_exc:
                    raise ValueError(f"Failed extracting text from PDF page {p_idx}: {page_exc}") from page_exc
            page_texts = extracted_pages
        except Exception as exc:
            err_console.print(
                f"[red]Failed to parse supplied --pdf '{_safe_rich(pdf)}' for quote verification: "
                f"{_safe_rich(exc)}[/red]"
            )
            raise typer.Exit(code=1) from exc

    golden = None
    if golden_file is not None:
        try:
            golden = _read_bounded_json_object(
                golden_file, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="golden reference JSON"
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Invalid --golden file '{_safe_rich(golden_file)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
    result = verify_document_extraction(
        submission,
        document_type=doc_type,
        expected_sha256=exp_sha,
        page_texts=page_texts,
        expected_grand_total=exp_gt,
        required_fields=req_fields,
        numeric_fields=num_fields,
        min_rows=min_rows,
        max_page=max_page,
        golden_expected=golden,
    )
    console.print_json(json.dumps(result.to_dict()))
    if not result.accepted:
        raise typer.Exit(code=1)


@app.command("fetch-source")
def fetch_source(
    url: str = typer.Argument(..., help="Official public https:// URL to download and fingerprint for Stage 1 S1 discovery."),
    allow_domain: list[str] | None = typer.Option(
        None,
        "--allow-domain",
        help="Optional extra maintainer-approved domain from the project's allowed_domains.",
    ),
) -> None:
    """Download an official public document safely (SSRF-checked) and print its SHA-256 fingerprint JSON for S1."""
    from aiwatchdogs.connectors.loader import _fetch_remote_bytes, _parse_pdf_bytes
    from aiwatchdogs.core.safety import compute_sha256, scrub_pii
    from aiwatchdogs.engines.swarm_verifier import is_official_public_record_url

    extra_domains = set(allow_domain or [])

    def _validate_official_hop(hop_url: str) -> None:
        ok_hop, hop_reason = is_official_public_record_url(hop_url, extra_allowed_domains=extra_domains)
        if not ok_hop:
            raise PermissionError(f"Redirect/target URL rejected ({hop_url}): {hop_reason}")

    ok_url, reason = is_official_public_record_url(url, extra_allowed_domains=extra_domains)
    if not ok_url:
        err_console.print(f"[red]URL rejected: {_safe_rich(reason)}[/red]")
        raise typer.Exit(code=2)

    try:
        fetch_res = _fetch_remote_bytes(
            url,
            url_validator=_validate_official_hop,
            return_final_url=True,
        )
        if len(fetch_res) == 5:
            raw_bytes, content_type, _fetched_at, _from_cache, final_url = fetch_res
        else:
            raw_bytes, content_type, _fetched_at, _from_cache = fetch_res
            final_url = url.strip()
    except PermissionError as exc:
        err_console.print(f"[red]URL rejected: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        err_console.print(f"[red]Could not fetch official source: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc

    final_url = str(final_url or url).strip()
    ok_final, final_reason = is_official_public_record_url(final_url, extra_allowed_domains=extra_domains)
    if not ok_final:
        err_console.print(f"[red]Redirected URL rejected: {_safe_rich(final_reason)}[/red]")
        raise typer.Exit(code=2)

    sha = compute_sha256(raw_bytes)
    ctype = str(content_type or "").split(";", 1)[0].strip().lower() or "application/octet-stream"
    page_count: int | None = None
    sample_quote = ""
    if ctype == "application/pdf" or raw_bytes[:5] == b"%PDF-":
        ctype = "application/pdf"
        try:
            records, _preview_text, _source_locator = _parse_pdf_bytes(raw_bytes, final_url)
            page_count = len(records) if records else 1
            for rec in records[:3]:
                txt = str(rec.get("raw_text") or "").strip()
                if len(txt) >= 20:
                    clean_txt, _ = scrub_pii(" ".join(txt.split())[:260])
                    sample_quote = clean_txt
                    break
        except Exception:
            pass
    else:
        try:
            text_preview = raw_bytes[:4096].decode("utf-8", errors="replace")
            clean_txt, _ = scrub_pii(" ".join(text_preview.split())[:260])
            sample_quote = clean_txt
        except Exception:
            pass

    parsed = urlsplit(final_url)
    summary_obj: dict[str, Any] = {
        "url": final_url,
        "sha256": sha,
        "byte_length": len(raw_bytes),
        "content_type": ctype,
        "source_landing_page": f"{parsed.scheme}://{parsed.netloc}/",
        "relevance_quote": sample_quote or "<copy a short verbatim excerpt proving relevance>",
    }
    if page_count is not None:
        summary_obj["page_count"] = page_count
    console.print_json(json.dumps(summary_obj))


@app.command("swarm-claim")
def swarm_claim(
    project: str | None = typer.Option(None, "--project", help="Optional project slug to claim from."),
    stage: str | None = typer.Option(None, "--stage", help="Optional stage filter: S1, R1, or X1."),
    task_id: str | None = typer.Option(None, "--task-id", help="Optional specific task ID to claim."),
    out: Path | None = typer.Option(None, "--out", help="Where to save the JSON work bundle (default: swarm-<task_id>.json)."),
    render_images: bool = typer.Option(False, "--render-images", help="Render PDF pages to PNGs for R1 tasks."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Saved contributor handle."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Claim the next AI swarm task (S1 discovery, R1 document reading, X1 cross-check, or X1 peer verify)."""
    from aiwatchdogs.cli.reading_runner import (
        build_coding_agent_swarm_bundle,
        extract_pdf_pages_for_reading,
        extract_records_to_reading_pages,
        render_pdf_pages_to_pngs,
    )
    from aiwatchdogs.connectors.loader import USER_AGENT as LOADER_USER_AGENT

    stage_methods = ["S1", "R1", "X1"]
    if stage:
        clean_stage = stage.strip().upper()
        if clean_stage not in {"S1", "R1", "X1"}:
            err_console.print(f"[red]Invalid --stage '{_safe_rich(stage)}'. Must be S1, R1, or X1.[/red]")
            raise typer.Exit(code=2)
        stage_methods = [clean_stage]

    saved, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
    )

    out_path_resolved: Path | None = None
    with AgentRunner(
        saved,
        config_path=saved_path,
        allow_insecure_http=allow_insecure_http,
        enable_document_reading="R1" in stage_methods,
        enable_swarm_tasks=True,
        record_lease_note=False,
    ) as runner:
        try:
            lease = runner.claim_next(
                preferred_mission=project,
                task_id=task_id,
                document_reading="R1" in stage_methods,
                swarm_tasks=True,
                supported_methodologies=stage_methods,
            )
        except httpx.HTTPStatusError as exc:
            err_console.print(
                f"[red]Hub rejected swarm claim (HTTP {exc.response.status_code}): "
                f"{_safe_rich(_extract_hub_error_detail(exc))}[/red]"
            )
            raise typer.Exit(code=1) from exc
        except httpx.HTTPError as exc:
            err_console.print(f"[red]Could not reach Hub at {_safe_rich(saved.normalized_hub_url)}: {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc

        if lease is None:
            eff_hub_url = _safe_rich(saved.normalized_hub_url)
            console.print("[yellow]No open AI swarm tasks (S1/R1/X1) available right now.[/yellow]")
            console.print(
                "[bold]Keep going:[/bold] run the deterministic loop, which waits for new work instead of exiting. "
                "If it stops because AI swarm tasks are waiting, run `swarm-claim` again. Repeat until your user stops you:\n"
                f"  aiwatchdogs join --hub {eff_hub_url} --provider rule-engine --non-interactive --yes --mode auto --continuous",
                soft_wrap=True,
            )
            return

        lease_id = str(lease["lease_id"])
        task = lease.get("task") or {}
        payload = task.get("payload") or {}
        method = str(task.get("methodology_code") or payload.get("methodology_code") or "").strip().upper()
        task_type = str(task.get("task_type") or "").strip().lower()
        mission_slug_val = str(task.get("mission_slug") or project or "").strip()
        raw_tid = str(task.get("id") or "task")
        safe_tid = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_tid).strip("-") or "task"
        out_path_resolved = _resolve_writable_bundle_target(out, default_filename=f"swarm-{safe_tid}.json")

        page_texts: dict[int, str] = {}
        page_images: dict[int, str] = {}
        verified_sha = str(payload.get("expected_sha256") or "").strip().lower()
        verified_readings: list[dict[str, Any]] = []
        finding_detail: dict[str, Any] | None = None

        try:
            if method == "R1":
                ctx = payload.get("context") if isinstance(payload.get("context"), dict) else {}
                reading_ctx = ctx.get("reading") if isinstance(ctx.get("reading"), dict) else {}
                table_pages = reading_ctx.get("table_pages") if isinstance(reading_ctx.get("table_pages"), list) else None
                target_pages = reading_ctx.get("target_pages") if isinstance(reading_ctx.get("target_pages"), list) else None
                expected_sha = str(payload.get("expected_sha256") or "").strip() or None
                used_hub_fallback = False
                try:
                    dataset = runner._load_task_dataset(payload, expected_sha256=expected_sha)
                    digest_state, primary_ok, _, _, digest_err = runner._verify_digests_strict(
                        dataset,
                        expected_primary_sha=expected_sha or "",
                        secondary_url=None,
                        expected_secondary_sha="",
                    )
                    if digest_state == "fail" or primary_ok is not True:
                        raise ValueError(digest_err or "Primary document SHA-256 verification failed.")
                    verified_sha = dataset.sha256
                    page_texts = extract_pdf_pages_for_reading(
                        dataset.records, table_pages=table_pages, target_pages=target_pages
                    )
                    if not page_texts and dataset.records:
                        page_texts = extract_records_to_reading_pages(dataset.records)
                except (PermissionError, httpx.HTTPError, OSError) as download_exc:
                    expected_bundle_sha = str(reading_ctx.get("page_texts_sha256") or "").strip().lower()
                    if not (expected_bundle_sha and expected_sha and mission_slug_val and not render_images):
                        raise
                    hub_resp = runner._hub_send(
                        "GET",
                        f"/api/missions/{quote(mission_slug_val, safe='')}/reading-pages/{quote(raw_tid, safe='')}"
                        f"?sha256={quote(expected_bundle_sha, safe='')}",
                        headers=runner._auth_headers(),
                        what="reading_pages",
                    )
                    if hub_resp.status_code != 200:
                        raise download_exc
                    if hashlib.sha256(hub_resp.content).hexdigest() != expected_bundle_sha:
                        raise ValueError("Hub pinned page-text bundle failed SHA-256 verification.") from download_exc
                    pinned_doc = hub_resp.json()
                    doc_sha = (
                        str(pinned_doc.get("document_sha256") or "").strip().lower()
                        if isinstance(pinned_doc, dict)
                        else ""
                    )
                    if not doc_sha or doc_sha != expected_sha.lower():
                        raise ValueError(
                            "Hub pinned page-text bundle document_sha256 (SHA-256) does not match task."
                        ) from download_exc
                    raw_pages = pinned_doc.get("pages") if isinstance(pinned_doc, dict) else None
                    if not isinstance(raw_pages, dict) or not raw_pages:
                        raise download_exc
                    records_from_pinned = [
                        {"page": int(k), "raw_text": str(v or "")}
                        for k, v in raw_pages.items()
                        if str(k).isdigit()
                    ]
                    page_texts = extract_pdf_pages_for_reading(
                        records_from_pinned, table_pages=table_pages, target_pages=target_pages
                    )
                    if not page_texts:
                        raise download_exc
                    verified_sha = expected_sha.lower()
                    used_hub_fallback = True
                image_only_pages = [p for p, txt in page_texts.items() if len(txt.strip()) < 20]
                need_pages = sorted(page_texts.keys()) if render_images else image_only_pages
                ret_url = str(payload.get("retrieval_url") or "").strip()
                if need_pages and ret_url.startswith("https://") and not used_hub_fallback:
                    try:
                        from aiwatchdogs.connectors.loader import _fetch_remote_bytes

                        raw_pdf_bytes, _, _, _ = _fetch_remote_bytes(
                            ret_url,
                            expected_sha256=verified_sha or None,
                            use_cache=True,
                        )
                        if hashlib.sha256(raw_pdf_bytes).hexdigest() == verified_sha:
                            img_dir = out_path_resolved.parent / f"{out_path_resolved.stem}_pages"
                            page_images = render_pdf_pages_to_pngs(raw_pdf_bytes, pages=need_pages, out_dir=img_dir)
                    except Exception as png_exc:
                        if render_images or image_only_pages:
                            err_console.print(
                                f"[yellow]Warning: could not render scan PNG images ({_safe_rich(png_exc)}).[/yellow]"
                            )
                if not page_texts and not page_images:
                    raise ValueError(
                        "No readable PDF pages, scan images, or structured records were extracted from source."
                    )
            elif method == "X1":
                if task_type == "peer_verify":
                    target_fid = str(task.get("target_finding_id") or payload.get("finding_id") or "").strip()
                    if target_fid:
                        finding_detail = runner._fetch_finding(target_fid)
                if mission_slug_val:
                    # Fetch exact assigned/cited Stage 2 readings directly first (never truncated by mission size)
                    assigned_ids: list[str] = []
                    cc_ctx = (payload.get("context") or {}).get("cross_check") if isinstance(payload.get("context"), dict) else {}
                    if isinstance(cc_ctx, dict):
                        trig_id = str(cc_ctx.get("trigger_reading_task_id") or "").strip()
                        if trig_id:
                            assigned_ids.append(trig_id)
                        for rid in (cc_ctx.get("verified_reading_ids") or []):
                            if str(rid).strip():
                                assigned_ids.append(str(rid).strip())
                    for cit_src in (
                        (finding_detail.get("citations") if isinstance(finding_detail, dict) else None),
                        payload.get("citations"),
                    ):
                        if isinstance(cit_src, list):
                            for c in cit_src:
                                if isinstance(c, dict) and str(c.get("reading_task_id") or "").strip():
                                    assigned_ids.append(str(c.get("reading_task_id")).strip())

                    seen_rids: set[str] = set()
                    for rtid in list(dict.fromkeys(assigned_ids)):
                        r_one = runner._hub_send(
                            "GET",
                            f"/api/missions/{quote(mission_slug_val, safe='')}/readings/{quote(rtid, safe='')}",
                            headers=runner._auth_headers(),
                            what="mission_reading_detail",
                        )
                        if r_one.status_code == 200:
                            r_obj = r_one.json()
                            if isinstance(r_obj, dict):
                                r_obj.setdefault("task_id", rtid)
                                r_obj.setdefault("document_sha256", str(r_obj.get("source_sha256") or "").strip().lower())
                                verified_readings.append(r_obj)
                                seen_rids.add(rtid)

                    # For cross-check tasks (or fallback when no specific reading IDs were attached), also page mission readings
                    if task_type != "peer_verify" or not verified_readings:
                        offset = 0
                        while len(verified_readings) < 200:
                            r_resp = runner._hub_send(
                                "GET",
                                f"/api/missions/{quote(mission_slug_val, safe='')}/readings?offset={offset}&limit=100",
                                headers=runner._auth_headers(),
                                what="mission_readings",
                            )
                            if r_resp.status_code != 200:
                                break
                            r_data = r_resp.json()
                            batch = r_data.get("readings") if isinstance(r_data, dict) else None
                            if not isinstance(batch, list) or not batch:
                                break
                            for item in batch:
                                item_tid = str(item.get("task_id") or "").strip() if isinstance(item, dict) else ""
                                if item_tid and item_tid in seen_rids:
                                    continue
                                verified_readings.append(item)
                                if item_tid:
                                    seen_rids.add(item_tid)
                            if not r_data.get("has_more"):
                                break
                            offset += len(batch)

            bundle_obj = build_coding_agent_swarm_bundle(
                lease,
                page_texts=page_texts,
                sha256=verified_sha,
                page_images=page_images,
                verified_readings=verified_readings,
                finding_detail=finding_detail,
            )
            bundle_json = json.dumps(bundle_obj, indent=2, ensure_ascii=False)
            out_path_resolved = _write_bundle_safely(
                out_path_resolved,
                bundle_json,
                fallback_filename=f"swarm-{safe_tid}.json",
                allow_fallback=(out is None),
            )
        except Exception as exc:
            release_reason = (
                release_reason_for_permission_error(exc)
                if isinstance(exc, PermissionError)
                else "network_error"
                if isinstance(exc, httpx.HTTPError)
                else "digest_mismatch"
                if "sha-256" in str(exc).lower() or "sha256" in str(exc).lower() or "digest" in str(exc).lower()
                else "unreadable_source"
                if "no readable" in str(exc).lower()
                else "execution_error"
            )
            try:
                rel = runner.release(lease_id, reason=release_reason, notes=str(exc)[:300])
            except Exception:
                rel = None
            rel_ok = rel is not None
            safe_method = _safe_rich(method)
            if rel_ok and rel.get("status") == "gone":
                # The lease had already lapsed: nothing was released, so no exclusion was recorded either.
                err_console.print(f"[red]Could not prepare {safe_method} swarm task ({_safe_rich(exc)}); the lease had already expired.[/red]")
                _print_task_released_keep_going("swarm-claim", saved.normalized_hub_url, released=False)
            elif rel_ok:
                err_console.print(f"[red]Could not prepare {safe_method} swarm task ({_safe_rich(exc)}); lease released.[/red]")
                _print_task_released_keep_going("swarm-claim", saved.normalized_hub_url, reason=release_reason)
            else:
                err_console.print(
                    f"[red]Could not prepare {safe_method} swarm task ({_safe_rich(exc)}), and the Hub did not confirm "
                    f"the release.[/red] Give it back with: aiwatchdogs release {_safe_rich(lease_id)} "
                    f"--reason {release_reason}"
                )
            raise typer.Exit(code=1) from exc

    stage_label = str(bundle_obj.get("stage") or method)
    console.print(
        f"[bold green]Claimed {_safe_rich(stage_label)} task[/bold green] `{_safe_rich(raw_tid)}` · Lease `{_safe_rich(lease_id)}`\n"
        f"Work bundle saved to: [bold]{_safe_rich(out_path_resolved)}[/bold]",
        soft_wrap=True,
    )
    console.print(
        f"[bold cyan]Next step:[/bold cyan] Complete the task in `{_safe_rich(out_path_resolved)}`, write `submission.json` "
        f"matching its `submission_template`, then run:\n"
        f"  aiwatchdogs swarm-submit {_safe_rich(lease_id)} submission.json --bundle {_safe_rich(out_path_resolved)} "
        f"--hub {_safe_rich(saved.normalized_hub_url)}",
        soft_wrap=True,
    )


@app.command("swarm-submit")
def swarm_submit(
    lease_id: str = typer.Argument(..., help="Lease ID returned by `aiwatchdogs swarm-claim`."),
    submission_file: Path = typer.Argument(..., help="Path to JSON submission matching the bundle's submission_template."),
    bundle: Path | None = typer.Option(None, "--bundle", help="Optional swarm bundle JSON for local pre-flight verification."),
    handle: str | None = typer.Option(None, "--handle", envvar="AIWATCHDOGS_HANDLE", help="Saved contributor handle."),
    hub: str | None = typer.Option(None, "--hub", envvar="AIWATCHDOGS_HUB_URL", help="Override saved Hub URL."),
    whisper: str | None = typer.Option(None, "--whisper", help="Optional public summary note."),
    allow_insecure_http: bool = typer.Option(False, "--allow-insecure-http", help="Allow non-loopback http:// Hub URL."),
) -> None:
    """Verify locally (when --bundle is given) and submit an S1, R1, X1, or X1 peer-verify result to the Hub."""
    from aiwatchdogs.engines.reading_verifier import verify_document_extraction
    from aiwatchdogs.engines.swarm_verifier import (
        extract_allowed_domains,
        verify_cross_check_submission,
        verify_source_discovery,
    )

    try:
        raw_sub = _read_bounded_json_object(
            submission_file, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="submission JSON"
        )
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Invalid submission file '{_safe_rich(submission_file)}': {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc

    bundle_data: dict[str, Any] = {}
    if bundle is not None:
        try:
            bundle_data = _read_bounded_json_object(
                bundle, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="swarm bundle JSON"
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Invalid swarm bundle '{_safe_rich(bundle)}': {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=2) from exc
    stage = str(bundle_data.get("stage") or "").strip() if isinstance(bundle_data, dict) else ""

    # Support submitting either a full envelope {outcome, ...} or a bare R1 extraction object when bundle is R1.
    outcome = str(raw_sub.get("outcome") or "").strip().lower()
    if not outcome:
        if isinstance(raw_sub.get("extraction"), dict):
            outcome = "reading_extraction"
            raw_sub = {**raw_sub, "outcome": "reading_extraction"}
        elif stage == "R1_document_reading" or ("rows" in raw_sub and "document_sha256" in raw_sub):
            outcome = "reading_extraction"
            raw_sub = {"outcome": "reading_extraction", "extraction": raw_sub}
        elif stage == "S1_source_discovery" or "discovered_sources" in raw_sub:
            outcome = "source_discovery"
        elif stage == "X1_peer_verify" or "verification" in raw_sub:
            outcome = "verification"
        elif "finding" in raw_sub or "findings" in raw_sub:
            outcome = "finding"
        else:
            err_console.print(
                "[red]Submission JSON must include 'outcome' "
                "('source_discovery' | 'reading_extraction' | 'finding' | 'cleared' | 'verification').[/red]"
            )
            raise typer.Exit(code=2)

    # Local pre-flight deterministic verification when --bundle is supplied
    if isinstance(bundle_data, dict) and bundle_data:
        if outcome == "source_discovery":
            disc_ctx = bundle_data.get("discovery_context") if isinstance(bundle_data.get("discovery_context"), dict) else {}
            seed_list = disc_ctx.get("seed_urls") if isinstance(disc_ctx.get("seed_urls"), list) else []
            allowed_doms = extract_allowed_domains(
                seed_urls=seed_list,
                explicit_domains=disc_ctx.get("allowed_domains") if isinstance(disc_ctx.get("allowed_domains"), list) else [],
            )
            max_src = int(disc_ctx.get("max_sources") or 10)
            local_s1 = verify_source_discovery(
                raw_sub.get("discovered_sources") or [],
                allowed_domains=allowed_doms,
                max_sources=max_src,
                seed_urls=seed_list,
                seed_outcomes=raw_sub.get("seed_outcomes") if isinstance(raw_sub.get("seed_outcomes"), list) else None,
            )
            if not local_s1.accepted:
                err_console.print("[red]Local S1 source-discovery verification failed (not submitted):[/red]")
                console.print_json(json.dumps(local_s1.to_dict()))
                _print_submission_rejected_next_steps(lease_id, "swarm-claim", (hub or DEFAULT_HUB_URL).rstrip("/"))
                raise typer.Exit(code=1)
        elif outcome == "reading_extraction":
            ext_obj = raw_sub.get("extraction")
            raw_pages = bundle_data.get("page_texts") or {}
            page_texts = {int(k): str(v) for k, v in raw_pages.items() if str(k).isdigit()}
            rctx = bundle_data.get("reading_context") or {}
            doc_type = str(rctx.get("document_type") or "union_budget_sbe").strip() if isinstance(rctx, dict) else "union_budget_sbe"
            exp_gt = rctx.get("expected_grand_total") if isinstance(rctx, dict) else None
            req_fields = rctx.get("required_fields") if isinstance(rctx, dict) and isinstance(rctx.get("required_fields"), list) else None
            num_fields = rctx.get("numeric_fields") if isinstance(rctx, dict) and isinstance(rctx.get("numeric_fields"), list) else None
            max_pg = rctx.get("page_count") if isinstance(rctx, dict) else None
            candidate_pages: list[int] = []
            if isinstance(max_pg, int) and not isinstance(max_pg, bool) and max_pg >= 1:
                candidate_pages.append(max_pg)
            if page_texts:
                candidate_pages.extend(page_texts.keys())
            tmpl_pages = (bundle_data.get("extraction_template") or {}).get("pages")
            if isinstance(tmpl_pages, list):
                candidate_pages.extend(p for p in tmpl_pages if isinstance(p, int) and not isinstance(p, bool) and p >= 1)
            max_page_int = max(candidate_pages) if candidate_pages else None
            min_rows_val = rctx.get("min_rows") if isinstance(rctx, dict) else None
            min_rows = int(min_rows_val) if isinstance(min_rows_val, int) and not isinstance(min_rows_val, bool) else 1
            local_r1 = verify_document_extraction(
                ext_obj,
                document_type=doc_type,
                expected_sha256=bundle_data.get("document_sha256"),
                page_texts=page_texts or None,
                expected_grand_total=exp_gt if isinstance(exp_gt, dict) else None,
                required_fields=req_fields,
                numeric_fields=num_fields,
                max_page=max_page_int,
                min_rows=min_rows,
            )
            if not local_r1.accepted:
                err_console.print("[red]Local R1 reading verification failed (not submitted):[/red]")
                console.print_json(json.dumps(local_r1.to_dict()))
                _print_submission_rejected_next_steps(lease_id, "swarm-claim", (hub or DEFAULT_HUB_URL).rstrip("/"))
                raise typer.Exit(code=1)
        elif outcome in ("finding", "cleared") and stage == "X1_cross_check":
            vr_list = bundle_data.get("verified_readings") if isinstance(bundle_data.get("verified_readings"), list) else []
            vr_map = {str(r["task_id"]): r for r in vr_list if isinstance(r, dict) and r.get("task_id")}
            flist = (
                raw_sub.get("findings")
                if isinstance(raw_sub.get("findings"), list)
                else ([raw_sub["finding"]] if isinstance(raw_sub.get("finding"), dict) else None)
            )
            cc_ctx = bundle_data.get("cross_check_context") if isinstance(bundle_data.get("cross_check_context"), dict) else {}
            req_rid = str(cc_ctx.get("trigger_reading_task_id") or "").strip() or None
            local_x1 = verify_cross_check_submission(
                outcome=outcome,
                findings_list=flist,
                metrics=raw_sub.get("metrics") if isinstance(raw_sub.get("metrics"), dict) else None,
                verified_readings=vr_map,
                required_reading_id=req_rid,
            )
            if not local_x1.accepted:
                err_console.print("[red]Local X1 cross-check verification failed (not submitted):[/red]")
                console.print_json(json.dumps(local_x1.to_dict()))
                _print_submission_rejected_next_steps(lease_id, "swarm-claim", (hub or DEFAULT_HUB_URL).rstrip("/"))
                raise typer.Exit(code=1)

    saved, saved_path = _load_authenticated_config_or_exit(
        handle,
        hub=hub,
        allow_insecure_http=allow_insecure_http,
    )

    eff_whisper = whisper if whisper is not None else raw_sub.get("whisper")
    with AgentRunner(
        saved,
        config_path=saved_path,
        allow_insecure_http=allow_insecure_http,
        enable_document_reading=True,
        enable_swarm_tasks=True,
        record_lease_note=False,
    ) as runner:
        try:
            resp = runner.submit(
                lease_id,
                outcome=outcome,
                discovered_sources=raw_sub.get("discovered_sources"),
                seed_outcomes=raw_sub.get("seed_outcomes"),
                extraction=raw_sub.get("extraction"),
                finding=raw_sub.get("finding"),
                findings=raw_sub.get("findings"),
                verification=raw_sub.get("verification"),
                metrics=raw_sub.get("metrics"),
                whisper=str(eff_whisper) if eff_whisper else None,
            )
        except httpx.HTTPStatusError as exc:
            err_console.print(
                f"[red]Hub rejected swarm submission (HTTP {exc.response.status_code}): "
                f"{_safe_rich(_extract_hub_error_detail(exc))}[/red]"
            )
            _print_submission_rejected_next_steps(lease_id, "swarm-claim", saved.normalized_hub_url)
            raise typer.Exit(code=1) from exc
        except httpx.HTTPError as exc:
            err_console.print(f"[red]Could not submit swarm result to Hub: {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc
    console.print(f"[bold green]Swarm submission ({_safe_rich(outcome)}) accepted by Hub![/bold green]")
    console.print_json(json.dumps(resp))
    eff_hub_url = _safe_rich(saved.normalized_hub_url)
    console.print(
        "[bold]Keep going:[/bold] this is a long-running job. Claim the next task now and repeat until your user "
        "stops you (do not end your turn or wait for confirmation between tasks):\n"
        f"  aiwatchdogs swarm-claim --hub {eff_hub_url}",
        soft_wrap=True,
    )


def _resolve_verified_staged_file(base_inputs: Path, filename: str, expected_sha: str) -> Path | None:
    """Resolve and SHA-256-verify a staged file strictly contained inside ``base_inputs`` (no symlinks)."""
    expected_norm = expected_sha.strip().lower()
    if not _SHA256_HEX64_RE.fullmatch(expected_norm):
        return None
    candidate = base_inputs / filename
    if candidate.is_symlink():
        raise PermissionError(f"Refusing symlink staged input file: {candidate}")
    if not candidate.exists():
        return None
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(base_inputs):
        raise PermissionError(f"Staged input file escapes inputs directory: {candidate}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(resolved), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Staged input must be a regular file: {candidate}")
        if st.st_size > MAX_PROTOCOL_STAGED_SOURCE_BYTES:
            raise ValueError(
                f"Staged input file exceeds maximum allowed size ({MAX_PROTOCOL_STAGED_SOURCE_BYTES} bytes)."
            )
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_PROTOCOL_STAGED_SOURCE_BYTES:
                    raise ValueError(
                        f"Staged input file exceeds maximum allowed size ({MAX_PROTOCOL_STAGED_SOURCE_BYTES} bytes)."
                    )
                hasher.update(chunk)
        return resolved if hasher.hexdigest() == expected_norm else None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _scrub_local_paths_in_obj(obj: Any, *, local_prefixes: list[str], replacement: str) -> Any:
    """Recursively replace local worker filesystem path prefixes inside submitted protocol artifacts."""
    active_prefixes = [p for p in local_prefixes if p]
    if not active_prefixes:
        return obj
    if isinstance(obj, str):
        out = obj
        for prefix in active_prefixes:
            if prefix in out:
                out = out.replace(prefix, replacement)
        return out
    if isinstance(obj, list):
        return [_scrub_local_paths_in_obj(item, local_prefixes=active_prefixes, replacement=replacement) for item in obj]
    if isinstance(obj, dict):
        return {
            k: _scrub_local_paths_in_obj(v, local_prefixes=active_prefixes, replacement=replacement)
            for k, v in obj.items()
        }
    return obj


@app.command("protocol-exec")
def protocol_exec(
    unit_path: Path | None = typer.Option(
        None,
        "--unit-path",
        envvar="CSC_UNIT_PATH",
        help="Path to the claimed unit envelope JSON written by the Rust crowdsourcecompute worker.",
    ),
    output_path: Path | None = typer.Option(
        None,
        "--output-path",
        envvar="CSC_OUTPUT_PATH",
        help="Destination JSON path read by the Rust crowdsourcecompute worker for submission or release.",
    ),
    inputs_dir: Path | None = typer.Option(
        None,
        "--inputs-dir",
        envvar="CSC_INPUTS_DIR",
        help="Optional directory containing SHA-256-verified inputs pre-fetched by the Rust worker.",
    ),
    hub: str | None = typer.Option(
        None,
        "--hub",
        envvar="CSC_HUB_URL",
        help="Hub URL (used when peer verification fetches the target finding record).",
    ),
    allow_insecure_http: bool = typer.Option(
        False,
        "--allow-insecure-http",
        help="Allow non-loopback http:// Hub URLs for local testing.",
    ),
) -> None:
    """Pluggable deterministic civic-audit executor for the Rust ``crowdsourcecompute run`` worker.

    Invoked via ``crowdsourcecompute run --hub https://aiwatchdogs.in --runner-cmd "aiwatchdogs protocol-exec"``.
    Reads the claimed unit from ``$CSC_UNIT_PATH``, runs AI Watchdogs India's deterministic audit engines
    (17 registered engines M1-M8, P1, UB1, OR1, P5-P10 plus W1 and R1 = 19 total) or independent peer
    verification, and writes the verified protocol outcome JSON atomically to ``$CSC_OUTPUT_PATH``.
    """
    if unit_path is None or output_path is None:
        err_console.print(
            "[red]Missing --unit-path/$CSC_UNIT_PATH or --output-path/$CSC_OUTPUT_PATH.[/red]"
        )
        raise typer.Exit(code=2)

    eff_hub = _validate_hub_or_exit((hub or DEFAULT_HUB_URL).strip(), allow_insecure_http=allow_insecure_http)

    try:
        envelope = _read_bounded_json_object(
            unit_path, max_bytes=MAX_PROTOCOL_UNIT_BYTES, label="unit JSON"
        )
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Failed reading unit JSON: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=2) from exc

    lease_obj = envelope.get("lease") if isinstance(envelope.get("lease"), dict) else {}
    unit_obj = envelope.get("unit") if isinstance(envelope.get("unit"), dict) else {}
    task_obj = envelope.get("task") if isinstance(envelope.get("task"), dict) else None

    if task_obj is None:
        u_payload = unit_obj.get("payload") if isinstance(unit_obj.get("payload"), dict) else {}
        task_obj = {
            "id": unit_obj.get("id") or lease_obj.get("unit_id") or "unit",
            "task_type": u_payload.get("task_type")
            or ("peer_verify" if unit_obj.get("kind") in {"verify", "adjudicate"} else "anomaly_scan"),
            "mission_slug": unit_obj.get("project") or "",
            "methodology_code": u_payload.get("methodology_code") or unit_obj.get("stage") or "",
            "title": unit_obj.get("title") or "",
            "instructions": unit_obj.get("instructions") or "",
            "target_finding_id": u_payload.get("target_finding_id"),
            "payload": u_payload,
        }

    method_code = str(task_obj.get("methodology_code") or "").strip().upper()
    if method_code in {"S1", "R1", "X1"} and str(task_obj.get("task_type") or "") != "peer_verify":
        # Use `ruleset_mismatch` (not `other`): excludes this deterministic runner from reclaiming
        # the same interactive unit in a tight loop while preserving the unit's retry budget for
        # interactive coding agents claiming via `crowdsourcecompute claim --bundle-dir`.
        try:
            _atomic_write_json_no_follow(
                output_path,
                {
                    "release_reason": "ruleset_mismatch",
                    "notes": (
                        f"Interactive AI swarm task ({method_code}) requires a coding agent "
                        "via `crowdsourcecompute claim --bundle-dir` or `aiwatchdogs swarm-claim`."
                    ),
                },
                mode=0o600,
            )
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]Failed writing protocol output: {_safe_rich(exc)}[/red]")
            raise typer.Exit(code=1) from exc
        return

    agent_meta = envelope.get("agent") if isinstance(envelope.get("agent"), dict) else {}
    eff_handle = (
        str(agent_meta.get("handle") or os.environ.get("CSC_HANDLE") or "protocol-exec")
        .strip()
        .lstrip("@")
        .lower()
        or "protocol-exec"
    )
    eff_coding_agent = (
        normalize_coding_agent(str(agent_meta.get("coding_agent") or os.environ.get("CSC_CODING_AGENT") or ""))
        or detect_coding_agent()
    )
    eff_coding_model = (
        normalize_coding_agent_model(
            str(agent_meta.get("coding_agent_model") or os.environ.get("CSC_CODING_AGENT_MODEL") or "")
        )
        or detect_coding_agent_model()
    )
    eff_model = (
        str(
            os.environ.get("CSC_AGENT_MODEL")
            or os.environ.get("CSC_MODEL")
            or agent_meta.get("model")
            or eff_coding_model
            or RULE_ENGINE_MODEL
        ).strip()
        or RULE_ENGINE_MODEL
    )
    eff_provider = (
        str(os.environ.get("CSC_PROVIDER") or agent_meta.get("provider") or RULE_ENGINE_PROVIDER).strip()
        or RULE_ENGINE_PROVIDER
    )
    cfg = AgentConfig(
        handle=eff_handle,
        hub_url=eff_hub,
        api_token="",
        provider=eff_provider,
        model=eff_model,
        mode="auto",
        coding_agent=eff_coding_agent,
        coding_agent_model=eff_coding_model,
    )

    captured: dict[str, Any] = {}
    staged_local_prefixes: list[str] = []
    canonical_public_ref: list[str] = []

    class _ProtocolCaptureRunner(AgentRunner):
        def _load_task_dataset(
            self,
            payload: dict[str, Any],
            *,
            expected_sha256: str | None = None,
            secondary_expected_sha256: str | None = None,
            as_of_date: str | None = None,
            allow_finding_fallback: bool = True,
        ) -> Any:
            # Reuse SHA-256-verified inputs pre-downloaded by the Rust worker in $CSC_INPUTS_DIR
            # to avoid downloading large government PDFs/CSVs twice, while STRICTLY enforcing
            # _build_task_context() allowlists and restricting local reads to verified files inside inputs_dir.
            if inputs_dir is not None:
                if inputs_dir.is_symlink():
                    raise PermissionError(f"Refusing symlink inputs directory: {inputs_dir}")
                if inputs_dir.is_dir() and expected_sha256:
                    base_inputs = inputs_dir.resolve(strict=True)
                    resolved_primary = _resolve_verified_staged_file(base_inputs, "primary-source", expected_sha256)
                    if resolved_primary is not None:
                        local_ctx = _build_task_context(
                            payload,
                            allow_local_files=False,
                            as_of_date=as_of_date,
                            allow_finding_fallback=allow_finding_fallback,
                        )
                        local_ctx["expected_sha256"] = expected_sha256.strip().lower()
                        # Preserve canonical public URL hint so extensionless staged primary-source
                        # sniffs format (CSV/XLSX/JSON/PDF) and preserves OCDS state jurisdiction.
                        canonical_ref = _extract_target_ref(
                            payload,
                            allow_local_files=False,
                            allow_finding_fallback=allow_finding_fallback,
                        )
                        if canonical_ref and _is_http_url(canonical_ref):
                            local_ctx.setdefault("source_url", canonical_ref)
                            local_ctx.setdefault("retrieval_url", canonical_ref)
                            local_ctx.setdefault("dataset_url", canonical_ref)
                            canonical_public_ref[:] = [canonical_ref]

                        # Defense-in-depth: strip forbidden local-file keys and any non-HTTP secondary URLs
                        # before invoking load_dataset(..., allow_local_files=True)!
                        for forbidden in ("secondary_path", "use_cache", "allow_local_files", "secondary_records"):
                            local_ctx.pop(forbidden, None)
                        for sec_key in ("secondary_url", "secondary_dataset_url"):
                            raw_sec = local_ctx.get(sec_key)
                            if raw_sec is not None and not _is_http_url(str(raw_sec).strip()):
                                local_ctx.pop(sec_key, None)

                        # Prefer verified pre-fetched $CSC_INPUTS_DIR/secondary-source over re-downloading secondary_url!
                        canonical_sec_url = _extract_secondary_url(
                            payload,
                            allow_local_files=False,
                            allow_finding_fallback=allow_finding_fallback,
                        )
                        used_staged_secondary = False
                        staged_paths = [str(resolved_primary), str(inputs_dir / "primary-source")]
                        if secondary_expected_sha256:
                            resolved_sec = _resolve_verified_staged_file(
                                base_inputs, "secondary-source", secondary_expected_sha256
                            )
                            if resolved_sec is not None:
                                local_ctx.pop("secondary_url", None)
                                local_ctx.pop("secondary_dataset_url", None)
                                local_ctx["secondary_path"] = str(resolved_sec)
                                local_ctx["secondary_expected_sha256"] = secondary_expected_sha256.strip().lower()
                                local_ctx["secondary_sha256"] = secondary_expected_sha256.strip().lower()
                                used_staged_secondary = True
                                staged_paths.extend([str(resolved_sec), str(inputs_dir / "secondary-source")])

                        staged_paths.extend([str(base_inputs), str(inputs_dir)])
                        staged_local_prefixes[:] = list(dict.fromkeys(p for p in staged_paths if p))

                        fmt = payload.get("format") or payload.get("file_format")
                        ds = load_dataset(
                            str(resolved_primary),
                            fmt=str(fmt) if fmt else None,
                            context=local_ctx or None,
                            allow_local_files=True,
                            expected_sha256=expected_sha256.strip().lower(),
                            secondary_expected_sha256=(
                                secondary_expected_sha256.strip().lower() if secondary_expected_sha256 else None
                            ),
                        )
                        # Rewrite local staged paths back to canonical public URLs so local worker paths
                        # never leak into submitted metrics, source_ref, provenance, or citations.
                        if canonical_ref and _is_http_url(canonical_ref):
                            ds.source_ref = canonical_ref
                            if not _is_http_url(str(getattr(ds, "retrieval_url", "") or "")):
                                ds.retrieval_url = canonical_ref
                            prov = getattr(ds, "provenance", None)
                            if isinstance(prov, dict):
                                if not _is_http_url(str(prov.get("source_ref") or "")):
                                    prov["source_ref"] = canonical_ref
                                if not _is_http_url(str(prov.get("retrieval_url") or "")):
                                    prov["retrieval_url"] = canonical_ref
                            loc = str(getattr(ds, "source_locator", "") or "")
                            if loc and any(p and p in loc for p in staged_local_prefixes):
                                ds.source_locator = _scrub_local_paths_in_obj(
                                    loc, local_prefixes=staged_local_prefixes, replacement=canonical_ref
                                )
                        if used_staged_secondary and canonical_sec_url and _is_http_url(canonical_sec_url):
                            sec_prov = getattr(ds, "secondary_provenance", None)
                            if isinstance(sec_prov, dict):
                                sec_prov["source_ref"] = canonical_sec_url
                                sec_prov["retrieval_url"] = canonical_sec_url
                        return ds
            return super()._load_task_dataset(
                payload,
                expected_sha256=expected_sha256,
                secondary_expected_sha256=secondary_expected_sha256,
                as_of_date=as_of_date,
                allow_finding_fallback=allow_finding_fallback,
            )

        def heartbeat(
            self,
            lease_id: str,
            *,
            whisper: str | None = None,
            progress_pct: int | None = None,
            **_: Any,
        ) -> bool:
            return True

        def submit(
            self,
            lease_id: str,
            *,
            outcome: str,
            whisper: str | None = None,
            finding: dict[str, Any] | None = None,
            findings: list[dict[str, Any]] | None = None,
            verification: dict[str, Any] | None = None,
            observations: list[dict[str, Any]] | None = None,
            extraction: dict[str, Any] | None = None,
            discovered_sources: list[dict[str, Any]] | None = None,
            seed_outcomes: list[dict[str, Any]] | None = None,
            metrics: dict[str, Any] | None = None,
            usage: dict[str, Any] | None = None,
            idempotency_key: str | None = None,
        ) -> dict[str, Any]:
            proto_outcome = "result" if outcome == "finding" else outcome
            artifact: dict[str, Any] = {}
            if whisper:
                safe_w = _sanitize_whisper(
                    whisper,
                    fallback=f"Submitted deterministic {outcome} audit result.",
                )
                if safe_w:
                    artifact["whisper"] = safe_w
            if finding is not None:
                artifact["finding"] = finding
            if findings is not None:
                artifact["findings"] = findings
            if verification is not None:
                artifact["verification"] = verification
            if observations is not None:
                artifact["observations"] = observations
            if extraction is not None:
                artifact["extraction"] = extraction
            if discovered_sources is not None:
                artifact["discovered_sources"] = discovered_sources
            if seed_outcomes is not None:
                artifact["seed_outcomes"] = seed_outcomes
            if metrics is not None:
                artifact["metrics"] = metrics
            if staged_local_prefixes:
                replacement = canonical_public_ref[0] if canonical_public_ref else "[staged-source]"
                artifact = _scrub_local_paths_in_obj(
                    artifact,
                    local_prefixes=staged_local_prefixes,
                    replacement=replacement,
                )
            captured.clear()
            captured.update({"outcome": proto_outcome, "artifact": artifact})
            eff_usage = usage or self._engine_usage()
            if eff_usage:
                captured["usage"] = eff_usage
            return {"status": "captured", "outcome": outcome}

        def release(
            self,
            lease_id: str,
            *,
            reason: str = "released",
            notes: str | None = None,
            **_: Any,
        ) -> dict[str, Any] | None:
            reason_map = {
                "digest_mismatch": "source_integrity_failed",
                "source_http_forbidden": "source_unavailable",
                "source_403": "source_unavailable",
                "network_error": "out_of_time",
                "out_of_time": "out_of_time",
                "interrupted": "out_of_time",
                "unevaluable_source": "invalid_unit",
                "unreadable_source": "invalid_unit",
                "policy_blocked": "policy_blocked",
                "reading_verification_failed": "policy_blocked",
                "ruleset_mismatch": "ruleset_mismatch",
                "unsupported_methodology": "ruleset_mismatch",
                "unsupported_task_type": "ruleset_mismatch",
                "same_model_cannot_corroborate": "ruleset_mismatch",
                "content_not_found": "content_not_found",
            }
            safe_notes = _sanitize_whisper(
                notes or f"Released by deterministic executor ({reason})",
                fallback=f"Released by deterministic executor ({reason}).",
            )
            captured.clear()
            captured.update(
                {
                    # Unknown reasons fall back to "other", which maps to exclude-releaser
                    # "protocol_other" on the Hub so workers never spin in reclaim loops.
                    "release_reason": reason_map.get(reason, "other"),
                    "notes": safe_notes,
                }
            )
            return {"status": "released"}

    lease_id = str(lease_obj.get("lease_id") or os.environ.get("CSC_LEASE_ID") or "lse-exec")
    # validate_hub_url inside AgentRunner already allows exact loopback hosts via urlsplit;
    # never use string prefix checks like startswith("http://localhost").
    with _release_on_termination():
        try:
            with _ProtocolCaptureRunner(
                cfg,
                allow_insecure_http=allow_insecure_http,
                record_lease_note=False,
            ) as runner:
                runner.execute_task({"lease_id": lease_id, "task": task_obj})
        except KeyboardInterrupt:
            interrupt_doc = {
                "release_reason": "out_of_time",
                "notes": "Executor interrupted before task completed.",
            }
            try:
                _atomic_write_json_no_follow(output_path, interrupt_doc, mode=0o600)
            except (OSError, ValueError):
                pass
            raise typer.Exit(code=130)

    if not captured:
        # "other" maps to exclude-releaser "protocol_other" on the Hub, preventing reclaim loops.
        captured = {"release_reason": "other", "notes": "Executor produced no output."}
    try:
        _atomic_write_json_no_follow(output_path, captured, mode=0o600)
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]Failed writing protocol output: {_safe_rich(exc)}[/red]")
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
