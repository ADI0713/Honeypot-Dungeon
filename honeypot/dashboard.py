"""Retro-arcade live terminal dashboard built with Rich."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Optional

from rich import box
from rich.align import Align
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from honeypot.telemetry import DashboardSnapshot, TelemetryManager


def _fmt_duration(seconds: float) -> str:
    secs = max(0, int(seconds))
    mins, rem = divmod(secs, 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours:02d}h {mins:02d}m {rem:02d}s"
    return f"{mins:02d}m {rem:02d}s"


def _fmt_clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def render_dashboard(
    snapshot: DashboardSnapshot,
    start_time: float,
    mode_label: str = "SERVER + ARCADE",
    listen_addr: Optional[str] = None,
) -> Layout:
    """Build the Rich Layout for a single dashboard frame."""
    uptime = _fmt_duration(time.time() - start_time)
    root = Layout()
    root.split_column(
        Layout(name="header", size=5),
        Layout(name="middle", ratio=3),
        Layout(name="feed", ratio=2),
    )
    root["middle"].split_row(
        Layout(name="active", ratio=1),
        Layout(name="leaderboard", ratio=1),
    )

    # Header Banner
    banner = Text()
    banner.append("  HONEYPOT DUNGEON ", style="bold black on bright_green")
    banner.append(" // ", style="dim white")
    banner.append("WARDEN ARCADE CONSOLE", style="bold bright_cyan")
    banner.append(f"   [{mode_label}]\n", style="bold yellow")
    status_line = (
        f"  STATUS: ONLINE"
        + (f" ({listen_addr})" if listen_addr else "")
        + f"   |   UPTIME: {uptime}"
        + f"   |   ACTIVE TRAPS: {snapshot.active_sessions_count}"
        + f"   |   TOTAL VICTIMS: {snapshot.total_sessions}"
        + f"   |   CMDS: {snapshot.total_commands}"
        + f"   |   CANARIES: {snapshot.total_canaries}"
        + f"   |   TRAPS: {snapshot.total_traps}"
    )
    banner.append(status_line, style="bright_white")
    root["header"].update(
        Panel(
            Align.left(banner),
            border_style="bright_magenta",
            box=box.DOUBLE,
            title="[bold bright_yellow]INSERT COIN TO DEFEND[/]",
        )
    )

    # Active Trapped Sessions Panel
    active_tbl = Table(
        expand=True,
        box=box.SIMPLE_HEAD,
        header_style="bold bright_cyan",
        show_edge=False,
    )
    active_tbl.add_column("IP", style="bright_white", no_wrap=True)
    active_tbl.add_column("USER", style="cyan", no_wrap=True)
    active_tbl.add_column("DEPTH", justify="right", style="bright_yellow")
    active_tbl.add_column("CMDS", justify="right", style="green")
    active_tbl.add_column("TRAPPED", justify="right", style="magenta")
    active_tbl.add_column("CHAMBER", style="dim white", overflow="ellipsis")

    if snapshot.active_sessions:
        for sess in snapshot.active_sessions:
            active_tbl.add_row(
                sess["ip_address"],
                sess["username"][:12],
                f"L{sess['max_depth_reached']}",
                str(sess["commands_count"]),
                _fmt_duration(sess["elapsed_sec"]),
                sess["current_cwd"],
            )
    else:
        active_tbl.add_row("[dim]--[/]", "[dim]Awaiting intruders...[/]", "-", "-", "-", "[dim]/home/admin[/]")

    root["active"].update(
        Panel(
            active_tbl,
            title="[bold bright_cyan]ACTIVE TRAPPED SESSIONS[/]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    # Hall of Shame Arcade Leaderboard Panel
    lb_tbl = Table(
        expand=True,
        box=box.SIMPLE_HEAD,
        header_style="bold bright_yellow",
        show_edge=False,
    )
    lb_tbl.add_column("RANK", style="bold bright_yellow", no_wrap=True)
    lb_tbl.add_column("ATTACKER IP", style="bright_white", no_wrap=True)
    lb_tbl.add_column("DEPTH", justify="right", style="cyan")
    lb_tbl.add_column("CANARY", justify="right", style="bright_red")
    lb_tbl.add_column("TIME", justify="right", style="magenta")
    lb_tbl.add_column("SCORE", justify="right", style="bold bright_green")

    rank_labels = ["1ST", "2ND", "3RD"]
    if snapshot.leaderboard:
        for idx, entry in enumerate(snapshot.leaderboard):
            rank = rank_labels[idx] if idx < 3 else f"{idx + 1}TH"
            lb_tbl.add_row(
                rank,
                entry["ip_address"],
                f"L{entry['max_depth']}",
                str(entry["total_canaries"]),
                _fmt_duration(entry["total_time_sec"]),
                f"{entry['score']:,}",
            )
    else:
        lb_tbl.add_row("---", "[dim]No high scores recorded yet[/]", "-", "-", "-", "0")

    root["leaderboard"].update(
        Panel(
            lb_tbl,
            title="[bold bright_yellow]HALL OF SHAME // HIGH SCORES[/]",
            border_style="bright_yellow",
            box=box.ROUNDED,
        )
    )

    # Live Command & Canary Feed Panel
    feed_tbl = Table(
        expand=True,
        box=box.SIMPLE,
        header_style="bold bright_green",
        show_edge=False,
    )
    feed_tbl.add_column("TIME", style="dim white", width=9, no_wrap=True)
    feed_tbl.add_column("IP", style="bright_white", width=16, no_wrap=True)
    feed_tbl.add_column("USER", style="cyan", width=10, no_wrap=True)
    feed_tbl.add_column("LVL", style="yellow", width=4, justify="right")
    feed_tbl.add_column("COMMAND", style="bright_green", overflow="ellipsis")
    feed_tbl.add_column("EVENT / ALERT", style="bold", width=28, overflow="ellipsis")

    if snapshot.recent_events:
        for ev in snapshot.recent_events:
            alert = Text("")
            if ev.get("canary_file"):
                alert = Text(f"CANARY: {ev['canary_file']}", style="bold bright_red")
            elif ev.get("trap_name"):
                alert = Text(f"TRAP: {ev['trap_name']}", style="bold yellow")
            else:
                alert = Text("explore", style="dim green")

            feed_tbl.add_row(
                _fmt_clock(ev["timestamp"]),
                ev["ip_address"],
                ev["username"][:10],
                f"L{ev['depth']}",
                ev["raw_command"][:64],
                alert,
            )
    else:
        feed_tbl.add_row("--:--:--", "--", "--", "-", "[dim]Listening for SSH probes...[/]", Text("idle", style="dim"))

    root["feed"].update(
        Panel(
            feed_tbl,
            title="[bold bright_green]LIVE ATTACKER FEED & CANARY TRIGGERS[/] [dim](Ctrl+C to exit)[/]",
            border_style="bright_green",
            box=box.ROUNDED,
        )
    )

    return root


async def run_dashboard(
    telemetry: TelemetryManager,
    stop_event: Optional[asyncio.Event] = None,
    mode_label: str = "ARCADE MONITOR",
    listen_addr: Optional[str] = None,
    refresh_interval: float = 0.5,
) -> None:
    """Run the auto-refreshing Rich Live arcade UI until interrupted or stop_event is set."""
    console = Console()
    start_time = time.time()
    initial = await telemetry.get_dashboard_snapshot()
    layout = render_dashboard(initial, start_time, mode_label=mode_label, listen_addr=listen_addr)

    with Live(layout, console=console, refresh_per_second=4, screen=True) as live:
        while stop_event is None or not stop_event.is_set():
            snapshot = await telemetry.get_dashboard_snapshot()
            live.update(
                render_dashboard(
                    snapshot,
                    start_time,
                    mode_label=mode_label,
                    listen_addr=listen_addr,
                )
            )
            await asyncio.sleep(refresh_interval)
