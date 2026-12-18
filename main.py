"""Unified CLI entrypoint for Honeypot Dungeon."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from typing import Optional

from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table

from honeypot import (
    DEFAULT_DB_PATH,
    DEFAULT_HOST,
    DEFAULT_HOST_KEY_PATH,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_MAX_ROOMS,
    DEFAULT_PORT,
    DEFAULT_WEB_HOST,
    DEFAULT_WEB_PORT,
)
from honeypot.dashboard import run_dashboard
from honeypot.server import HoneypotServerRunner
from honeypot.telemetry import TelemetryManager
from honeypot.web import WebDemoServer


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    # Pre-parse --env-file so .env overrides act as defaults for the remaining flags
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--env-file", default=".env")
    known, _ = pre.parse_known_args(argv)
    load_dotenv(known.env_file, override=False)

    parser = argparse.ArgumentParser(
        prog="honeypot-dungeon",
        description="Gamified SSH Honeypot Dungeon & Retro-Arcade Telemetry Dashboard",
    )
    parser.add_argument(
        "--mode",
        choices=("server", "dashboard", "web", "all", "summary"),
        default="all",
        help="Run mode: server, dashboard, web (browser demo UI + SSH), all (server + CLI dashboard), or summary.",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("HONEYPOT_HOST", DEFAULT_HOST),
        help=f"SSH bind IP address (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("HONEYPOT_PORT", str(DEFAULT_PORT))),
        help=f"SSH listening port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--web-host",
        default=os.getenv("HONEYPOT_WEB_HOST", DEFAULT_WEB_HOST),
        help=f"Web demo UI bind IP (default: {DEFAULT_WEB_HOST})",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=int(os.getenv("PORT", os.getenv("HONEYPOT_WEB_PORT", str(DEFAULT_WEB_PORT)))),
        help=f"Web demo UI HTTP port (default: {DEFAULT_WEB_PORT}, or $PORT)",
    )
    parser.add_argument(
        "--no-ssh",
        action="store_true",
        help="In --mode web, skip binding the SSH port and run the browser simulator only.",
    )
    parser.add_argument(
        "--db",
        default=os.getenv("HONEYPOT_DB", DEFAULT_DB_PATH),
        help=f"SQLite telemetry database path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--host-key",
        default=os.getenv("HONEYPOT_HOST_KEY", DEFAULT_HOST_KEY_PATH),
        help=f"RSA host private key path (default: {DEFAULT_HOST_KEY_PATH})",
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        default=int(os.getenv("HONEYPOT_IDLE_TIMEOUT", str(DEFAULT_IDLE_TIMEOUT))),
        help=f"Session idle timeout in seconds (default: {DEFAULT_IDLE_TIMEOUT})",
    )
    parser.add_argument(
        "--max-rooms",
        type=int,
        default=int(os.getenv("HONEYPOT_MAX_ROOMS", str(DEFAULT_MAX_ROOMS))),
        help=f"Max generated dungeon rooms per session (default: {DEFAULT_MAX_ROOMS})",
    )
    parser.add_argument(
        "--env-file",
        default=known.env_file,
        help="Optional .env file path (default: .env)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging (suppressed during live dashboard mode).",
    )
    return parser.parse_args(argv)


async def _run_server_only(args: argparse.Namespace) -> None:
    telemetry = TelemetryManager(args.db)
    await telemetry.initialize()
    runner = HoneypotServerRunner(
        telemetry=telemetry,
        host=args.host,
        port=args.port,
        host_key_path=args.host_key,
        idle_timeout=args.idle_timeout,
        max_rooms=args.max_rooms,
    )
    await runner.start()
    print(f"[Honeypot Dungeon] SSH server listening on {args.host}:{args.port} (db={args.db})")
    print("Press Ctrl+C to stop.")
    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await runner.stop()
        await telemetry.close()


async def _run_dashboard_only(args: argparse.Namespace) -> None:
    telemetry = TelemetryManager(args.db)
    await telemetry.initialize()
    try:
        await run_dashboard(telemetry, mode_label="ARCADE MONITOR")
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await telemetry.close()


async def _run_all(args: argparse.Namespace) -> None:
    telemetry = TelemetryManager(args.db)
    await telemetry.initialize()
    runner = HoneypotServerRunner(
        telemetry=telemetry,
        host=args.host,
        port=args.port,
        host_key_path=args.host_key,
        idle_timeout=args.idle_timeout,
        max_rooms=args.max_rooms,
    )
    await runner.start()
    try:
        await run_dashboard(
            telemetry,
            mode_label="SERVER + ARCADE",
            listen_addr=f"{args.host}:{args.port}",
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await runner.stop()
        await telemetry.close()


async def _run_web(args: argparse.Namespace) -> None:
    telemetry = TelemetryManager(args.db)
    await telemetry.initialize()

    ssh_runner: Optional[HoneypotServerRunner] = None
    active_ssh_port: Optional[int] = None
    if not args.no_ssh:
        candidate = HoneypotServerRunner(
            telemetry=telemetry,
            host=args.host,
            port=args.port,
            host_key_path=args.host_key,
            idle_timeout=args.idle_timeout,
            max_rooms=args.max_rooms,
        )
        try:
            await candidate.start()
            ssh_runner = candidate
            active_ssh_port = args.port
        except OSError as exc:
            logging.getLogger("honeypot.web").warning(
                "Could not bind SSH port %s:%d (%s); continuing in browser-simulator mode.",
                args.host,
                args.port,
                exc,
            )

    web_server = WebDemoServer(
        telemetry=telemetry,
        web_host=args.web_host,
        web_port=args.web_port,
        ssh_host=args.host,
        ssh_port=active_ssh_port,
        idle_timeout=args.idle_timeout,
        max_rooms=args.max_rooms,
    )
    await web_server.start()
    display_host = "127.0.0.1" if args.web_host in ("0.0.0.0", "::") else args.web_host
    print(f"[Honeypot Dungeon] Web Demo UI open at: http://{display_host}:{args.web_port}")
    if active_ssh_port is not None:
        print(f"[Honeypot Dungeon] SSH Honeypot listening on {args.host}:{active_ssh_port}")
    print("Press Ctrl+C to stop.")

    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await web_server.stop()
        if ssh_runner is not None:
            await ssh_runner.stop()
        await telemetry.close()


async def _run_summary(args: argparse.Namespace) -> None:
    telemetry = TelemetryManager(args.db)
    await telemetry.initialize()
    try:
        snap = await telemetry.get_dashboard_snapshot(event_limit=20, leaderboard_limit=10)
    finally:
        await telemetry.close()

    console = Console()
    console.print(
        f"[bold bright_cyan]Honeypot Dungeon Summary[/]  "
        f"Sessions={snap.total_sessions} (Active={snap.active_sessions_count})  "
        f"Commands={snap.total_commands}  Canaries={snap.total_canaries}  Traps={snap.total_traps}"
    )

    lb = Table(title="Hall of Shame Leaderboard")
    lb.add_column("Rank")
    lb.add_column("IP Address")
    lb.add_column("Sessions", justify="right")
    lb.add_column("Max Depth", justify="right")
    lb.add_column("Canaries", justify="right")
    lb.add_column("Traps", justify="right")
    lb.add_column("Commands", justify="right")
    lb.add_column("Score", justify="right")
    for idx, row in enumerate(snap.leaderboard, start=1):
        lb.add_row(
            f"#{idx}",
            row["ip_address"],
            str(row["sessions_count"]),
            f"L{row['max_depth']}",
            str(row["total_canaries"]),
            str(row["total_traps"]),
            str(row["total_commands"]),
            f"{row['score']:,}",
        )
    console.print(lb)

    ev_tbl = Table(title="Recent Command Logs")
    ev_tbl.add_column("Session")
    ev_tbl.add_column("User")
    ev_tbl.add_column("Depth", justify="right")
    ev_tbl.add_column("Command")
    ev_tbl.add_column("Canary / Trap")
    for ev in snap.recent_events:
        tag = ev.get("canary_file") or ev.get("trap_name") or "-"
        ev_tbl.add_row(
            ev["session_id"],
            ev["username"],
            f"L{ev['depth']}",
            ev["raw_command"],
            tag,
        )
    console.print(ev_tbl)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if args.mode in ("server", "web") and args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    elif args.mode in ("server", "web"):
        logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    coro_map = {
        "server": _run_server_only,
        "dashboard": _run_dashboard_only,
        "web": _run_web,
        "all": _run_all,
        "summary": _run_summary,
    }
    try:
        asyncio.run(coro_map[args.mode](args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
