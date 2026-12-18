"""Async SQLite telemetry manager and Persistence Score calculation."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import aiosqlite


def compute_persistence_score(
    time_wasted_sec: float,
    max_depth: int,
    canaries_opened: int,
    traps_triggered: int,
    commands_count: int,
) -> int:
    """Calculate the arcade Persistence Score for an attacker session or IP."""
    return (
        int(max(0.0, time_wasted_sec) * 1.5)
        + (max(0, max_depth) * 25)
        + (max(0, canaries_opened) * 50)
        + (max(0, traps_triggered) * 40)
        + (max(0, commands_count) * 5)
    )


@dataclass
class DashboardSnapshot:
    """Consistent read-only snapshot used by the terminal dashboard and CLI summary."""

    total_sessions: int
    active_sessions_count: int
    total_commands: int
    total_canaries: int
    total_traps: int
    active_sessions: List[Dict[str, Any]]
    recent_events: List[Dict[str, Any]]
    leaderboard: List[Dict[str, Any]]


class TelemetryManager:
    """Manages SQLite persistence for SSH sessions, commands, and leaderboard metrics."""

    def __init__(self, db_path: str = "honeypot.db") -> None:
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()

    async def initialize(self) -> None:
        """Open SQLite connection with WAL mode and ensure tables exist."""
        self._conn = await aiosqlite.connect(self.db_path, timeout=15.0)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")

        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                connect_time REAL NOT NULL,
                disconnect_time REAL,
                last_activity REAL NOT NULL,
                current_cwd TEXT NOT NULL DEFAULT '/home/admin',
                commands_count INTEGER NOT NULL DEFAULT 0,
                max_depth_reached INTEGER NOT NULL DEFAULT 2,
                canary_files_opened INTEGER NOT NULL DEFAULT 0,
                traps_triggered INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                seed INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS command_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL,
                timestamp REAL NOT NULL,
                cwd TEXT NOT NULL,
                raw_command TEXT NOT NULL,
                depth INTEGER NOT NULL DEFAULT 2,
                canary_file TEXT,
                trap_name TEXT,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(ip_address);
            CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(is_active);
            CREATE INDEX IF NOT EXISTS idx_command_logs_session ON command_logs(session_id);
            CREATE INDEX IF NOT EXISTS idx_command_logs_ts ON command_logs(timestamp DESC);
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        """Close the underlying database connection."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def mark_stale_sessions_closed(self) -> None:
        """Mark any leftover active sessions from prior runs as disconnected."""
        if self._conn is None:
            return
        now = time.time()
        async with self._write_lock:
            await self._conn.execute(
                """
                UPDATE sessions
                SET is_active = 0,
                    disconnect_time = COALESCE(disconnect_time, last_activity, ?)
                WHERE is_active = 1
                """,
                (now,),
            )
            await self._conn.commit()

    async def start_session(
        self,
        session_id: str,
        ip_address: str,
        username: str,
        password: str,
        seed: int,
        initial_cwd: str = "/home/admin",
    ) -> None:
        """Insert a new active attacker session."""
        if self._conn is None:
            raise RuntimeError("TelemetryManager is not initialized")
        now = time.time()
        async with self._write_lock:
            await self._conn.execute(
                """
                INSERT INTO sessions (
                    session_id, ip_address, username, password,
                    connect_time, last_activity, current_cwd,
                    commands_count, max_depth_reached, canary_files_opened,
                    traps_triggered, is_active, seed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 2, 0, 0, 1, ?)
                """,
                (session_id, ip_address, username, password, now, now, initial_cwd, seed),
            )
            await self._conn.commit()

    async def record_command(
        self,
        session_id: str,
        ip_address: str,
        username: str,
        cwd: str,
        raw_command: str,
        depth: int,
        canary_file: Optional[str] = None,
        trap_name: Optional[str] = None,
    ) -> None:
        """Log a command execution and atomically update session telemetry counters."""
        if self._conn is None:
            raise RuntimeError("TelemetryManager is not initialized")
        now = time.time()
        canary_inc = 1 if canary_file else 0
        trap_inc = 1 if trap_name else 0
        async with self._write_lock:
            await self._conn.execute(
                """
                INSERT INTO command_logs (
                    session_id, ip_address, username, timestamp,
                    cwd, raw_command, depth, canary_file, trap_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id, ip_address, username, now, cwd, raw_command, depth, canary_file, trap_name),
            )
            await self._conn.execute(
                """
                UPDATE sessions
                SET last_activity = ?,
                    current_cwd = ?,
                    commands_count = commands_count + 1,
                    max_depth_reached = MAX(max_depth_reached, ?),
                    canary_files_opened = canary_files_opened + ?,
                    traps_triggered = traps_triggered + ?
                WHERE session_id = ?
                """,
                (now, cwd, depth, canary_inc, trap_inc, session_id),
            )
            await self._conn.commit()

    async def end_session(self, session_id: str) -> None:
        """Mark a session as disconnected."""
        if self._conn is None:
            return
        now = time.time()
        async with self._write_lock:
            await self._conn.execute(
                """
                UPDATE sessions
                SET disconnect_time = ?,
                    last_activity = ?,
                    is_active = 0
                WHERE session_id = ?
                """,
                (now, now, session_id),
            )
            await self._conn.commit()

    async def clear_all(self) -> None:
        """Delete all recorded sessions and command logs (for resetting demos)."""
        if self._conn is None:
            return
        async with self._write_lock:
            await self._conn.execute("DELETE FROM command_logs")
            await self._conn.execute("DELETE FROM sessions")
            await self._conn.commit()

    async def get_dashboard_snapshot(
        self,
        event_limit: int = 15,
        leaderboard_limit: int = 10,
    ) -> DashboardSnapshot:
        """Fetch current stats, active sessions, recent feed, and Hall of Shame leaderboard."""
        if self._conn is None:
            raise RuntimeError("TelemetryManager is not initialized")

        now = time.time()

        async with self._conn.execute(
            """
            SELECT
                COUNT(*) AS total_sessions,
                COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active_sessions_count,
                COALESCE(SUM(commands_count), 0) AS total_commands,
                COALESCE(SUM(canary_files_opened), 0) AS total_canaries,
                COALESCE(SUM(traps_triggered), 0) AS total_traps
            FROM sessions
            """
        ) as cur:
            totals = dict(await cur.fetchone())

        active_sessions: List[Dict[str, Any]] = []
        async with self._conn.execute(
            """
            SELECT session_id, ip_address, username, connect_time, last_activity,
                   current_cwd, commands_count, max_depth_reached, canary_files_opened
            FROM sessions
            WHERE is_active = 1
            ORDER BY connect_time DESC
            LIMIT 12
            """
        ) as cur:
            async for row in cur:
                item = dict(row)
                item["elapsed_sec"] = max(0.0, now - item["connect_time"])
                active_sessions.append(item)

        recent_events: List[Dict[str, Any]] = []
        async with self._conn.execute(
            """
            SELECT id, session_id, ip_address, username, timestamp,
                   cwd, raw_command, depth, canary_file, trap_name
            FROM command_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (event_limit,),
        ) as cur:
            async for row in cur:
                recent_events.append(dict(row))

        leaderboard: List[Dict[str, Any]] = []
        async with self._conn.execute(
            """
            SELECT
                ip_address,
                COUNT(*) AS sessions_count,
                SUM(COALESCE(disconnect_time, ?) - connect_time) AS total_time_sec,
                MAX(max_depth_reached) AS max_depth,
                SUM(canary_files_opened) AS total_canaries,
                SUM(traps_triggered) AS total_traps,
                SUM(commands_count) AS total_commands
            FROM sessions
            GROUP BY ip_address
            """,
            (now,),
        ) as cur:
            async for row in cur:
                entry = dict(row)
                entry["score"] = compute_persistence_score(
                    time_wasted_sec=entry["total_time_sec"] or 0.0,
                    max_depth=entry["max_depth"] or 0,
                    canaries_opened=entry["total_canaries"] or 0,
                    traps_triggered=entry["total_traps"] or 0,
                    commands_count=entry["total_commands"] or 0,
                )
                leaderboard.append(entry)

        leaderboard.sort(key=lambda r: (r["score"], r["total_canaries"], r["max_depth"]), reverse=True)
        leaderboard = leaderboard[:leaderboard_limit]

        return DashboardSnapshot(
            total_sessions=int(totals["total_sessions"]),
            active_sessions_count=int(totals["active_sessions_count"]),
            total_commands=int(totals["total_commands"]),
            total_canaries=int(totals["total_canaries"]),
            total_traps=int(totals["total_traps"]),
            active_sessions=active_sessions,
            recent_events=recent_events,
            leaderboard=leaderboard,
        )
