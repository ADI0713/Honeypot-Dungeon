"""Async SSH honeypot server powered by asyncssh."""

from __future__ import annotations

import asyncio
import logging
import os
import random
import uuid
from typing import Optional

import asyncssh

from honeypot import (
    DEFAULT_HOST,
    DEFAULT_HOST_KEY_PATH,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_MAX_ROOMS,
    DEFAULT_PORT,
    MAX_COMMAND_LENGTH,
)
from honeypot.dungeon import DungeonFilesystem
from honeypot.shell import DungeonShell
from honeypot.telemetry import TelemetryManager

logger = logging.getLogger("honeypot.server")

_LOGIN_BANNER = (
    "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n"
    "\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/pro\n"
    "\n"
    "Last login: Thu Oct 14 02:51:10 2026 from 10.42.0.5\n"
)


def ensure_host_key(key_path: str = DEFAULT_HOST_KEY_PATH) -> str:
    """Ensure an RSA SSH host key exists on disk, generating one if missing."""
    if os.path.exists(key_path):
        return key_path

    parent = os.path.dirname(os.path.abspath(key_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    logger.info("Generating temporary 2048-bit RSA host key at %s", key_path)
    key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
    key.write_private_key(key_path)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key_path


class HoneypotSSHServer(asyncssh.SSHServer):
    """Permissive SSH server that accepts all credentials and captures them."""

    def __init__(self, password_store: dict[int, str]) -> None:
        self.peer_ip: str = "unknown"
        self.username: str = "admin"
        self.password: str = ""
        self._conn_id: Optional[int] = None
        self._password_store = password_store

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn_id = id(conn)
        peer = conn.get_extra_info("peername")
        if isinstance(peer, (tuple, list)) and peer:
            self.peer_ip = str(peer[0])
        logger.debug("Incoming SSH connection from %s", self.peer_ip)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self._conn_id is not None:
            self._password_store.pop(self._conn_id, None)
        if exc:
            logger.debug("Connection lost from %s: %s", self.peer_ip, exc)

    def begin_auth(self, username: str) -> bool:
        self.username = username or "admin"
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.username = username or "admin"
        self.password = password or ""
        if self._conn_id is not None:
            self._password_store[self._conn_id] = self.password
        return True


def _format_output(text: str, use_crlf: bool) -> str:
    if not use_crlf:
        return text
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


async def _read_line_pty(
    process: asyncssh.SSHServerProcess[str],
    idle_timeout: int,
) -> Optional[str]:
    """Read a line character-by-character for PTY terminals with echo and backspace."""
    buf: list[str] = []
    while True:
        ch = await asyncio.wait_for(process.stdin.read(1), timeout=idle_timeout)
        if ch == "":
            return "".join(buf) if buf else None

        if ch in ("\r", "\n"):
            process.stdout.write("\r\n")
            return "".join(buf)

        if ch == "\x03":  # Ctrl+C
            process.stdout.write("^C\r\n")
            return ""

        if ch == "\x04":  # Ctrl+D
            if not buf:
                return None
            continue

        if ch in ("\x7f", "\x08"):  # Backspace / DEL
            if buf:
                buf.pop()
                process.stdout.write("\b \b")
            continue

        if ch == "\x1b":
            # Swallow simple ANSI arrow/escape sequences gracefully without crashing
            try:
                await asyncio.wait_for(process.stdin.read(2), timeout=0.02)
            except asyncio.TimeoutError:
                pass
            continue

        if len(buf) < MAX_COMMAND_LENGTH and ch.isprintable():
            buf.append(ch)
            process.stdout.write(ch)


async def _read_line_plain(
    process: asyncssh.SSHServerProcess[str],
    idle_timeout: int,
) -> Optional[str]:
    """Read a line cleanly for non-PTY / automated SSH clients."""
    line = await asyncio.wait_for(process.stdin.readline(), timeout=idle_timeout)
    if line == "":
        return None
    return line.rstrip("\r\n")


class HoneypotServerRunner:
    """Lifecycle wrapper for starting and stopping the asyncssh honeypot server."""

    def __init__(
        self,
        telemetry: TelemetryManager,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        host_key_path: str = DEFAULT_HOST_KEY_PATH,
        idle_timeout: int = DEFAULT_IDLE_TIMEOUT,
        max_rooms: int = DEFAULT_MAX_ROOMS,
    ) -> None:
        self.telemetry = telemetry
        self.host = host
        self.port = port
        self.host_key_path = host_key_path
        self.idle_timeout = idle_timeout
        self.max_rooms = max_rooms
        self._server: Optional[asyncssh.SSHAcceptor] = None
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._conn_passwords: dict[int, str] = {}

    async def start(self) -> None:
        key_file = ensure_host_key(self.host_key_path)
        await self.telemetry.mark_stale_sessions_closed()

        def _server_factory() -> HoneypotSSHServer:
            return HoneypotSSHServer(self._conn_passwords)

        async def _process_factory(process: asyncssh.SSHServerProcess[str]) -> None:
            task = asyncio.current_task()
            if task is not None:
                self._active_tasks.add(task)
            try:
                await self._handle_session(process)
            finally:
                if task is not None:
                    self._active_tasks.discard(task)

        self._server = await asyncssh.create_server(
            _server_factory,
            self.host,
            self.port,
            server_host_keys=[key_file],
            process_factory=_process_factory,
            server_version="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
            encoding="utf-8",
        )
        logger.info("Honeypot SSH server listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)

    async def _handle_session(self, process: asyncssh.SSHServerProcess[str]) -> None:
        conn = process.channel.get_connection()
        peer = conn.get_extra_info("peername")
        ip_address = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else "unknown"
        username = process.get_extra_info("username") or "admin"
        password = self._conn_passwords.get(id(conn), "")

        session_id = uuid.uuid4().hex[:12]
        seed = random.SystemRandom().randint(1, 2**31 - 1)
        fs = DungeonFilesystem(username=username, seed=seed, max_rooms=self.max_rooms)
        shell = DungeonShell(fs=fs)

        has_pty = bool(process.get_terminal_type())
        await self.telemetry.start_session(
            session_id=session_id,
            ip_address=ip_address,
            username=username,
            password=password,
            seed=seed,
            initial_cwd=fs.cwd,
        )

        async def _write(text: str) -> None:
            if not process.is_closing():
                process.stdout.write(_format_output(text, has_pty))

        try:
            # Handle non-interactive `ssh host "cmd"` exec requests cleanly
            if process.command:
                res = await shell.execute(process.command, stream_cb=_write)
                await self.telemetry.record_command(
                    session_id=session_id,
                    ip_address=ip_address,
                    username=username,
                    cwd=res.cwd,
                    raw_command=process.command,
                    depth=res.depth,
                    canary_file=res.canary_triggered,
                    trap_name=res.trap_triggered,
                )
                if res.output:
                    await _write(res.output + "\n")
                process.exit(0)
                return

            await _write(_LOGIN_BANNER)

            while not process.is_closing():
                await _write(shell.prompt())
                try:
                    if has_pty:
                        raw_cmd = await _read_line_pty(process, self.idle_timeout)
                    else:
                        raw_cmd = await _read_line_plain(process, self.idle_timeout)
                except asyncio.TimeoutError:
                    await _write("\nTimed out waiting for input — the dungeon claims another soul.\n")
                    break

                if raw_cmd is None:
                    break

                if not raw_cmd.strip():
                    continue

                res = await shell.execute(raw_cmd, stream_cb=_write)
                await self.telemetry.record_command(
                    session_id=session_id,
                    ip_address=ip_address,
                    username=username,
                    cwd=res.cwd,
                    raw_command=raw_cmd[:MAX_COMMAND_LENGTH],
                    depth=res.depth,
                    canary_file=res.canary_triggered,
                    trap_name=res.trap_triggered,
                )
                if res.output:
                    await _write(res.output + "\n")
                if res.should_exit:
                    break

            process.exit(0)
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
            pass
        except (asyncio.CancelledError, BrokenPipeError, ConnectionResetError, asyncssh.Error):
            pass
        finally:
            await self.telemetry.end_session(session_id)
            if not process.is_closing():
                try:
                    process.close()
                except Exception:
                    pass
