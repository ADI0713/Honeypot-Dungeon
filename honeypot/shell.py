"""Pure-Python simulated Linux shell with dungeon traps and zero OS execution."""

from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass
from typing import Awaitable, Callable, List, Optional

from honeypot import MAX_COMMAND_LENGTH
from honeypot.dungeon import DungeonFilesystem


@dataclass
class ShellResult:
    """Outcome of executing one simulated shell command."""

    output: str
    should_exit: bool = False
    canary_triggered: Optional[str] = None
    trap_triggered: Optional[str] = None
    depth: int = 0
    cwd: str = "/home/admin"


def _safe_split(command: str) -> List[str]:
    """Tokenize a shell command without ever invoking a system shell."""
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


class DungeonShell:
    """Simulated Bash shell wrapping an isolated per-session DungeonFilesystem."""

    def __init__(self, fs: DungeonFilesystem, hostname: str = "prod-bastion-04") -> None:
        self.fs = fs
        self.hostname = hostname
        self.history: List[str] = []

    def prompt(self) -> str:
        display_cwd = self.fs.cwd
        if display_cwd == self.fs.home_dir:
            display_cwd = "~"
        elif display_cwd.startswith(self.fs.home_dir + "/"):
            display_cwd = "~" + display_cwd[len(self.fs.home_dir):]
        sigil = "#" if self.fs.username == "root" else "$"
        return f"{self.fs.username}@{self.hostname}:{display_cwd}{sigil} "

    async def execute(
        self,
        raw_command: str,
        stream_cb: Optional[Callable[[str], Awaitable[None]]] = None,
    ) -> ShellResult:
        """Parse and execute a single command completely in Python memory."""
        cmd_text = raw_command.strip()
        if not cmd_text:
            return ShellResult(output="", depth=self.fs.current_depth, cwd=self.fs.cwd)

        if len(cmd_text) > MAX_COMMAND_LENGTH:
            return ShellResult(
                output="bash: argument list too long (warden truncated input)",
                trap_triggered="oversized_payload",
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        self.history.append(cmd_text)
        # Keep history bounded
        if len(self.history) > 200:
            self.history = self.history[-200:]

        # Support simple chained commands separated by `;` or `&&` or `|` safely in-memory
        if "&&" in cmd_text or ";" in cmd_text:
            parts = [p.strip() for p in cmd_text.replace("&&", ";").split(";") if p.strip()]
            outputs: List[str] = []
            canary_hit: Optional[str] = None
            trap_hit: Optional[str] = None
            should_exit = False
            for part in parts[:5]:
                res = await self._execute_single(part, stream_cb=stream_cb)
                if res.output:
                    outputs.append(res.output)
                if res.canary_triggered:
                    canary_hit = res.canary_triggered
                if res.trap_triggered:
                    trap_hit = res.trap_triggered
                if res.should_exit:
                    should_exit = True
                    break
            return ShellResult(
                output="\n".join(outputs),
                should_exit=should_exit,
                canary_triggered=canary_hit,
                trap_triggered=trap_hit,
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        # Strip simple pipe tails (e.g., `curl ... | sh`) while catching pipe-to-shell traps
        if "|" in cmd_text:
            segments = [s.strip() for s in cmd_text.split("|") if s.strip()]
            if len(segments) >= 2 and segments[-1] in {"sh", "bash", "zsh", "python", "python3"}:
                first_res = await self._execute_single(segments[0], stream_cb=stream_cb)
                trap_msg = (
                    f"{first_res.output}\n"
                    f"[WARDEN TRAP] Remote pipe-to-{segments[-1]} intercepted! "
                    "Payload dissolved into glowing ash."
                ).strip()
                return ShellResult(
                    output=trap_msg,
                    trap_triggered=f"pipe_exec:{segments[-1]}",
                    depth=self.fs.current_depth,
                    cwd=self.fs.cwd,
                )
            return await self._execute_single(segments[0], stream_cb=stream_cb)

        return await self._execute_single(cmd_text, stream_cb=stream_cb)

    async def _execute_single(
        self,
        cmd_text: str,
        stream_cb: Optional[Callable[[str], Awaitable[None]]] = None,
    ) -> ShellResult:
        tokens = _safe_split(cmd_text)
        if not tokens:
            return ShellResult(output="", depth=self.fs.current_depth, cwd=self.fs.cwd)

        cmd = tokens[0]
        args = tokens[1:]

        if cmd in {"exit", "logout", "quit"}:
            return ShellResult(
                output="logout\nThe iron gates close behind you. Your footprints remain in the logs.",
                should_exit=True,
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd == "help" or cmd == "?":
            return ShellResult(
                output=(
                    "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
                    "Available commands:\n"
                    "  ls [-la] [path]   List directory contents\n"
                    "  cd [path]         Change directory (explore deeper vaults)\n"
                    "  pwd               Print working directory\n"
                    "  cat <file>        Read file contents or collect key shards\n"
                    "  find [path]       Search discovered chambers\n"
                    "  whoami / id       Display current user identity\n"
                    "  uname [-a]        Display kernel and host info\n"
                    "  ps [aux]          List running processes\n"
                    "  sudo <cmd>        Attempt privileged execution\n"
                    "  wget / curl <url> Fetch remote artifact\n"
                    "  rm [-rf] <path>   Attempt file removal\n"
                    "  echo / env / history / clear / exit"
                ),
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd == "pwd":
            return ShellResult(output=self.fs.cwd, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "whoami":
            return ShellResult(output=self.fs.username, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "id":
            uid = 0 if self.fs.username == "root" else 1000
            uname = self.fs.username
            return ShellResult(
                output=f"uid={uid}({uname}) gid={uid}({uname}) groups={uid}({uname}),27(sudo),999(vault)",
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd == "uname":
            if "-a" in args:
                out = (
                    f"Linux {self.hostname} 5.15.0-105-generic #115-Ubuntu SMP "
                    "Mon Apr 15 09:52:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux"
                )
            elif "-r" in args:
                out = "5.15.0-105-generic"
            elif "-m" in args:
                out = "x86_64"
            else:
                out = "Linux"
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "ps":
            out = (
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.1 168940 11240 ?        Ss   02:10   0:03 /sbin/init\n"
                "root         412  0.0  0.2  15420  5420 ?        Ss   02:10   0:01 sshd: /usr/sbin/sshd -D\n"
                "root         666  0.4  0.8 240112 31800 ?        Sl   02:10   1:42 /usr/local/bin/dungeon_warden --watch\n"
                f"{self.fs.username:<8}    1337  0.1  0.1  10420  4800 pts/0    Ss   03:17   0:00 -bash\n"
                f"{self.fs.username:<8}    1399  0.0  0.0  11800  3200 pts/0    R+   03:18   0:00 ps {' '.join(args)}"
            ).rstrip()
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "ls":
            show_all = False
            long_fmt = False
            targets: List[str] = []
            for arg in args:
                if arg.startswith("-") and len(arg) > 1:
                    if "a" in arg:
                        show_all = True
                    if "l" in arg:
                        long_fmt = True
                else:
                    targets.append(arg)
            target = targets[0] if targets else None
            _, out = self.fs.list_dir(target=target, show_all=show_all, long_fmt=long_fmt)
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "cd":
            target = args[0] if args else "~"
            _, out = self.fs.change_dir(target)
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "cat":
            if not args:
                return ShellResult(output="cat: missing file operand", depth=self.fs.current_depth, cwd=self.fs.cwd)
            outputs: List[str] = []
            canary_hit: Optional[str] = None
            for target in args:
                _, out, c_hit, _ = self.fs.read_file(target)
                outputs.append(out)
                if c_hit:
                    canary_hit = c_hit
            return ShellResult(
                output="\n".join(outputs),
                canary_triggered=canary_hit,
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd == "find":
            target = args[0] if args else None
            _, out = self.fs.find_entries(target=target)
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "sudo":
            sub = " ".join(args) if args else "su"
            return ShellResult(
                output=(
                    f"[sudo] password for {self.fs.username}: \n"
                    f"Sorry, try again.\n"
                    f"[WARDEN ALERT] '{self.fs.username}' is NOT in the sudoers scroll. "
                    f"Attempted `{sub}` etched onto the stone slab of shame."
                ),
                trap_triggered=f"sudo:{sub[:40]}",
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd == "rm":
            target = " ".join(args) if args else "*"
            if any(f in args for f in ("-rf", "-fr", "-r", "-f")) or "/" in target:
                msg = (
                    "*** CURSED WARD TRIGGERED ***\n"
                    f"You swing `rm {target}` at the ancient architecture...\n"
                    "The Obsidian Ward absorbs the blow! Every deleted byte spawns two more shadows."
                )
            else:
                msg = f"rm: cannot remove '{target}': Read-only dungeon rune"
            return ShellResult(
                output=msg,
                trap_triggered=f"rm:{target[:40]}",
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        if cmd in {"wget", "curl"}:
            url = next((a for a in args if not a.startswith("-")), "http://unknown.host/payload.bin")
            return await self._simulate_download_tarpit(cmd, url, stream_cb=stream_cb)

        if cmd == "echo":
            return ShellResult(output=" ".join(args), depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "env":
            out = (
                f"USER={self.fs.username}\n"
                f"HOME={self.fs.home_dir}\n"
                f"PWD={self.fs.cwd}\n"
                "SHELL=/bin/bash\n"
                "TERM=xterm-256color\n"
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                f"DUNGEON_SEED={self.fs.seed}"
            )
            return ShellResult(output=out, depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "history":
            lines = [f" {idx:4d}  {entry}" for idx, entry in enumerate(self.history, start=1)]
            return ShellResult(output="\n".join(lines), depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd == "clear":
            return ShellResult(output="\x1b[2J\x1b[H", depth=self.fs.current_depth, cwd=self.fs.cwd)

        if cmd in {"mkdir", "touch", "chmod", "chown"}:
            return ShellResult(
                output=f"{cmd}: cannot modify '{args[0] if args else '.'}': Filesystem is cursed read-only",
                depth=self.fs.current_depth,
                cwd=self.fs.cwd,
            )

        return ShellResult(
            output=f"bash: {cmd}: command not found",
            depth=self.fs.current_depth,
            cwd=self.fs.cwd,
        )

    async def _simulate_download_tarpit(
        self,
        tool: str,
        url: str,
        stream_cb: Optional[Callable[[str], Awaitable[None]]] = None,
    ) -> ShellResult:
        """Emit an animated fake download progress bar to waste attacker time."""
        header = f"--2026-12-18 03:18:42--  {url}\nConnecting to {url[:48]}... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 1337420 (1.3M) [application/octet-stream]\n"
        stages = [
            "[==>                 ]  12%  18.4KB/s  eta 64s",
            "[======>             ]  34%   9.2KB/s  eta 98s",
            "[==========>         ]  56%   4.1KB/s  eta 142s",
            "[===============>    ]  78%   1.3KB/s  stalled",
            "[==================> ]  99%   0.1KB/s  checksum...",
        ]

        if stream_cb is not None:
            await stream_cb(header)
            for bar in stages:
                await stream_cb(f"\r{bar}")
                await asyncio.sleep(0.35)
            await stream_cb("\n")
            final_msg = (
                f"[WARDEN TRAP] {tool}: SHA-256 verification failed — payload turned into a mimic!\n"
                "Connection reset by dungeon guardian."
            )
        else:
            final_msg = (
                header
                + stages[-1]
                + f"\n[WARDEN TRAP] {tool}: SHA-256 verification failed — payload turned into a mimic!"
            )

        return ShellResult(
            output=final_msg,
            trap_triggered=f"{tool}:{url[:48]}",
            depth=self.fs.current_depth,
            cwd=self.fs.cwd,
        )
