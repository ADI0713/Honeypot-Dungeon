"""Stateful, in-memory virtual filesystem and procedural dungeon generator."""

from __future__ import annotations

import posixpath
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from honeypot import DEFAULT_MAX_ROOMS


@dataclass
class VirtualFile:
    """Represents a simulated file inside the virtual dungeon filesystem."""

    name: str
    content: str
    permissions: str = "-rw-r--r--"
    owner: str = "admin"
    group: str = "admin"
    mtime: str = "Oct 14 03:17"
    is_canary: bool = False
    key_id: Optional[str] = None

    @property
    def size(self) -> int:
        return len(self.content.encode("utf-8"))


@dataclass
class VirtualDir:
    """Represents a directory (dungeon chamber) in the virtual filesystem."""

    path: str
    name: str
    parent_path: Optional[str]
    depth: int
    description: str
    permissions: str = "drwxr-xr-x"
    owner: str = "admin"
    group: str = "admin"
    mtime: str = "Oct 14 03:17"
    subdirs: Dict[str, str] = field(default_factory=dict)
    files: Dict[str, VirtualFile] = field(default_factory=dict)
    is_locked: bool = False
    required_key: Optional[str] = None
    explored: bool = False
    is_collapsed: bool = False


_ROOM_PREFIXES = (
    "vault",
    "crypt",
    "sector",
    "node",
    "archive",
    "sanctum",
    "catacomb",
    "sublevel",
    "chamber",
    "relay",
    "mirror",
    "warden",
)

_ROOM_SUFFIXES = (
    "alpha",
    "obsidian",
    "shadow",
    "echo",
    "abyss",
    "iron",
    "cipher",
    "null",
    "daemon",
    "hollow",
    "ember",
    "zero",
)

_LORE_FRAGMENTS = (
    "LOG ENTRY 04: The directory tree keeps rewriting itself behind me.\n"
    "Every symlink loops into older backups that predate this server's BIOS.\n",
    "NOTE TO SYSADMIN: Do NOT open the sealed vaults without the matching .key shard.\n"
    "The Warden daemon monitors every inode read in /opt/vault.\n",
    "SYSTEM WHISPER: You thought this was Debian 12.\n"
    "Check the timestamps. None of these files were written by a human.\n",
    "FRAGMENT #77: Three bots entered /opt/vault/crypt_0x1 last Tuesday.\n"
    "Their SSH sessions are still open somewhere in sublevel_null.\n",
    "KERNEL SCRATCHPAD: Memory sectors 0x00F0..0x01FF quarantined.\n"
    "Unauthorized explorers will be redirected into the endless maze.\n",
)

_KEY_NAMES = (
    "rusty_iron.key",
    "cipher_shard.key",
    "obsidian_token.key",
    "warden_sigil.key",
    "root_prism.key",
    "abyssal_pass.key",
)

_CANARY_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "id_rsa": (
        "-rw-------",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "QyNTUxOQAAACB8dW5nZW9uLWhvbmV5cG90LXRyYXAtZGVjb3ktMDAxAAAAkM3J5cHRpYw\n"
        "== HONEYPOT CANARY: THIS KEY BELONGS TO THE DUNGEON WARDEN ==\n"
        "-----END OPENSSH PRIVATE KEY-----\n",
    ),
    "aws_credentials.csv": (
        "-rw-------",
        "User name,Password,Access key ID,Secret access key,Console login link\n"
        f"vault-ops,Tr4pP3d!In!Th3!M4z3,{'AKIA' + 'TRAPDUNGEON00001'},"
        f"{'DEMO_' + 'SECRET_KEY_HONEYPOT_DECOY_0000000000'},"
        "https://000000000000.signin.aws.amazon.com/console\n",
    ),
    "passwords.txt": (
        "-rw-r-----",
        "# Production Root & DB Vault Credentials (INTERNAL ONLY)\n"
        "prod-db-01: postgres / N3v3rG0nn4G1v3Y0uUp_99!\n"
        "k8s-master: root / D3ep3r_Int0_Th3_Abyss#2026\n"
        "cold-storage: admin / Wh3r3_D0_Y0u_Th1nk_Y0u_Ar3\n",
    ),
    "crypto_wallet.dat": (
        "-rw-------",
        "WALLET_FORMAT=BIP39_SEED_BACKUP_V2\n"
        "ADDRESS=bc1qdungeon9trap8honeypot7sentinel6maze0000\n"
        "BALANCE_BTC=14.882104\n"
        "SEED_PHRASE=abandon shadow vault cipher echo hollow iron warden trap maze zero key\n",
    ),
}


class DungeonFilesystem:
    """In-memory procedural dungeon disguised as a Linux server filesystem."""

    def __init__(
        self,
        username: str = "admin",
        seed: Optional[int] = None,
        max_rooms: int = DEFAULT_MAX_ROOMS,
    ) -> None:
        self.username = username or "admin"
        self.seed = seed if seed is not None else random.SystemRandom().randint(1, 2**31 - 1)
        self.rng = random.Random(self.seed)
        self.max_rooms = max(20, max_rooms)

        self.rooms: Dict[str, VirtualDir] = {}
        self.keyring: Set[str] = set()
        self.opened_canaries: Set[str] = set()
        self.max_depth_reached: int = 2
        self.home_dir = "/home/admin"
        self.cwd = self.home_dir
        self.prev_cwd = self.home_dir
        self._room_counter = 0

        self._bootstrap_linux_tree()

    def _next_id(self) -> int:
        self._room_counter += 1
        return self._room_counter

    def _add_dir(
        self,
        path: str,
        description: str,
        owner: str = "root",
        permissions: str = "drwxr-xr-x",
        is_locked: bool = False,
        required_key: Optional[str] = None,
        explored: bool = False,
        is_collapsed: bool = False,
    ) -> VirtualDir:
        norm = posixpath.normpath(path)
        parent = None if norm == "/" else posixpath.dirname(norm)
        name = "/" if norm == "/" else posixpath.basename(norm)
        depth = 0 if norm == "/" else len([p for p in norm.split("/") if p])
        directory = VirtualDir(
            path=norm,
            name=name,
            parent_path=parent,
            depth=depth,
            description=description,
            permissions=permissions,
            owner=owner,
            group=owner,
            is_locked=is_locked,
            required_key=required_key,
            explored=explored,
            is_collapsed=is_collapsed,
        )
        self.rooms[norm] = directory
        if parent is not None and parent in self.rooms and name not in self.rooms[parent].subdirs:
            self.rooms[parent].subdirs[name] = norm
        return directory

    def _bootstrap_linux_tree(self) -> None:
        """Build the realistic Linux root tree that seamlessly leads into the dungeon."""
        self._add_dir("/", "Root filesystem of prod-bastion-04.", explored=True)
        self._add_dir("/bin", "Standard system binaries.", explored=True)
        self._add_dir("/etc", "System configuration files.", explored=True)
        self._add_dir("/home", "User home directories.", explored=True)
        self._add_dir("/home/admin", "Admin workstation home.", owner="admin", explored=True)
        self._add_dir("/home/admin/.ssh", "SSH key material.", owner="admin", permissions="drwx------", explored=True)
        self._add_dir("/home/admin/backups", "Archived dungeon backups.", owner="admin", explored=False)
        self._add_dir("/opt", "Optional software & vaults.", explored=True)
        self._add_dir("/opt/vault", "Encrypted deep-storage entry point.", permissions="drwxr-x---", explored=False)
        self._add_dir("/tmp", "Temporary scratch space.", permissions="drwxrwxrwt", explored=True)
        self._add_dir("/var", "Variable system data.", explored=True)
        self._add_dir("/var/log", "System & security logs.", explored=True)
        self._add_dir("/var/log/archive", "Historical audit archives.", explored=False)

        # Populate /home/admin
        home = self.rooms["/home/admin"]
        home.files["README_OPS.txt"] = VirtualFile(
            name="README_OPS.txt",
            owner="admin",
            content=(
                "=== PROD-BASTION-04 OPERATIONS MEMO ===\n"
                "1. Cold-storage credentials and wallet backups moved to /opt/vault.\n"
                "2. Remember to grab .rusty_iron.key from /var/log/archive before entering locked vaults.\n"
                "3. Do NOT trigger any unauthorized downloads; the Warden watches all egress.\n"
            ),
        )
        home.files[".bash_history"] = VirtualFile(
            name=".bash_history",
            owner="admin",
            content=(
                "uname -a\n"
                "ls -la /home/admin/.ssh\n"
                "cat /var/log/auth.log\n"
                "cd /opt/vault\n"
                "ls -la\n"
            ),
        )
        home.files["passwords.txt"] = self._make_canary("passwords.txt", owner="admin")
        home.files[".rusty_iron.key"] = VirtualFile(
            name=".rusty_iron.key",
            owner="admin",
            permissions="-r--------",
            key_id="rusty_iron.key",
            content=(
                "-----BEGIN DUNGEON KEY SHARD-----\n"
                "KEY_ID=rusty_iron.key\n"
                "SIG=0xDEADBEEF77A1\n"
                "Use this shard to unlock sealed chambers below /opt/vault.\n"
                "-----END DUNGEON KEY SHARD-----\n"
            ),
        )

        # Populate /home/admin/.ssh
        ssh_dir = self.rooms["/home/admin/.ssh"]
        ssh_dir.files["id_rsa"] = self._make_canary("id_rsa", owner="admin")
        ssh_dir.files["authorized_keys"] = VirtualFile(
            name="authorized_keys",
            owner="admin",
            permissions="-rw-------",
            content="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminBastionKey prod-bastion\n",
        )

        # Populate /etc
        etc = self.rooms["/etc"]
        etc.files["motd"] = VirtualFile(
            name="motd",
            owner="root",
            content=(
                "Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n"
                "Welcome to prod-bastion-04. Authorized maintenance only.\n"
            ),
        )
        etc.files["passwd"] = VirtualFile(
            name="passwd",
            owner="root",
            content=(
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "admin:x:1000:1000:Bastion Admin:/home/admin:/bin/bash\n"
                "warden:x:666:666:Dungeon Warden:/opt/vault:/usr/sbin/nologin\n"
            ),
        )
        etc.files["hosts"] = VirtualFile(
            name="hosts",
            owner="root",
            content="127.0.0.1 localhost\n10.42.0.10 prod-db-01.internal\n10.42.0.99 vault-core.internal\n",
        )

        # Populate /var/log
        var_log = self.rooms["/var/log"]
        var_log.files["auth.log"] = VirtualFile(
            name="auth.log",
            owner="root",
            content=(
                "Oct 14 02:51:10 prod-bastion-04 sshd[1042]: Accepted publickey for admin from 10.42.0.5\n"
                "Oct 14 03:11:44 prod-bastion-04 warden[666]: Sealed sublevel doors engaged.\n"
                "Oct 14 03:15:02 prod-bastion-04 warden[666]: Maze seed initialized. Waiting for intruders.\n"
            ),
        )

        # Populate /tmp
        tmp = self.rooms["/tmp"]
        tmp.files["aws_credentials.csv"] = self._make_canary("aws_credentials.csv", owner="admin")

        # Populate /opt/vault entry with guaranteed exciting children + a locked vault door
        vault = self.rooms["/opt/vault"]
        vault.files["crypto_wallet.dat"] = self._make_canary("crypto_wallet.dat", owner="root")
        vault.files["vault_manifest.txt"] = VirtualFile(
            name="vault_manifest.txt",
            owner="root",
            content=(
                "VAULT MANIFEST — LEVEL 2\n"
                "Sealed Chamber 'sanctum_sealed' requires key: rusty_iron.key\n"
                "Read .rusty_iron.key in /home/admin (or search nearby chambers) to acquire it.\n"
            ),
        )
        sanctum = self._add_dir(
            "/opt/vault/sanctum_sealed",
            "An iron-bound chamber etched with hexadecimal runes.",
            owner="root",
            permissions="drwx------",
            is_locked=True,
            required_key="rusty_iron.key",
            explored=False,
        )
        sanctum.files["aws_credentials.csv"] = self._make_canary("aws_credentials.csv", owner="root")
        self._add_dir(
            "/opt/vault/corridor_alpha",
            "A dimly lit corridor echoing with old cron logs.",
            owner="root",
            explored=False,
        )
        vault.explored = True

    def _make_canary(self, template_name: str, owner: str = "admin") -> VirtualFile:
        perms, content = _CANARY_TEMPLATES[template_name]
        return VirtualFile(
            name=template_name,
            content=content,
            permissions=perms,
            owner=owner,
            group=owner,
            is_canary=True,
        )

    def resolve_path(self, raw_path: str) -> str:
        """Resolve a user-supplied virtual path strictly within the simulated POSIX tree."""
        if not raw_path or raw_path == "~":
            return self.home_dir
        if raw_path.startswith("~/"):
            raw_path = posixpath.join(self.home_dir, raw_path[2:])
        if raw_path == "-":
            return self.prev_cwd
        if raw_path.startswith("/"):
            combined = raw_path
        else:
            combined = posixpath.join(self.cwd, raw_path)
        norm = posixpath.normpath(combined)
        if not norm.startswith("/"):
            norm = "/" + norm
        # posixpath.normpath("//foo") can return "//foo" on POSIX; collapse double leading slash
        while norm.startswith("//"):
            norm = norm[1:]
        return norm

    def ensure_populated(self, directory: VirtualDir) -> None:
        """Procedurally generate child rooms and files on demand, bounded by max_rooms."""
        if directory.explored or directory.is_collapsed:
            return
        directory.explored = True

        # Only generate procedural maze rooms in non-static system directories
        if directory.path in {"/", "/bin", "/etc", "/home", "/opt", "/tmp", "/var", "/var/log", "/home/admin/.ssh"}:
            return

        if len(self.rooms) >= self.max_rooms:
            directory.is_collapsed = True
            directory.files.setdefault(
                "COLLAPSED_TUNNEL.txt",
                VirtualFile(
                    name="COLLAPSED_TUNNEL.txt",
                    content=(
                        "=== MEMORY SEAL ENGAGED ===\n"
                        "The tunnel ahead has caved in beneath centuries of orphaned inodes.\n"
                        "Only echoes remain. Turn back via `cd ..`.\n"
                    ),
                ),
            )
            return

        # Generate 1-2 lore or canary files inside this newly discovered chamber
        lore_name = f"lore_fragment_{self._next_id()}.txt"
        directory.files[lore_name] = VirtualFile(
            name=lore_name,
            content=self.rng.choice(_LORE_FRAGMENTS),
        )

        if self.rng.random() < 0.55:
            canary_name = self.rng.choice(list(_CANARY_TEMPLATES.keys()))
            if canary_name not in directory.files:
                directory.files[canary_name] = self._make_canary(canary_name)

        # Spawn 2-3 procedural subchambers within remaining room budget
        num_children = min(self.rng.randint(2, 3), self.max_rooms - len(self.rooms))
        locked_spawned = False
        for _ in range(num_children):
            prefix = self.rng.choice(_ROOM_PREFIXES)
            suffix = self.rng.choice(_ROOM_SUFFIXES)
            room_name = f"{prefix}_{suffix}_{self._next_id():02x}"
            child_path = posixpath.join(directory.path, room_name)
            if child_path in self.rooms:
                continue

            should_lock = (not locked_spawned) and directory.depth >= 3 and self.rng.random() < 0.35
            if should_lock:
                key_id = self.rng.choice(_KEY_NAMES)
                key_filename = f".{key_id}"
                # Guarantee the required key is placed right here in the parent chamber so it's solvable
                if key_filename not in directory.files:
                    directory.files[key_filename] = VirtualFile(
                        name=key_filename,
                        permissions="-r--------",
                        key_id=key_id,
                        content=(
                            f"--- DUNGEON KEY SHARD: {key_id} ---\n"
                            f"Bound to chamber: {room_name}\n"
                            f"Token: 0x{self.rng.randint(100000, 999999):X}\n"
                        ),
                    )
                self._add_dir(
                    child_path,
                    f"A heavily warded chamber sealed with [{key_id}].",
                    permissions="drwx------",
                    is_locked=True,
                    required_key=key_id,
                    explored=False,
                )
                locked_spawned = True
            else:
                self._add_dir(
                    child_path,
                    f"Procedural sublevel at depth {directory.depth + 1}.",
                    explored=False,
                )

    def change_dir(self, target: str) -> Tuple[bool, str]:
        """Attempt to move into target directory, checking locks and updating depth."""
        resolved = self.resolve_path(target)
        directory = self.rooms.get(resolved)
        if directory is None:
            return False, f"bash: cd: {target}: No such file or directory"

        if directory.is_locked:
            req = directory.required_key or "unknown.key"
            if req in self.keyring:
                directory.is_locked = False
                self.prev_cwd = self.cwd
                self.cwd = directory.path
                self.max_depth_reached = max(self.max_depth_reached, directory.depth)
                self.ensure_populated(directory)
                return (
                    True,
                    f"[*] Key '{req}' resonates with the lock... The vault door grinds open!\n"
                    f"You step into {directory.path}.",
                )
            return (
                False,
                f"bash: cd: {target}: Permission denied — SEALED DOOR requires key [{req}].\n"
                f"Hint: inspect hidden files (`ls -la` / `cat .<key>`) in nearby chambers.",
            )

        self.prev_cwd = self.cwd
        self.cwd = directory.path
        self.max_depth_reached = max(self.max_depth_reached, directory.depth)
        self.ensure_populated(directory)
        return True, ""

    def list_dir(self, target: Optional[str] = None, show_all: bool = False, long_fmt: bool = False) -> Tuple[bool, str]:
        """List directory contents in realistic Linux format."""
        resolved = self.cwd if not target else self.resolve_path(target)
        directory = self.rooms.get(resolved)
        if directory is None:
            # Check if target points to a file in its parent dir
            parent_dir = self.rooms.get(posixpath.dirname(resolved))
            base = posixpath.basename(resolved)
            if parent_dir and base in parent_dir.files:
                vf = parent_dir.files[base]
                if long_fmt:
                    return True, f"{vf.permissions} 1 {vf.owner} {vf.group} {vf.size:>6} {vf.mtime} {vf.name}"
                return True, vf.name
            return False, f"ls: cannot access '{target}': No such file or directory"

        if directory.is_locked and resolved != self.cwd:
            req = directory.required_key or "unknown.key"
            return False, f"ls: cannot open directory '{target}': Permission denied (locked by {req})"

        self.ensure_populated(directory)

        entries: List[Tuple[str, bool, str, str, str, int, str]] = []
        if show_all:
            entries.append((".", True, directory.permissions, directory.owner, directory.group, 4096, directory.mtime))
            entries.append(("..", True, "drwxr-xr-x", "root", "root", 4096, directory.mtime))

        for name in sorted(directory.subdirs.keys()):
            if not show_all and name.startswith("."):
                continue
            sub = self.rooms[directory.subdirs[name]]
            suffix = " [LOCKED]" if (sub.is_locked and not long_fmt) else ""
            entries.append((f"{name}{suffix}", True, sub.permissions, sub.owner, sub.group, 4096, sub.mtime))

        for name in sorted(directory.files.keys()):
            if not show_all and name.startswith("."):
                continue
            vf = directory.files[name]
            entries.append((name, False, vf.permissions, vf.owner, vf.group, vf.size, vf.mtime))

        if not entries:
            return True, ""

        if long_fmt:
            lines = [f"total {len(entries) * 4}"]
            for name, is_dir, perms, owner, group, size, mtime in entries:
                lines.append(f"{perms} 1 {owner:<8} {group:<8} {size:>6} {mtime} {name}")
            return True, "\n".join(lines)

        return True, "  ".join(item[0] for item in entries)

    def read_file(self, target: str) -> Tuple[bool, str, Optional[str], Optional[str]]:
        """Read a simulated file.

        Returns:
            (ok, output_text, canary_name_if_triggered, key_id_if_collected)
        """
        resolved = self.resolve_path(target)
        if resolved in self.rooms:
            return False, f"cat: {target}: Is a directory", None, None

        parent_path = posixpath.dirname(resolved)
        file_name = posixpath.basename(resolved)
        parent = self.rooms.get(parent_path)
        if parent is None or file_name not in parent.files:
            return False, f"cat: {target}: No such file or directory", None, None

        if parent.is_locked and parent_path != self.cwd:
            return False, f"cat: {target}: Permission denied", None, None

        vf = parent.files[file_name]
        canary_hit: Optional[str] = None
        key_hit: Optional[str] = None
        output = vf.content

        if vf.is_canary:
            canary_hit = vf.name
            self.opened_canaries.add(resolved)

        if vf.key_id:
            key_hit = vf.key_id
            newly_found = vf.key_id not in self.keyring
            self.keyring.add(vf.key_id)
            banner = (
                f"[+] KEY COLLECTED: '{vf.key_id}' added to your keyring!\n"
                if newly_found
                else f"[*] Key '{vf.key_id}' is already in your keyring.\n"
            )
            output = banner + output

        return True, output.rstrip("\n"), canary_hit, key_hit

    def find_entries(self, target: Optional[str] = None, limit: int = 40) -> Tuple[bool, str]:
        """List already-generated nodes under target without expanding new dungeon rooms."""
        resolved = self.cwd if not target else self.resolve_path(target)
        if resolved not in self.rooms:
            return False, f"find: '{target}': No such file or directory"

        results: List[str] = []
        queue: List[str] = [resolved]
        visited: Set[str] = set()

        while queue and len(results) < limit:
            curr = queue.pop(0)
            if curr in visited or curr not in self.rooms:
                continue
            visited.add(curr)
            results.append(curr)
            d = self.rooms[curr]
            for fname in sorted(d.files.keys()):
                if len(results) >= limit:
                    break
                results.append(posixpath.join(curr, fname))
            for sub_path in sorted(d.subdirs.values()):
                if sub_path not in visited:
                    queue.append(sub_path)

        if len(results) >= limit:
            results.append("... [dungeon mist obscures deeper paths]")
        return True, "\n".join(results)

    @property
    def current_depth(self) -> int:
        room = self.rooms.get(self.cwd)
        return room.depth if room else 0
