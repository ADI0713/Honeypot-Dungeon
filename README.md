# Honeypot Dungeon

A gamified, high-interaction Python SSH honeypot that disguises itself as an Ubuntu bastion server (`prod-bastion-04`) and traps automated scanners or unauthorized intruders inside an endless, procedurally generated dungeon maze disguised as a deep filesystem — while silently recording telemetry to SQLite and ranking attackers on a retro-arcade terminal dashboard.

## Architecture

```text
  +--------------------+        SSH (Port 2222)       +-----------------------------+
  | Attacker / Botnet  | ===========================> | honeypot/server.py          |
  | ssh / asyncssh     |   Any creds accepted & logged|  - Auto 2048-bit RSA key    |
  +--------------------+                              |  - AsyncIO per-conn tasks   |
                                                      |  - 600s idle timeout        |
                                                      +--------------+--------------+
                                                                     |
                                                                     v
  +--------------------+                              +-----------------------------+
  | honeypot/dungeon.py| <=========================== | honeypot/shell.py           |
  |  - In-memory VFS   |    Simulated commands only   |  - Pure-Python parser       |
  |  - Seeded maze gen |    (ZERO subprocess / eval)  |  - Witty traps & tarpits    |
  |  - Keys & locks    |                              |  - Canary file detection    |
  |  - 500-room cap    |                              +--------------+--------------+
  +--------------------+                                             |
                                                                     v
  +--------------------+        WAL SQLite Reads      +-----------------------------+
  | honeypot/dashboard | <=========================== | honeypot/telemetry.py       |
  |  - Rich Live UI    |                              |  - aiosqlite (honeypot.db)  |
  |  - Active traps    |                              |  - Sessions & command logs  |
  |  - Hall of Shame   |                              |  - Persistence Score engine |
  +--------------------+                              +-----------------------------+
```

## Security & Engineering Guarantees

- **Zero OS Execution:** Attacker input is never passed to `subprocess`, `os.system`, `eval`, or host filesystem APIs. Every directory, file, and command output lives 100% in Python memory.
- **Resource Caps:** Each session enforces a `500`-room generation ceiling (`--max-rooms`), bounded command history, `4096`-byte input line cap, and a `600`-second idle timeout (`--idle-timeout`).
- **Non-Blocking Concurrency:** Powered by `asyncio`, `asyncssh`, and `aiosqlite` in SQLite `WAL` mode so simultaneous attackers and the live UI never block one another.

## Installation

```powershell
cd C:\Users\KGN\.gemini\antigravity\scratch\honeypot-dungeon
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

### Web Demo & Interactive Browser Terminal (Easiest)

Launch the browser-based demo interface (with an interactive trapped SSH shell, one-click **Run Safe Bot Demo**, and live **Hall of Shame** leaderboard):

```powershell
python main.py --mode web --web-host 127.0.0.1 --web-port 8080
```

Then open `http://127.0.0.1:8080` in your browser. (For cloud/PaaS deployments like Render, use `--mode web --web-host 0.0.0.0 --no-ssh`; it automatically reads `$PORT`.)

### Terminal / CLI Modes

Run both the SSH honeypot server and the live retro-arcade dashboard together:

```powershell
python main.py --mode all --port 2222
```

Or run components separately:

```powershell
# Terminal 1: SSH honeypot server only
python main.py --mode server --host 127.0.0.1 --port 2222

# Terminal 2: Live retro-arcade dashboard reading honeypot.db
python main.py --mode dashboard --db honeypot.db

# Quick CLI summary of captured sessions & Hall of Shame
python main.py --mode summary --db honeypot.db
```

Configuration can also be placed in a `.env` file (`HONEYPOT_HOST`, `HONEYPOT_PORT`, `HONEYPOT_DB`, `HONEYPOT_HOST_KEY`, `HONEYPOT_IDLE_TIMEOUT`, `HONEYPOT_MAX_ROOMS`).

## Running the Automated Bot Simulation

With the server listening on `127.0.0.1:2222`:

```powershell
python tests\simulate_bot.py --host 127.0.0.1 --port 2222 --db honeypot.db
```

## Safe Usage Notice

Deploy only on systems and networks you own or are explicitly authorized to monitor. Never expose unauthenticated decoy services on sensitive production hosts without proper network isolation and firewall rules.
