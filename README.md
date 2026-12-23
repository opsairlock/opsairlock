<!-- mcp-name: io.github.opsairlock/opsairlock-mcp -->

# OpsAirlock

Grant temporary, OS-sandboxed SSH and AI Agent (MCP) access to Linux servers with zero permanent SSH key sharing and full local session recording.

- Website & Live Guide: [https://opsairlock.com](https://opsairlock.com) · [User Guide](https://opsairlock.com/docs.html)
- Lightweight Python 3.9+ package (`PyYAML>=6.0` for Compose validation; standard library for all runtime/network code)
- Local-first: root SSH keys never leave your server, and all Warpgate recordings and audit logs remain on your host

## Choose Your Operating Mode

OpsAirlock supports two cleanly decoupled operating modes:

| Mode | Best For | Inbound Ports | Control Plane & AI Guardrail |
| --- | --- | --- | --- |
| Mode 1: Automated Slack Mode (`--proxy router`, default) | Hands-free install & use | Zero public inbound ports (outbound HTTPS 443 only) | Slack `/airlock` buttons + Slack HITL approval for high-risk AI MCP commands |
| Mode 2: Free-Port Local CLI Mode (`--proxy standalone` or `--proxy caddy`) | Self-managed VPS ports, zero cloud dependency | User-opened HTTPS (`8443` / `443`) + Agent SSH (`2222`) | 100% local CLI (`grant`, `revoke`, `audit`, `doctor`); direct SSH MCP relies on OS sandbox + Warpgate recording (no Slack HITL Router) |

## 1. Installation Options

Prerequisites: Linux server or container (Ubuntu 20.04+ / Debian 11+ / Kaggle / Colab / RunPod), Python 3.9+, Docker (optional — use `--runtime native` for Docker-free / systemd-free hosts).

### Option A: Install via `pip`
```bash
pip install opsairlock
```

### Option B: Install via `pipx` (Recommended on Ubuntu 24.04 / Debian 12)
```bash
pipx install opsairlock
```

### Option C: One-Line Installer Script
```bash
curl -fsSL https://opsairlock.com/install.sh | bash
```

### Option D: Install from Source
```bash
git clone https://github.com/opsairlock/opsairlock
cd opsairlock && ./install.sh
```

## 2. Mode 1: Automated Slack Mode (Default)

Run one command on your VPS:
```bash
opsairlock install
```

What it does:
1. Starts a local Warpgate bastion container bound strictly to `127.0.0.1:8888`.
2. Prints a short-lived Slack pairing URL to authorize the OpsAirlock Slack app.
3. Installs and starts the background `opsairlock-daemon` user systemd service (outbound HTTPS only).
4. Close SSH and manage everything from Slack via `/airlock` (`Grant Human`, `Grant AI Agent`, `Audit Report`, `Doctor`, `Revoke All`).

To re-pair later without reinstalling, run `opsairlock connect`.

### Docker-Free / systemd-Free Native Mode (`--runtime native`)

On Linux VPS hosts without Docker, or container platforms without Docker/systemd (Kaggle, Google Colab, RunPod), pass `--runtime native`:

```bash
# Default Docker mode remains unchanged; opt into native single-binary Warpgate explicitly
opsairlock install --runtime native

# Optionally pin the local loopback port (auto-avoids occupied 8888 via 18888+ if omitted)
opsairlock install --runtime native --port 18888
```

What `--runtime native` does:
- Downloads the pinned `warp-tech/warpgate` (`v0.30.0`) binary for `x86_64` or `arm64` with strict SHA-256 verification to `~/.opsairlock/bin/warpgate`.
- Passes `--config ~/.opsairlock/warpgate-data/warpgate.yaml` explicitly and connects to `127.0.0.1:22`. In root container environments (Kaggle/Colab/RunPod) where `127.0.0.1:22` is not listening, automatically launches an isolated loopback-only `sshd` (`127.0.0.1:22`, key-only, `PasswordAuthentication=no`) managed via `~/.opsairlock/run/sshd.pid` without modifying `/etc/ssh/sshd_config`.
- Automatically falls back from `systemd --user` to detached PID-managed background processes (`~/.opsairlock/run/{warpgate,daemon}.pid` and `.log`) when systemd is unavailable.


## 3. Mode 2: Free-Port Local CLI Mode (No Router / No Slack)

If you prefer opening your own VPS ports and managing everything via CLI with zero external dependencies:
```bash
# Standalone HTTPS on port 8443 (self-signed TLS)
opsairlock install --proxy standalone --host your-vps.example.com --port 8443

# Or automatic Let's Encrypt HTTPS on port 443 via Caddy
opsairlock install --proxy caddy --host your-vps.example.com --port 443
```

`opsairlock install` automatically detects `standalone` / `caddy` mode, skips Slack pairing and skips installing the background Router daemon. Manage access directly on the VPS:
```bash
# Issue a 2-hour read-only Human Web SSH pass
opsairlock grant human --profile readonly --ttl 2h --name alex

# Issue a 3-hour AI Agent pass scoped to /opt/myapp
opsairlock grant agent --profile workspace --workdir /opt/myapp --ttl 3h --name claude

# Revoke all active grants immediately
opsairlock revoke --all
```

## 4. Human Web SSH & Three OS Sandboxes

Whether issued from Slack or local CLI, OpsAirlock creates a disposable Linux account (`human-ops-<name>` or `agent-ops-<name>`) scoped to one of three OS sandboxes:

| Sandbox Profile | Best For | OS & Privilege Boundaries |
| --- | --- | --- |
| `readonly` | Log inspection, diagnostics | Unprivileged Linux user. No `sudo`, no `docker` group. |
| `workspace` | Editing code inside a single folder | Unprivileged Linux user scoped to `--workdir`. No `sudo`, no `docker` group. Admin home directories and `/opt/opsairlock` are blocked. |
| `deploy` | Restarting a specific Docker Compose stack or systemd service | Never added to `docker` group. Narrow `NOPASSWD: NOEXEC:` sudoers rule on a root-owned `docker-compose.yml` (`systemctl --no-pager status` for `--service`). Blocks risky compose mounts (`privileged`, `docker.sock`, `pid: host`, `cap_add`, symlinks) by default. |

Remote Deploy Guardrail: In Mode 1 (Slack), remote commands cannot issue `--profile deploy` or `--service` grants by default. To opt in on a specific host, set `OPSAIRLOCK_ALLOW_REMOTE_DEPLOY=1` (and optionally `OPSAIRLOCK_ALLOWED_WORKDIRS=/opt/myapp`) in `~/.opsairlock/.env.airlock`.

## 5. AI Agent Access (MCP)

OpsAirlock includes an MCP server (`opsairlock-mcp`) so AI coding agents (Claude Code, Cursor, Codex) run inside an isolated `agent-ops-*` sandbox without holding root SSH keys.

- In **Mode 1 (Slack)**: MCP routes over zero-port HTTPS 443 through the Approval Router. Default `risk` mode flags common destructive/secret commands as an audit heuristic; for strict production `workspace`/`deploy` hosts, set `OPSAIRLOCK_MCP_APPROVAL_MODE=all` or `OPSAIRLOCK_MCP_ALLOWED_PREFIXES` in `~/.opsairlock/.env.airlock` so every non-whitelisted command requires interactive Slack `[Approve] / [Deny]` confirmation.
- In **Mode 2 (Free-Port CLI)**: `opsairlock grant agent` outputs an MCP config with `OPSAIRLOCK_TRANSPORT=ssh` (direct SSH to your Warpgate port) and no Router credentials. Commands execute directly inside the OS sandbox (`readonly` / `workspace` / `deploy`) with full local Warpgate and MCP audit logging.

Example `.mcp.json` (Mode 1):
```json
{
  "mcpServers": {
    "opsairlock": {
      "command": "uvx",
      "args": ["--from", "opsairlock", "opsairlock-mcp"],
      "env": {
        "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
        "OPSAIRLOCK_ROUTER_TOKEN": "oat_your_temporary_agent_token",
        "OPSAIRLOCK_HOST": "s-yourserver.opsairlock.com",
        "OPSAIRLOCK_USER": "agent-ops-claude",
        "OPSAIRLOCK_TARGET": "prod-server-agent-ops-claude"
      }
    }
  }
}
```

## 6. Pause, Revoke & Audit

```bash
# Immediately revoke all active grants (Kill Switch)
opsairlock revoke --all

# Revoke a single temporary sandbox user
opsairlock revoke human-ops-alex

# Unified local audit summary (Human Web SSH + AI Agent MCP)
opsairlock audit --since 24h
opsairlock audit --since 7d --format md --export audit-report.md

# Read-only host security posture check & active grant status
opsairlock doctor
opsairlock status
```

## 7. CLI Quick Reference

| Command | Description |
| --- | --- |
| `opsairlock install` | Setup airlock; in `router` mode also pairs Slack and installs daemon; in `standalone`/`caddy` mode initializes local CLI only |
| `opsairlock connect` | Re-pair a `router`-mode server with Slack |
| `opsairlock grant human ...` | Issue a temporary Web SSH pass (`--profile`, `--workdir`, `--service`, `--ttl`, `--name`) |
| `opsairlock grant agent ...` | Issue a temporary AI Agent MCP pass |
| `opsairlock revoke <user>` | Revoke a single sandbox user (or `--all` / `--expired`) |
| `opsairlock audit` | Inspect local human & AI agent activity (`--since`, `--user`, `--format`, `--export`) |
| `opsairlock doctor` | Read-only host security hygiene check |
| `opsairlock status` | Show proxy mode, local API status, and active TTL grants |
| `opsairlock uninstall` | Revoke grants, stop daemon/container, clean legacy bastion keys, and remove local state |

## 8. Upgrade, Uninstall & Support

```bash
pip install -U opsairlock && systemctl --user restart opsairlock-daemon
opsairlock uninstall
```

- Recordings and audit logs are stored locally under `~/.opsairlock` (or `OPSAIRLOCK_HOME`) and are never uploaded to the cloud.
- Support: [support@opsairlock.com](mailto:support@opsairlock.com) · [Full Online Docs](https://opsairlock.com/docs.html)

## License

OpsAirlock client is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0-only)**.
