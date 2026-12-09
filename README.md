<!-- mcp-name: io.github.opsairlock/opsairlock-mcp -->

# OpsAirlock

**Grant temporary, OS-sandboxed SSH and AI Agent (MCP) access to Linux servers — managed from Slack with zero permanent SSH key sharing and full local session replay.**

- Website & Live Guide: [https://opsairlock.com](https://opsairlock.com) · [User Guide](https://opsairlock.com/docs.html)
- Zero third-party Python dependencies (`dependencies = []`, Python 3.9+)
- Opens **zero public inbound ports** by default (outbound HTTPS control channel + local loopback Warpgate bastion)
- Local-first: root SSH keys never leave your server, and all session recordings & audit logs remain on your host

---

## 1. Installation Options

**Prerequisites:** Linux server (Ubuntu 20.04+ / Debian 11+ recommended), Python 3.9+, Docker, and a Slack workspace.

### Option A: Install via `pip` (Simplest)
```bash
pip install opsairlock
opsairlock install
```

### Option B: Install via `pipx` (Recommended on Ubuntu 24.04 / Debian 12)
Avoids PEP 668 `externally-managed-environment` errors:
```bash
pipx install opsairlock
opsairlock install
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

---

## 2. First-Time Setup & Slack Pairing

Running `opsairlock install` completes setup in under 60 seconds:
1. Starts an unmodified local Warpgate bastion container bound strictly to `127.0.0.1:8888`.
2. Installs and starts the background `opsairlock-daemon` systemd service (outbound HTTPS only).
3. Prints a short-lived Slack pairing URL — click to authorize the OpsAirlock Slack app in your workspace.
4. Type `/airlock` in Slack to open the interactive button control panel (`Grant Human`, `Grant AI Agent`, `Audit Report`, `Doctor`, `Revoke All`).

To re-pair later without reinstalling, run `opsairlock connect`. To check health at any time, run `opsairlock status`.

---

## 3. Human Web SSH & Three OS Sandboxes

From Slack (`/airlock` → **Grant Human**) or CLI, OpsAirlock creates a disposable Linux account (`human-ops-<name>`) and issues a 15-minute signed pass link with browser Web SSH:

| Sandbox Profile | Best For | OS & Privilege Boundaries |
| --- | --- | --- |
| `readonly` | Log inspection, diagnostics | Unprivileged Linux user. No `sudo`, no `docker` group. |
| `workspace` | Editing code inside a single folder | Unprivileged Linux user scoped to `--workdir`. No `sudo`, no `docker` group. Hidden admin home directories and `/opt/opsairlock` are blocked. |
| `deploy` | Restarting a specific Docker Compose stack or systemd service | Never added to `docker` group. Narrow `NOPASSWD: NOEXEC:` sudoers rule on a root-owned `docker-compose.yml` (`systemctl --no-pager status` for `--service`). Blocks risky compose mounts (`privileged`, `docker.sock`, `pid: host`, `cap_add`, symlinks) by default. |

### Local CLI Examples
```bash
# 2-hour read-only pass
opsairlock grant human --profile readonly --ttl 2h --name alex

# 4-hour workspace pass scoped to /opt/myapp
opsairlock grant human --profile workspace --workdir /opt/myapp --ttl 4h --name dev1

# 1-hour deploy pass scoped to a Compose project (and optional systemd service)
opsairlock grant human --profile deploy --workdir /opt/myapp --service myapp.service --ttl 1h --name release
```

> **Remote Deploy Guardrail:** By default, remote Slack commands cannot issue `--profile deploy` or `--service` grants. To opt in on a specific host, set `OPSAIRLOCK_ALLOW_REMOTE_DEPLOY=1` (and optionally `OPSAIRLOCK_ALLOWED_WORKDIRS=/opt/myapp`) in `~/.opsairlock/.env.airlock`.

---

## 4. AI Agent Access (MCP) & Human-in-the-Loop Guardrail

OpsAirlock includes an MCP server (`opsairlock-mcp`) so AI coding agents (Claude Code, Cursor, Codex) run inside an isolated `agent-ops-*` sandbox without holding root SSH keys.

1. Run `/airlock` → **Grant AI Agent** in Slack (or `opsairlock grant agent --profile readonly --ttl 2h --name claude`).
2. Copy the generated MCP JSON block into your IDE's `.mcp.json`:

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

*(Without `uvx`, install locally via `pip install opsairlock` and set `"command": "opsairlock-mcp"` with `"args": []`.)*

> **Security Boundary & Threat Model:** The primary isolation boundary is the ephemeral Linux OS sandbox (`readonly`, `workspace`, `deploy`) plus automatic TTL teardown. Regex-based Human-in-the-Loop (HITL) Slack approval is a secondary safety guardrail that pauses destructive commands and fails closed if denied or timed out.

---

## 5. Pause, Revoke & Resume Access

### Option A: Pause All Active Grants (Keep Slack Pairing & Recordings)
Click **Revoke All** in Slack (`/airlock`) or run:
```bash
opsairlock revoke --all
```
Immediately locks and deletes all temporary `human-ops-*` and `agent-ops-*` accounts, sends `SIGKILL` to lingering processes, deletes temporary sudoers rules and home directories, and invalidates active AI agent tokens. To resume later, run `/airlock` in Slack and issue a fresh pass.

### Option B: Revoke a Single User
```bash
opsairlock revoke human-ops-alex
```
`opsairlock revoke` strictly accepts only temporary OpsAirlock sandbox accounts (`human-ops-*` / `agent-ops-*`) recorded in the local grant registry. System accounts (`ubuntu`, `root`, `postgres`, etc.) are always refused.

### Option C: Full Control-Plane Pause (Stop Daemon)
```bash
# Pause background daemon completely
systemctl --user stop opsairlock-daemon

# Resume when ready
systemctl --user start opsairlock-daemon
```

### 4-Command Teardown Verification
```bash
id human-ops-alex              # Confirm Linux account is deleted
ps -u human-ops-alex           # Confirm zero lingering processes
sudo ls -la /etc/sudoers.d/    # Confirm temporary sudoers rule is gone
ls -la /home/                  # Confirm temporary home directory is removed
```

---

## 6. Audit Reports & Security Doctor

```bash
# Unified local audit summary (human Web SSH + AI Agent MCP)
opsairlock audit --since 24h

# Export Markdown audit report
opsairlock audit --since 7d --format md --export audit-report.md

# Read-only host security posture check
opsairlock doctor

# Daemon health, pairing status, and active TTL grants
opsairlock status
```

---

## 7. CLI Quick Reference

| Command | Description |
| --- | --- |
| `opsairlock install` | All-in-one setup: local Warpgate container, daemon service, and Slack pairing |
| `opsairlock connect` | Re-pair an installed server with Slack |
| `opsairlock grant human ...` | Issue a temporary Web SSH pass (`--profile`, `--workdir`, `--service`, `--ttl`, `--name`) |
| `opsairlock grant agent ...` | Issue a temporary AI Agent MCP pass with HITL Slack approval |
| `opsairlock revoke <user>` | Revoke a single sandbox user (or `--all` / `--expired`) |
| `opsairlock audit` | Inspect local human & AI agent activity (`--since`, `--user`, `--format`, `--export`) |
| `opsairlock doctor` | Read-only host security hygiene check |
| `opsairlock status` | Show daemon status, Slack pairing, and active TTL grants |
| `opsairlock uninstall` | Revoke grants, stop daemon/container, clean legacy bastion keys, and remove local state |

---

## 8. Upgrade, Uninstall & Troubleshooting

### Upgrade
```bash
# pip
pip install -U opsairlock && systemctl --user restart opsairlock-daemon

# pipx
pipx upgrade opsairlock && systemctl --user restart opsairlock-daemon

# installer script
curl -fsSL https://opsairlock.com/install.sh | bash
```

### Uninstall
```bash
opsairlock uninstall
```

### FAQ
- **`externally-managed-environment` on Ubuntu 24.04 / Debian 12:** Use `pipx install opsairlock` instead of system `pip`.
- **Server appears offline in Slack:** Inspect logs with `journalctl --user -u opsairlock-daemon -n 50` and restart with `systemctl --user restart opsairlock-daemon`.
- **Server rebooted during an active grant:** Expired grants are automatically swept every 5 minutes via a local periodic schedule.
- **Where are recordings stored?** Locally under `~/.opsairlock` (or `OPSAIRLOCK_HOME`). Recordings are never uploaded to the cloud.
- **Support:** [hello@opsairlock.com](mailto:hello@opsairlock.com) · [Full Online Docs](https://opsairlock.com/docs.html)

---

## License

OpsAirlock client is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0-only)** — free to inspect, audit, and self-host; network-facing derivatives must disclose source under AGPL-3.0.
