"""Unified Black-Box Audit Engine: risk rules, replay URLs, and AI Audit Digest."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ttl import iso_utc, utc_now

RISK_RULES: List[Tuple[str, str, re.Pattern[str], str]] = [
    # CRITICAL (RED)
    (
        "CRITICAL",
        "SSH_KEY_TAMPER",
        re.compile(
            r"(authorized_keys|/etc/ssh/sshd_config|~/.ssh/|/root/\.ssh/|/home/[^/\s]+/\.ssh/|\$HOME/\.ssh/|\$\{HOME\}/\.ssh/)",
            re.IGNORECASE,
        ),
        "Attempted access or modification of SSH keys or sshd configuration.",
    ),
    (
        "CRITICAL",
        "PERSISTENCE_INSTALL",
        re.compile(
            r"(\bcrontab\b|/etc/cron|/etc/systemd/system|systemctl\s+enable|(>>|tee\s+-a)\s+~/?\.(bashrc|bash_profile|profile|zshrc))",
            re.IGNORECASE,
        ),
        "Potential persistence mechanism installed (cron, systemd, or shell profile).",
    ),
    (
        "CRITICAL",
        "PRIVILEGE_ESCALATION",
        re.compile(
            r"(\buseradd\b|\badduser\b|/etc/sudoers|\bvisudo\b|usermod\s+.*-aG\s+.*sudo|\bpasswd\s+root\b)",
            re.IGNORECASE,
        ),
        "Privilege escalation or new system account creation detected.",
    ),
    (
        "CRITICAL",
        "DESTRUCTIVE_OPS",
        re.compile(
            r"(rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\s+(/|~/|\./|\*|\S+/\*|(?!--)[^\s;&|]+)|\bfind\b.*\s-delete\b|\bmkfs\b|\bdd\s+if=|DROP\s+DATABASE|TRUNCATE\s+TABLE)",
            re.IGNORECASE,
        ),
        "Destructive filesystem or database operation detected.",
    ),
    # WARNING (YELLOW)
    (
        "WARNING",
        "SECRET_ACCESS",
        re.compile(
            r"(\.env\b|id_rsa|id_ed25519|\bsecrets?\b|credentials|\.pem\b|\.key\b|/etc/shadow|\.aws/credentials|\.docker/config\.json|/proc/[^/\s]+/environ)",
            re.IGNORECASE,
        ),
        "Potential read or exposure of secret material or environment files.",
    ),
    (
        "WARNING",
        "FIREWALL_NETWORK",
        re.compile(
            r"(\bufw\b|\biptables\b|\bnft\b|\bfirewall-cmd\b)",
            re.IGNORECASE,
        ),
        "Firewall or network policy modification detected.",
    ),
    (
        "CRITICAL",
        "REMOTE_SCRIPT_EXEC",
        re.compile(
            r"(((curl|wget)\s+[^|]+\|\s*(sh|bash|zsh|python3?))|(base64\s+(-d|--decode)[^|]*\|\s*(sh|bash|zsh|python3?))|((curl|wget)\s+.*(-o|-O)\s+\S+.*(&&|;)\s*(sh|bash|chmod\s+\+x))|((sh|bash|zsh|source|\.)\s+<\(\s*(curl|wget)\b))",
            re.IGNORECASE,
        ),
        "Downloaded or decoded remote script executed via interpreter or process substitution.",
    ),
    (
        "CRITICAL",
        "INTERPRETER_BYPASS",
        re.compile(
            r"(\b(python3?|perl|ruby|node|php)\s+(-c|-e|-r)\s+.*(os\.system|subprocess|pty|socket|exec|eval|visudo|sudoers|authorized_keys|crontab|rm\s+-)|\beval\s+.*(base64|curl|wget|\$\())",
            re.IGNORECASE,
        ),
        "Inline interpreter or eval command attempting privileged/obfuscated execution.",
    ),
    (
        "CRITICAL",
        "SUDO_PRIV_OP",
        re.compile(
            r"(?:\b|/)sudo\b.*(\bdocker\b|\bsystemctl\b|\bchmod\b|\bchown\b|\brm\b|\bsh\b|\bbash\b|\bpython3?\b|\bsu\b|\s-[islu]\b)",
            re.IGNORECASE,
        ),
        "Privileged sudo operation (docker compose, systemctl, or elevated command) requires human approval.",
    ),
    (
        "CRITICAL",
        "SHELL_OBFUSCATION_OR_TMP_EXEC",
        re.compile(
            r"(\$'[^']*\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3})|\b(?:bash|sh|zsh|dash|python3?|perl|ruby|node|php)\s+(?:/tmp/|/var/tmp/|/dev/shm/)\S+|\bxxd\s+-r\b[^|]*\|\s*(?:sh|bash|zsh|python3?)|\$\{?IFS\}?|\bbase64\s+(?:-d|--decode)[^|]*\|\s*xargs\b|\bxargs\b[^|;&]*\b(?:sh|bash|rm\s+-r?f|chmod)\b|/etc/shad[?\[*]|/etc/pass[?\[*])",
            re.IGNORECASE,
        ),
        "Obfuscated shell quoting or execution of a script from a temporary directory detected.",
    ),
]

AI_REVIEW_PROMPT = (
    "You are an independent Linux security auditor. Review the OpsAirlock session "
    "digest below from an external contractor or AI agent. Identify: (1) any unauthorized "
    "persistence, SSH key changes, or secret exfiltration; (2) unexpected config edits; "
    "and (3) concrete verification commands the server owner should run next."
)


def _normalize_command_for_audit(command: str) -> str:
    r"""Strip trivial shell quote-splitting and backslash escapes (e.g. s\udo, r""m) before regex audit."""
    # Remove empty quote splices ("", '') and backslash-escaped word/dot/slash chars
    s = command.replace('""', "").replace("''", "")
    s = re.sub(r"\\([a-zA-Z0-9_./-])", r"\1", s)
    # Collapse single-quoted or double-quoted literal word splices like r'm' or ".e"nv
    s = re.sub(r"(?<=\w)['\"](?=\w)|(?<=\.)['\"](?=\w)|(?<=/)['\"](?=\w)", "", s)
    return s


def classify_command(command: str) -> List[Dict[str, str]]:
    """Evaluate a shell command (raw + de-obfuscated) against all deterministic security rules."""
    norm = _normalize_command_for_audit(command)
    candidates = (command,) if norm == command else (command, norm)
    matches: List[Dict[str, str]] = []
    seen_ids = set()
    for severity, rule_id, pattern, reason in RISK_RULES:
        if any(pattern.search(cand) for cand in candidates) and rule_id not in seen_ids:
            seen_ids.add(rule_id)
            matches.append(
                {
                    "severity": severity,
                    "rule_id": rule_id,
                    "reason": reason,
                }
            )
    return matches


def build_replay_url(base_url: str, session_id: str) -> str:
    clean = base_url.rstrip("/")
    return f"{clean}/@warpgate/admin#/sessions/{session_id}"


def load_mcp_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Load local opsairlock-mcp JSONL entries if present."""
    if not path.exists():
        return []
    entries: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return entries


def build_audit_report(
    sessions: List[Dict[str, Any]],
    commands: List[Dict[str, Any]],
    base_url: str = "https://localhost:8080",
    mcp_entries: Optional[List[Dict[str, Any]]] = None,
    user_filter: Optional[str] = None,
    generated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Converge Warpgate sessions/commands and MCP JSONL logs into Golden I/O report."""
    normalized_sessions: List[Dict[str, Any]] = []
    session_cmd_counts: Dict[str, int] = {}
    findings: List[Dict[str, Any]] = []

    all_commands = list(commands)
    if mcp_entries:
        for entry in mcp_entries:
            sid = entry.get("session_id") or f"mcp-{entry.get('audit_id', 'local')}"
            all_commands.append(
                {
                    "session_id": sid,
                    "actor": entry.get("actor", "agent-mcp"),
                    "channel": "AGENT_MCP",
                    "command": entry.get("command", ""),
                    "timestamp": entry.get("timestamp", ""),
                }
            )
            if not any(s.get("session_id") == sid for s in sessions):
                sessions = list(sessions) + [
                    {
                        "session_id": sid,
                        "actor": entry.get("actor", "agent-mcp"),
                        "channel": "AGENT_MCP",
                        "remote_ip": "mcp-bridge",
                        "started_at": entry.get("timestamp", ""),
                        "ended_at": entry.get("timestamp", ""),
                    }
                ]

    filtered_commands = [
        c for c in all_commands
        if not user_filter or c.get("actor") == user_filter
    ]

    for cmd_obj in filtered_commands:
        sid = str(cmd_obj.get("session_id", "unknown"))
        actor = str(cmd_obj.get("actor", "unknown"))
        channel = str(cmd_obj.get("channel", "HUMAN_WEB_SSH"))
        cmd_text = str(cmd_obj.get("command", ""))
        ts = str(cmd_obj.get("timestamp", ""))

        session_cmd_counts[sid] = session_cmd_counts.get(sid, 0) + 1
        replay_url = build_replay_url(base_url, sid)

        for hit in classify_command(cmd_text):
            findings.append(
                {
                    "severity": hit["severity"],
                    "rule_id": hit["rule_id"],
                    "reason": hit["reason"],
                    "session_id": sid,
                    "actor": actor,
                    "channel": channel,
                    "command": cmd_text,
                    "timestamp": ts,
                    "replay_url": replay_url,
                }
            )

    for sess in sessions:
        actor = str(sess.get("actor", "unknown"))
        if user_filter and actor != user_filter:
            continue
        sid = str(sess.get("session_id", "unknown"))
        normalized_sessions.append(
            {
                "session_id": sid,
                "actor": actor,
                "channel": str(sess.get("channel", "HUMAN_WEB_SSH")),
                "remote_ip": str(sess.get("remote_ip", "unknown")),
                "started_at": str(sess.get("started_at", "")),
                "ended_at": sess.get("ended_at"),
                "command_count": session_cmd_counts.get(sid, 0),
                "replay_url": build_replay_url(base_url, sid),
            }
        )

    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    warning_count = sum(1 for f in findings if f["severity"] == "WARNING")

    if critical_count > 0:
        overall_status = "RED"
    elif warning_count > 0:
        overall_status = "YELLOW"
    else:
        overall_status = "GREEN"

    return {
        "generated_at": generated_at or iso_utc(utc_now()),
        "overall_status": overall_status,
        "summary": {
            "total_sessions": len(normalized_sessions),
            "total_commands": len(filtered_commands),
            "critical_count": critical_count,
            "warning_count": warning_count,
        },
        "findings": findings,
        "sessions": normalized_sessions,
        "ai_review_prompt": AI_REVIEW_PROMPT,
    }


def render_terminal(report: Dict[str, Any]) -> str:
    """Render 3-second scannable terminal report."""
    status = report["overall_status"]
    badge = {"RED": "[RED - CRITICAL]", "YELLOW": "[YELLOW - WARNING]", "GREEN": "[GREEN - CLEAN]"}[status]
    s = report["summary"]
    lines = [
        f"=== OpsAirlock Audit Report {badge} ===",
        f"Generated : {report['generated_at']}",
        f"Sessions  : {s['total_sessions']} | Commands: {s['total_commands']} | "
        f"Critical: {s['critical_count']} | Warnings: {s['warning_count']}",
        "",
    ]
    if report["findings"]:
        lines.append("Risk Findings:")
        for f in report["findings"]:
            lines.append(
                f"  [{f['severity']}] {f['rule_id']} ({f['actor']} via {f['channel']})"
            )
            lines.append(f"    cmd    : {f['command']}")
            lines.append(f"    replay : {f['replay_url']}")
    else:
        lines.append("Risk Findings: None detected.")

    if report["sessions"]:
        lines.append("")
        lines.append("Recent Sessions:")
        for sess in report["sessions"]:
            lines.append(
                f"  - {sess['session_id']} | {sess['actor']} ({sess['channel']}) "
                f"| IP: {sess['remote_ip']} | cmds: {sess['command_count']}"
            )
            lines.append(f"    replay : {sess['replay_url']}")
    base_url = ""
    if report["sessions"]:
        base_url = report["sessions"][0]["replay_url"].split("/@warpgate/admin")[0]
    if base_url:
        lines.append("")
        lines.append(f"Full Command Log : {base_url}/@warpgate/admin#/log")
        lines.append(f"All Video Replays: {base_url}/@warpgate/admin#/sessions")
        if ".opsairlock.com" in base_url:
            lines.append("Note: /@warpgate/admin is blocked on public subdomains by default; use 'ssh -L 8888:127.0.0.1:8888 <vps>' and open https://127.0.0.1:8888/@warpgate/admin to view replays.")
    return "\n".join(lines)


def render_markdown(report: Dict[str, Any]) -> str:
    """Render token-efficient AI Audit Digest in Markdown."""
    s = report["summary"]
    lines = [
        f"# OpsAirlock AI Audit Digest ({report['overall_status']})",
        "",
        f"> **AI Reviewer Prompt**: {report['ai_review_prompt']}",
        "",
        f"- **Generated (UTC)**: `{report['generated_at']}`",
        f"- **Overall Risk**: `{report['overall_status']}`",
        f"- **Totals**: {s['total_sessions']} sessions, {s['total_commands']} commands, "
        f"{s['critical_count']} critical, {s['warning_count']} warnings",
        "",
        "## Flagged Commands",
    ]
    if report["findings"]:
        lines.append("| Severity | Rule | Actor | Channel | Command | Replay |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            safe_cmd = f["command"].replace("|", "\\|")
            lines.append(
                f"| **{f['severity']}** | `{f['rule_id']}` | `{f['actor']}` | "
                f"`{f['channel']}` | `{safe_cmd}` | [Replay]({f['replay_url']}) |"
            )
    else:
        lines.append("No critical or warning commands detected.")

    lines.extend(["", "## Sessions"])
    if report["sessions"]:
        lines.append("| Session | Actor | Channel | Source IP | Commands | Replay |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for sess in report["sessions"]:
            lines.append(
                f"| `{sess['session_id']}` | `{sess['actor']}` | `{sess['channel']}` | "
                f"`{sess['remote_ip']}` | {sess['command_count']} | [Replay]({sess['replay_url']}) |"
            )
    else:
        lines.append("No sessions recorded in this window.")
    return "\n".join(lines) + "\n"


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"
