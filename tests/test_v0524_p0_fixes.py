"""Regression tests for OpsAirlock client v0.5.24 P0 fixes.

Covers:
1. P0-1: execute_mcp_command enforces timeout inside the os_user UID boundary via
   `exec timeout -k 5 <timeout> /bin/bash --noprofile --norc -c "$1"` (avoiding
   EPERM/deadlock from parent SIGKILL on setuid sudo) and normalizes exit code 124.
2. P0-2: client ws_codec.relay_ws_pair decouples frame_io_timeout from idle_timeout
   to defeat slowloris partial-frame pinning, and client_ws_handshake rejects
   truncated/incomplete response headers lacking CRLFCRLF.
3. P0-3: sandbox.build_sandbox_plan uses `chown -h` / `chown -h -R` for deploy
   profile, and sandbox.apply_sandbox_plan fails closed for deploy/workspace
   when root-owned /usr/local/sbin/opsairlock-priv-helper is absent.
4. Version alignment across __version__, pyproject.toml, server.json, and install.sh (v0.5.24).
"""

from __future__ import annotations

import json
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.daemon import execute_mcp_command
from opsairlock.sandbox import apply_sandbox_plan, build_sandbox_plan
from opsairlock.ttl import GrantRegistry
from opsairlock.ws_codec import client_ws_handshake, relay_ws_pair


class TestV0524P0Fixes(unittest.TestCase):
    def test_version_alignment(self) -> None:
        self.assertEqual(__version__, "0.5.24")
        root = Path(__file__).resolve().parent.parent
        self.assertIn('version = "0.5.24"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(sj["version"], "0.5.24")
        self.assertEqual(sj["packages"][0]["version"], "0.5.24")
        self.assertIn("v0.5.24", (root / "install.sh").read_text(encoding="utf-8"))

    def test_p0_1_mcp_exec_uses_in_sandbox_timeout_and_handles_rc_124(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = GrantRegistry(path=Path(td) / "grants.json")
            reg.add_grant("agent-ops-t1", "agent", "prod-server", "1h", profile="readonly")

            captured_cmds = []

            def fake_run(cmd, **kwargs):
                captured_cmds.append((list(cmd), kwargs.get("timeout")))
                return subprocess.CompletedProcess(cmd, 124, stdout="", stderr="")

            with mock.patch("opsairlock.daemon.subprocess.run", side_effect=fake_run):
                res = execute_mcp_command(["agent-ops-t1", "12", "sleep 999"], registry=reg)

            self.assertEqual(res["status"], "FAILED")
            payload = json.loads(res["result_text"])
            self.assertEqual(payload["exit_code"], 124)
            self.assertIn("timed out after 12s", payload["stderr"])

            self.assertEqual(len(captured_cmds), 1)
            cmd, outer_timeout = captured_cmds[0]
            self.assertEqual(cmd[:8], ["sudo", "-n", "-u", "agent-ops-t1", "--", "/bin/bash", "--noprofile", "--norc"])
            self.assertEqual(cmd[8], "-c")
            self.assertIn("exec timeout -k 5 12 /bin/bash --noprofile --norc -c \"$1\"", cmd[9])
            self.assertEqual(cmd[10], "--")
            self.assertEqual(cmd[11], "sleep 999")
            self.assertEqual(outer_timeout, 27)

    def test_p0_2_client_ws_slowloris_partial_frame_and_truncated_handshake(self) -> None:
        a_client, a_srv = socket.socketpair()
        b_client, b_srv = socket.socketpair()
        try:
            a_client.sendall(b"\x82\x32")
            t0 = time.monotonic()
            relay_ws_pair(
                a_srv,
                b_srv,
                idle_timeout=1800.0,
                frame_io_timeout=0.5,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0, f"Partial WS frame stalled for {elapsed:.2f}s")
        finally:
            for s in (a_client, a_srv, b_client, b_srv):
                try:
                    s.close()
                except OSError:
                    pass

        c_sock, s_sock = socket.socketpair()
        try:
            def _send_truncated() -> None:
                try:
                    s_sock.recv(4096)
                    s_sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket")
                finally:
                    s_sock.close()

            t = threading.Thread(target=_send_truncated, daemon=True)
            t.start()
            with self.assertRaises(ValueError):
                client_ws_handshake(c_sock, "127.0.0.1:8888", "/@warpgate/ws")
            t.join(timeout=2.0)
        finally:
            c_sock.close()

    def test_p0_3_sandbox_deploy_chown_no_dereference_and_fail_closed_without_helper(self) -> None:
        plan = build_sandbox_plan("deploy", "agent-ops-d2", workdir="/srv/myapp")
        cmds = plan["commands"]
        self.assertIn(["sudo", "chown", "-h", "root:root", "/srv/myapp"], cmds)
        self.assertIn(["sudo", "chown", "-h", "root:root", "/srv/myapp/docker-compose.yml"], cmds)
        self.assertIn(["sudo", "chown", "-h", "root:root", "/srv/myapp/.env"], cmds)
        self.assertIn(["sudo", "chown", "-h", "-R", "agent-ops-d2:agent-ops-d2", "/srv/myapp/workspace"], cmds)
        self.assertNotIn(["sudo", "chown", "-R", "agent-ops-d2:agent-ops-d2", "/srv/myapp/workspace"], cmds)

        with mock.patch("opsairlock.sandbox._resolve_priv_helper", return_value=None):
            with self.assertRaises(RuntimeError) as ctx_deploy:
                apply_sandbox_plan(plan, runner=None)
            self.assertIn("opsairlock-priv-helper", str(ctx_deploy.exception))

            ws_plan = build_sandbox_plan("workspace", "agent-ops-w2", workdir="/srv/myapp")
            with self.assertRaises(RuntimeError) as ctx_ws:
                apply_sandbox_plan(ws_plan, runner=None)
            self.assertIn("opsairlock-priv-helper", str(ctx_ws.exception))


if __name__ == "__main__":
    unittest.main()
