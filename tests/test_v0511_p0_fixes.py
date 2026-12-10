"""v0.5.11 P0 regression tests: fail-safe revoke, strict router/free-port isolation, WS extension strip, TTL clamp sync."""

import io
import os
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

import opsairlock.cli as cli_mod
from opsairlock.config import save_env
from opsairlock.daemon import execute_remote_action
from opsairlock.ttl import GrantRegistry, iso_utc, utc_now
from opsairlock.ws_codec import client_ws_handshake, compute_ws_accept


class TestV0511P0Fixes(unittest.TestCase):
    def test_p0_2_revoke_tears_down_os_and_router_even_if_warpgate_down(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "PROXY_MODE": "router",
                    "TARGET_NAME": "prod-1",
                    "ADMIN_USERNAME": "admin",
                    "WARPGATE_ADMIN_PASSWORD": "pw",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_test_123",
                },
                home=home,
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}):
                reg = GrantRegistry()
                reg.add_grant(username="agent-ops-k1", mode="agent", target="prod-1", ttl_str="1h")

                torn_down = []
                revoked_tokens = []

                class BrokenWarpgate:
                    def __init__(self, *a, **kw):
                        pass

                    def delete_user_by_name(self, name):
                        raise RuntimeError("Warpgate container unreachable")

                    def delete_role_by_name(self, name):
                        raise RuntimeError("Warpgate container unreachable")

                    def delete_target_by_name(self, name):
                        raise RuntimeError("Warpgate container unreachable")

                class FakeRouterClient:
                    def __init__(self, *a, **kw):
                        pass

                    def revoke_agent_tokens(self, actor="", revoke_all=False):
                        revoked_tokens.append((actor, revoke_all))
                        return 1

                err = io.StringIO()
                out = io.StringIO()
                with (
                    mock.patch.object(cli_mod, "WarpgateClient", BrokenWarpgate),
                    mock.patch.object(cli_mod, "ApprovalClient", FakeRouterClient),
                    mock.patch.object(cli_mod, "teardown_sandbox_user", side_effect=lambda u: torn_down.append(u)),
                    mock.patch.object(cli_mod, "list_os_sandbox_users", return_value=[]),
                    mock.patch.object(cli_mod, "write_runtime_files", return_value={"compose": home / "missing.yml"}),
                    mock.patch.object(cli_mod, "_sync_warpgate_yaml"),
                    redirect_stdout(out),
                    redirect_stderr(err),
                ):
                    rc = cli_mod.main(["revoke", "--all"])

                self.assertEqual(rc, 0)
                self.assertEqual(torn_down, ["agent-ops-k1"])
                self.assertEqual(revoked_tokens, [("", True)])
                self.assertEqual(GrantRegistry().list_active(), [])
                self.assertIn("Warpgate user cleanup failed", err.getvalue())

    def test_p0_3_strict_mode_isolation_router_vs_standalone(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env({"PROXY_MODE": "router", "TARGET_NAME": "prod-1", "EXTERNAL_HOST": "s-1.opsairlock.com"}, home=home)
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False):
                os.environ.pop("OPSAIRLOCK_SLACK_DISPATCH", None)
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(cli_mod.main(["grant", "human", "--ttl", "1h", "--dry-run"]), 1)
                    self.assertEqual(cli_mod.main(["grant", "agent", "--ttl", "1h", "--dry-run"]), 1)
                self.assertIn("Slack", err.getvalue())

                seen_flag = []

                def _fake_cli(argv):
                    seen_flag.append(os.environ.get("OPSAIRLOCK_SLACK_DISPATCH"))
                    return 0

                res = execute_remote_action("grant", ["human", "--ttl", "1h"], cli_runner=_fake_cli)
                self.assertEqual(res["status"], "COMPLETED")
                self.assertEqual(seen_flag, ["1"])
                self.assertIsNone(os.environ.get("OPSAIRLOCK_SLACK_DISPATCH"))

            save_env(
                {
                    "PROXY_MODE": "standalone",
                    "TARGET_NAME": "prod-1",
                    "EXTERNAL_HOST": "203.0.113.10",
                    "EXTERNAL_PORT": "8080",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_leftover_should_not_be_used",
                },
                home=home,
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}):
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(cli_mod.main(["connect", "--token", "oar_x"]), 1)
                    self.assertEqual(cli_mod.main(["daemon", "--once"]), 1)
                self.assertIn("local-only", err.getvalue())

                with (
                    mock.patch.object(cli_mod, "ApprovalClient", side_effect=AssertionError("Router must not be called in standalone mode")),
                    redirect_stdout(io.StringIO()),
                ):
                    rc = cli_mod.main(["grant", "human", "--name", "local1", "--ttl", "1h", "--dry-run"])
                    self.assertEqual(rc, 0)

    def test_p0_4_client_ws_handshake_strips_extensions(self):
        s_client, s_server = socket.socketpair()
        captured = {}

        def _server():
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = s_server.recv(4096)
                if not chunk:
                    break
                data += chunk
            captured["req"] = data.decode("utf-8", errors="replace")
            ws_key = ""
            for ln in captured["req"].split("\r\n"):
                if ln.lower().startswith("sec-websocket-key:"):
                    ws_key = ln.split(":", 1)[1].strip()
            accept = compute_ws_accept(ws_key)
            s_server.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )

        t = threading.Thread(target=_server, daemon=True)
        t.start()
        try:
            code, _ = client_ws_handshake(
                s_client,
                "127.0.0.1:8888",
                "/@warpgate/api/ssh",
                extra_headers={"Sec-WebSocket-Extensions": "permessage-deflate"},
            )
            self.assertEqual(code, 101)
            t.join(timeout=1.0)
            self.assertNotIn("sec-websocket-extensions", captured.get("req", "").lower())
        finally:
            s_client.close()
            s_server.close()

    def test_p0_6_grant_agent_syncs_clamped_router_expires_at(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "PROXY_MODE": "router",
                    "TARGET_NAME": "prod-1",
                    "EXTERNAL_HOST": "s-1.opsairlock.com",
                    "ADMIN_USERNAME": "admin",
                    "WARPGATE_ADMIN_PASSWORD": "pw",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_admin_123",
                },
                home=home,
            )
            clamped_exp = iso_utc(utc_now() + timedelta(hours=3))
            captured_sched = {}

            class FakeApproval:
                def __init__(self, *a, **kw):
                    pass

                def mint_agent_token_details(self, actor, expires_at):
                    return {"agent_token": "oat_clamped_123", "expires_at": clamped_exp, "ttl_clamped": True}

            class FakeWG:
                def __init__(self, *a, **kw):
                    pass

                def enable_ssh_auto_accept(self):
                    pass

                def ensure_role(self, name):
                    return {"id": "r1"}

                def ensure_ssh_target(self, *a, **kw):
                    return {"id": "t1"}

                def bind_target_role(self, *a, **kw):
                    pass

                def create_scoped_user(self, *a, **kw):
                    return {"id": "u1"}

            def _fake_sched(username, ttl_seconds, cli_bin="opsairlock", dry_run=False):
                captured_sched["ttl_seconds"] = ttl_seconds
                return {"backend": "test", "command": ""}

            with (
                mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home), "OPSAIRLOCK_SLACK_DISPATCH": "1"}),
                mock.patch.object(cli_mod, "ApprovalClient", FakeApproval),
                mock.patch.object(cli_mod, "WarpgateClient", FakeWG),
                mock.patch.object(cli_mod, "apply_sandbox_plan"),
                mock.patch.object(cli_mod, "schedule_auto_revoke", side_effect=_fake_sched),
                mock.patch.object(cli_mod.subprocess, "run", return_value=mock.Mock(stdout="", returncode=0)),
                redirect_stdout(io.StringIO()),
            ):
                rc = cli_mod.main(["grant", "agent", "--name", "bot1", "--ttl", "24h"])

                self.assertEqual(rc, 0)
                active = GrantRegistry().list_active()
                self.assertEqual(len(active), 1)
                self.assertEqual(active[0]["expires_at"], clamped_exp)
                self.assertLessEqual(captured_sched["ttl_seconds"], 3 * 3600 + 5)


if __name__ == "__main__":
    unittest.main()
