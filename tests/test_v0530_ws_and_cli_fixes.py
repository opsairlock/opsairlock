"""v0.5.31 regression tests: WebSocket X-Forwarded-Host/Proto, stderr capture, and non-UID-1000 TLS cert chmod."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import _ensure_warpgate_tls_cert_readable
from opsairlock.daemon import _bridge_ws_stream_inner, execute_remote_action


class TestV0530WsAndCliFixes(unittest.TestCase):
    def test_version_is_0530(self) -> None:
        self.assertEqual(__version__, "0.5.31")

    def test_execute_remote_action_captures_stderr(self) -> None:
        def _failing_runner(argv):
            print("PermissionError: tls.certificate.pem", file=sys.stderr)
            return 1

        res = execute_remote_action("grant", ["--duration", "1h"], cli_runner=_failing_runner)
        self.assertEqual(res["status"], "FAILED")
        self.assertIn("PermissionError: tls.certificate.pem", res["result_text"])

    def test_ws_bridge_injects_x_forwarded_host_and_proto(self) -> None:
        captured = {}

        def _fake_handshake(sock, host_header, path, extra_headers=None):
            captured["host_header"] = host_header
            captured["path"] = path
            captured["headers"] = dict(extra_headers or {})
            return 401, {}

        fake_client = mock.MagicMock()
        fake_client.router_url = "https://router.opsairlock.com"
        fake_client.router_token = "tok_test"
        fake_sock = mock.MagicMock()

        with mock.patch("opsairlock.daemon.socket.create_connection", return_value=fake_sock),              mock.patch("opsairlock.daemon.client_ws_handshake", side_effect=_fake_handshake):
            _bridge_ws_stream_inner(
                fake_client,
                "http://127.0.0.1:8888",
                {
                    "stream_id": "ws_1234567890abcdef",
                    "path": "/@warpgate/api/web-ssh/sessions/abc/stream",
                    "headers": {
                        "Origin": "https://s-e4e8b2b27c68.opsairlock.com",
                        "Cookie": "warpgate-http-session=xyz",
                        "X-Forwarded-For": "104.22.222.68",
                        "X-Forwarded-Host": "evil.example.com",
                    },
                },
                external_host="s-e4e8b2b27c68.opsairlock.com",
            )

        self.assertEqual(captured["headers"].get("X-Forwarded-Proto"), "https")
        self.assertEqual(captured["headers"].get("X-Forwarded-Host"), "s-e4e8b2b27c68.opsairlock.com")
        self.assertEqual(captured["headers"].get("X-Forwarded-For"), "104.22.222.68")
        self.assertEqual(captured["headers"].get("Origin"), "https://s-e4e8b2b27c68.opsairlock.com")

    def test_ensure_warpgate_tls_cert_readable_chmods_dir_and_cert_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "tls.certificate.pem").write_text("CERT", encoding="utf-8")
            (d / "tls.key.pem").write_text("KEY", encoding="utf-8")
            calls = []
            with mock.patch("opsairlock.cli.subprocess.run", side_effect=lambda cmd, **kw: calls.append(cmd)):
                _ensure_warpgate_tls_cert_readable(d)
            self.assertIn(["sudo", "chmod", "755", str(d)], calls)
            self.assertIn(["sudo", "chmod", "644", str(d / "tls.certificate.pem")], calls)
            for cmd in calls:
                self.assertNotIn("tls.key.pem", " ".join(cmd))


if __name__ == "__main__":
    unittest.main()
