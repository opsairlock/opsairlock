import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from opsairlock.approval import ApprovalClient
from opsairlock.mcp_server import OpsAirlockMCPServer


class TestApprovalAndPairingClient(unittest.TestCase):
    def test_fail_closed_when_no_router_connected(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "mcp.jsonl"
            client = ApprovalClient(router_url="", router_token="")
            mcp = OpsAirlockMCPServer(
                user="agent-ops-safe",
                audit_log=log_path,
                dry_run=True,
                approval_client=client,
            )
            res = mcp.execute_remote_command("rm -rf /")
            self.assertEqual(res["exit_code"], 126)
            self.assertEqual(res["verdict"], "DENIED_NO_ROUTER")
            entry = json.loads(log_path.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["verdict"], "DENIED_NO_ROUTER")

    def test_pairing_and_approval_contract_with_mock_router(self):
        state = {"pair_polls": 0, "apr_polls": 0}

        class MockRouterHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/api/v1/pair/start":
                    self._send(201, {
                        "pair_code": "pair_abc123",
                        "pair_url": "https://router.opsairlock.com/pair/pair_abc123",
                        "telegram_url": "https://t.me/OpsAirlockBot?start=pair_abc123",
                    })
                elif self.path == "/api/v1/approvals":
                    self._send(201, {"request_id": "apr_mock001", "status": "PENDING"})

            def do_GET(self):
                if self.path == "/api/v1/pair/pair_abc123":
                    state["pair_polls"] += 1
                    if state["pair_polls"] >= 2:
                        self._send(200, {"status": "COMPLETED", "token": "oar_paired_tok", "channel_user": "@founder"})
                    else:
                        self._send(200, {"status": "PENDING"})
                elif self.path == "/api/v1/approvals/apr_mock001":
                    state["apr_polls"] += 1
                    verdict = "APPROVED" if state["apr_polls"] >= 2 else "PENDING"
                    self._send(200, {"request_id": "apr_mock001", "status": verdict, "decided_by": "@founder"})

        srv = HTTPServer(("127.0.0.1", 0), MockRouterHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            seen_urls = []
            client = ApprovalClient(
                router_url=f"http://127.0.0.1:{port}",
                server_label="eu-prod-1",
                poll_interval=0.02,
                timeout_seconds=3.0,
            )
            paired = client.start_pairing(channel_type="telegram", on_pair_url=lambda info: seen_urls.append(info["pair_url"]))
            self.assertEqual(paired["token"], "oar_paired_tok")
            self.assertEqual(len(seen_urls), 1)

            with tempfile.TemporaryDirectory() as tmp:
                authed_client = ApprovalClient(
                    router_url=f"http://127.0.0.1:{port}",
                    router_token=paired["token"],
                    server_label="eu-prod-1",
                    poll_interval=0.02,
                    timeout_seconds=3.0,
                )
                mcp = OpsAirlockMCPServer(
                    user="agent-ops-1",
                    audit_log=Path(tmp) / "mcp.jsonl",
                    dry_run=True,
                    approval_client=authed_client,
                )
                res = mcp.execute_remote_command("crontab -l")
                self.assertEqual(res["verdict"], "APPROVED")
                self.assertEqual(res["exit_code"], 0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
