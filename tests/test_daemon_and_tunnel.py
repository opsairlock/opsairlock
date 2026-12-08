import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from opsairlock.approval import ApprovalClient
from opsairlock.daemon import run_daemon_loop
from opsairlock.tunnel import open_reverse_tunnel


class TestDaemonAndTunnelClient(unittest.TestCase):
    def test_daemon_polls_and_posts_command_result(self):
        recorded = {}

        class MockControlPlane(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/api/v1/commands/next":
                    raw = json.dumps({
                        "command": {"cmd_id": "cmd_001", "action": "status", "args": []}
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                recorded["path"] = self.path
                recorded["body"] = body
                raw = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = HTTPServer(("127.0.0.1", 0), MockControlPlane)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = ApprovalClient(router_url=f"http://127.0.0.1:{port}", router_token="oar_tok")
            processed = run_daemon_loop(
                client,
                cli_runner=lambda argv: (print(f"RAN:{argv}"), 0)[1],
                once=True,
            )
            self.assertEqual(processed, 1)
            self.assertEqual(recorded["path"], "/api/v1/commands/cmd_001/result")
            self.assertEqual(recorded["body"]["status"], "COMPLETED")
            self.assertIn("RAN:['status']", recorded["body"]["result_text"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_tunnel_client_handles_free_tier_rejection(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def reject_once():
            conn, _ = srv.accept()
            _ = conn.recv(256)
            conn.sendall(b"ERR TUNNEL_REQUIRES_PRO\n")
            conn.close()
            srv.close()

        threading.Thread(target=reject_once, daemon=True).start()
        with self.assertRaises(PermissionError) as ctx:
            open_reverse_tunnel("127.0.0.1", port, "oar_free_token", local_port=8888, use_tls=False)
        self.assertIn("TUNNEL_REQUIRES_PRO", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
