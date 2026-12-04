import io
import json
import tempfile
import unittest
from pathlib import Path

from opsairlock.audit_engine import build_audit_report, load_mcp_jsonl
from opsairlock.mcp_server import OpsAirlockMCPServer


class TestMCPServer(unittest.TestCase):
    def test_jsonrpc_stdio_protocol_and_audit_convergence(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "mcp-audit.jsonl"
            server = OpsAirlockMCPServer(
                host="bastion.example.com",
                ssh_port=2222,
                user="agent-ops-9999",
                target="prod-server",
                audit_log=log_path,
                dry_run=True,
            )

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "airlock_status", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "airlock_exec",
                        "arguments": {"command": "cat /app/.env"},
                    },
                },
            ]
            in_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
            out_buf = io.StringIO()
            server.serve_stdio(stdin=in_buf, stdout=out_buf)

            responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(responses), 4)  # notification returns None
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "opsairlock-mcp")
            tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
            self.assertIn("airlock_exec", tool_names)
            self.assertIn("airlock_status", tool_names)

            exec_payload = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertEqual(exec_payload["exit_code"], 0)
            self.assertIn("[dry-run]", exec_payload["stdout"])

            # Verify JSONL audit log converges cleanly into OpsAirlock audit engine
            entries = load_mcp_jsonl(log_path)
            self.assertEqual(len(entries), 1)
            report = build_audit_report(sessions=[], commands=[], mcp_entries=entries)
            self.assertEqual(report["overall_status"], "YELLOW")
            self.assertEqual(report["findings"][0]["rule_id"], "SECRET_ACCESS")
            self.assertEqual(report["findings"][0]["channel"], "AGENT_MCP")


if __name__ == "__main__":
    unittest.main()
