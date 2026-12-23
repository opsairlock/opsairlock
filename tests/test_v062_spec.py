"""Contract tests for OpsAirlock v0.6.2 (host_summary, thread-local Keep-Alive/Long-Poll, start_job/poll_job)."""

from __future__ import annotations

import json
import os
import signal
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.daemon import execute_mcp_command, execute_mcp_poll_job, execute_mcp_start_job
from opsairlock.jobs import (
    JOB_TRUNCATION_MARKER,
    jobs_dir_for_user,
    poll_local_job,
    start_local_job,
)
from opsairlock.mcp_server import OpsAirlockMCPServer
from opsairlock.runtime import _detect_gpu_label, collect_host_summary, sanitize_host_summary
from opsairlock.sandbox import teardown_sandbox_user
from opsairlock.ttl import GrantRegistry, iso_utc, utc_now


class TestV062Spec(unittest.TestCase):
    def test_t1_host_summary_single_multi_none_and_sanitize(self) -> None:
        self.assertEqual(__version__, "0.6.10")

        # Single GPU
        gpu_single = _detect_gpu_label(
            which_fn=lambda _: "/usr/bin/nvidia-smi",
            run_fn=lambda *a, **kw: SimpleNamespace(returncode=0, stdout="Tesla T4\n"),
        )
        self.assertEqual(gpu_single, "T4")

        # Multi-GPU
        gpu_multi = _detect_gpu_label(
            which_fn=lambda _: "/usr/bin/nvidia-smi",
            run_fn=lambda *a, **kw: SimpleNamespace(returncode=0, stdout="NVIDIA Tesla T4\nNVIDIA Tesla T4\n"),
        )
        self.assertEqual(gpu_multi, "T4x2")

        # No GPU
        gpu_none = _detect_gpu_label(
            which_fn=lambda _: None,
            run_fn=lambda *a, **kw: SimpleNamespace(returncode=1, stdout=""),
        )
        # Fallback path may or may not exist in test container; if not present -> "none"
        if not Path("/usr/local/nvidia/bin/nvidia-smi").is_file():
            self.assertEqual(gpu_none, "none")

        # Full collect_host_summary + mrkdwn sanitization + 64-char clamp
        hs = collect_host_summary(
            hostname_fn=lambda: "6e0b6b52057b.kaggle.internal",
            cpu_count_fn=lambda: 4,
            ram_gb_fn=lambda: 31,
            gpu_fn=lambda: "T4",
        )
        self.assertEqual(hs, "6e0b6b52057b | 4c/31G/T4")
        dirty = sanitize_host_summary("host`$(id)` <script> *bold* " + "A" * 100)
        self.assertLessEqual(len(dirty), 64)
        self.assertNotIn("`", dirty)
        self.assertNotIn("<", dirty)
        self.assertNotIn("*", dirty)

    def test_t2_thread_local_keepalive_non_blocking_and_stale_retry(self) -> None:
        state = {"conn_count": 0, "post_elapsed": None, "drop_once": True}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/v1/commands/next"):
                    time.sleep(0.8)
                    body = json.dumps({"command": None}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/v1/stale":
                    if state["drop_once"]:
                        state["drop_once"] = False
                        self.close_connection = True
                        try:
                            self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        self.connection.close()
                        return
                    body = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            port = srv.server_address[1]
            client = ApprovalClient(
                router_url=f"http://127.0.0.1:{port}",
                router_token="tok_test",
                server_label="kaggle-1",
            )
            # Launch slow long-poll on Thread A
            t_poll = threading.Thread(
                target=lambda: client.poll_next_command(wait=1, host_summary="h1 | 4c/31G/T4")
            )
            t_poll.start()
            time.sleep(0.1)

            # Concurrent POST on Thread B must NOT block behind Thread A's long-poll
            t0 = time.monotonic()
            res = client.post_command_result("cmd_1", "COMPLETED", "ok")
            elapsed = time.monotonic() - t0
            self.assertTrue(res.get("ok"))
            self.assertLess(elapsed, 0.4, f"POST blocked behind Long-Poll: {elapsed:.3f}s")
            t_poll.join(timeout=3.0)

            # Stale socket transparent 1-retry recovery
            stale_res = client._request("GET", "/api/v1/stale")
            self.assertTrue(stale_res.get("ok"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_t3_jobs_lifecycle_limit_sigkill_flock_truncation_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Start two long-running jobs -> 3rd hits JOB_LIMIT_EXCEEDED
            j1 = start_local_job("u1", "agent-ops-1", "sleep 30", 60, base_dir=td)
            self.assertEqual(j1["exit_code"], 0)
            self.assertEqual(j1["status"], "running")

            j2 = start_local_job("u1", "agent-ops-1", "sleep 30", 60, base_dir=td)
            self.assertEqual(j2["exit_code"], 0)

            j3 = start_local_job("u1", "agent-ops-1", "echo third", 60, base_dir=td)
            self.assertEqual(j3["exit_code"], 126)
            self.assertEqual(j3["error_code"], "JOB_LIMIT_EXCEEDED")

            # 2. Cross-actor isolation & invalid job_id
            bad_id = poll_local_job("u1", "agent-ops-1", "../etc/passwd", base_dir=td)
            self.assertEqual(bad_id["error_code"], "INVALID_JOB_ID")
            self.assertEqual(bad_id["exit_code"], 2)

            cross = poll_local_job("u1", "agent-ops-other", j1["job_id"], base_dir=td)
            self.assertEqual(cross["error_code"], "JOB_NOT_FOUND")
            self.assertEqual(cross["exit_code"], 2)

            # 3. Simulate OOM/SIGKILL on j1 wrapper -> flock releases -> poll reconciles exit_code=137 & frees slot
            jdir = jobs_dir_for_user("u1", base_dir=td)
            meta1 = json.loads((Path(jdir) / f"{j1['job_id']}.meta.json").read_text(encoding="utf-8"))
            pid1 = int(meta1["pid"])
            os.kill(pid1, signal.SIGKILL)
            # Wait briefly for kernel to reap/release flock
            deadline = time.monotonic() + 2.0
            polled = {}
            while time.monotonic() < deadline:
                polled = poll_local_job("u1", "agent-ops-1", j1["job_id"], base_dir=td)
                if polled.get("status") == "exited":
                    break
                time.sleep(0.05)
            self.assertEqual(polled.get("status"), "exited")
            self.assertEqual(polled.get("exit_code"), 137)

            # Clean up j2 as well
            meta2 = json.loads((Path(jdir) / f"{j2['job_id']}.meta.json").read_text(encoding="utf-8"))
            try:
                os.kill(int(meta2["pid"]), signal.SIGKILL)
            except OSError:
                pass

            # 4. Freed slot allows a new job with log truncation check
            j4 = start_local_job(
                "u1",
                "agent-ops-1",
                "python3 -c 'print(\"X\" * 1024)'",
                30,
                base_dir=td,
                log_max_bytes=128,
            )
            self.assertEqual(j4["exit_code"], 0)
            deadline = time.monotonic() + 5.0
            p4 = {}
            while time.monotonic() < deadline:
                p4 = poll_local_job("u1", "agent-ops-1", j4["job_id"], tail_lines=50, base_dir=td)
                if p4.get("status") == "exited":
                    break
                time.sleep(0.05)
            self.assertEqual(p4.get("status"), "exited")
            self.assertEqual(p4.get("exit_code"), 0)
            self.assertTrue(p4.get("log_truncated"))
            self.assertIn(JOB_TRUNCATION_MARKER.decode("utf-8").strip(), p4.get("tail_output", ""))

            # 5. Symlink squatting -> SANDBOX_DIR_INVALID
            bad_link = Path(jobs_dir_for_user("u_sym", base_dir=td))
            bad_link.symlink_to(td)
            sym_res = start_local_job("u_sym", "agent-ops-sym", "echo hi", 30, base_dir=td)
            self.assertEqual(sym_res["exit_code"], 126)
            self.assertEqual(sym_res["error_code"], "SANDBOX_DIR_INVALID")

    def test_t4_teardown_and_mcp_tools_and_daemon_exec_ms(self) -> None:
        # Teardown cleans /tmp/opsairlock-jobs-<safe_user> after pkill
        recorded = []
        cmds = teardown_sandbox_user("agent-ops-job1", runner=lambda cmd: recorded.append(cmd))
        pkill_idx = cmds.index(["sudo", "pkill", "-9", "-u", "agent-ops-job1"])
        rm_idx = cmds.index(["sudo", "rm", "-rf", "/tmp/opsairlock-jobs-agent-ops-job1"])
        self.assertGreater(rm_idx, pkill_idx)

        # MCP tools/list exposes start_job & poll_job and dry_run works
        with tempfile.TemporaryDirectory() as td:
            srv = OpsAirlockMCPServer(audit_log=Path(td) / "audit.jsonl", dry_run=True)
            tlist = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            names = [t["name"] for t in tlist["result"]["tools"]]
            self.assertIn("airlock_exec", names)
            self.assertIn("start_job", names)
            self.assertIn("poll_job", names)

            s_resp = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "start_job", "arguments": {"command": "echo hi", "max_duration_sec": 60}},
            })
            s_data = json.loads(s_resp["result"]["content"][0]["text"])
            self.assertEqual(s_data["status"], "running")
            self.assertRegex(s_data["job_id"], r"^job_[0-9a-f]{12}$")

            p_resp = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "poll_job", "arguments": {"job_id": s_data["job_id"], "tail_lines": 10}},
            })
            p_data = json.loads(p_resp["result"]["content"][0]["text"])
            self.assertEqual(p_data["status"], "exited")
            self.assertEqual(p_data["exit_code"], 0)

            # Daemon execute_mcp_command returns exec_ms >= 0, and execute_mcp_start_job clamps effective_timeout_sec
            reg = GrantRegistry(path=Path(td) / "grants.json")
            from datetime import timedelta
            exp = iso_utc(utc_now() + timedelta(seconds=120))
            reg.add_grant(username="agent-ops-t4", mode="agent", target="prod", ttl_str="5m", expires_at=exp)
            exec_out = execute_mcp_command(
                ["agent-ops-t4", "30", "echo ok"],
                registry=reg,
                command_runner=lambda u, c, t: {"exit_code": 0, "stdout": "ok\n", "stderr": ""},
            )
            exec_json = json.loads(exec_out["result_text"])
            self.assertIn("exec_ms", exec_json)
            self.assertGreaterEqual(exec_json["exec_ms"], 0)

            seen_timeout = {}
            def _fake_job_runner(u: str, a: str, c: str, eff_t: int) -> dict:
                seen_timeout["val"] = eff_t
                return {"exit_code": 0, "job_id": "job_abcdef012345", "status": "running", "effective_timeout_sec": eff_t}

            sj_out = execute_mcp_start_job(
                ["agent-ops-t4", "1800", "sleep 10"],
                registry=reg,
                job_runner=_fake_job_runner,
            )
            self.assertEqual(sj_out["status"], "COMPLETED")
            self.assertLessEqual(seen_timeout["val"], 120)

            pj_out = execute_mcp_poll_job(
                ["agent-ops-t4", "job_abcdef012345", "50"],
                registry=reg,
                job_poller=lambda u, a, j, tl: {
                    "job_id": j, "status": "exited", "exit_code": 0,
                    "elapsed_sec": 1, "tail_output": "done", "log_truncated": False,
                },
            )
            self.assertEqual(pj_out["status"], "COMPLETED")
            self.assertEqual(json.loads(pj_out["result_text"])["tail_output"], "done")


if __name__ == "__main__":
    unittest.main()
