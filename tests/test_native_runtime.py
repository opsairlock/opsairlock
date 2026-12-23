"""Unit tests for OpsAirlock v0.6.1 native Warpgate runtime, port conflict avoidance, and PID process management."""

from __future__ import annotations

import hashlib
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import UPSTREAM_WARPGATE_VERSION, __version__
from opsairlock.cli import main as cli_main
from opsairlock.config import load_env, patch_warpgate_yaml, save_env, write_runtime_files
from opsairlock.doctor import check_sshd_listening, run_doctor
from opsairlock.runtime import (
    WARPGATE_RELEASE_SHA256,
    DaemonManager,
    DockerRuntime,
    NativeRuntime,
    PidProcessManager,
    download_warpgate_binary,
    get_runtime,
    maybe_sudo,
    resolve_loopback_port,
    resolve_runtime_mode,
    resolve_warpgate_arch,
)


class _BytesResp:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestNativeRuntimeV060(unittest.TestCase):
    def test_version_and_pinned_sha256_constants(self) -> None:
        self.assertEqual(__version__, "0.6.10")
        self.assertEqual(UPSTREAM_WARPGATE_VERSION, "0.30.0")
        self.assertIn("x86_64-linux", WARPGATE_RELEASE_SHA256)
        self.assertIn("arm64-linux", WARPGATE_RELEASE_SHA256)
        for digest in WARPGATE_RELEASE_SHA256.values():
            self.assertEqual(len(digest), 64)

    def test_runtime_mode_default_is_docker_and_explicit_native(self) -> None:
        self.assertEqual(resolve_runtime_mode(None, None), "docker")
        self.assertEqual(resolve_runtime_mode(None, {"RUNTIME_MODE": "native"}), "native")
        self.assertEqual(resolve_runtime_mode("native", {"RUNTIME_MODE": "docker"}), "native")
        self.assertEqual(resolve_runtime_mode("docker", {"RUNTIME_MODE": "native"}), "docker")
        with self.assertRaises(ValueError):
            resolve_runtime_mode("auto", None)

    def test_docker_runtime_fails_closed_when_docker_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = DockerRuntime(Path(td))
            with mock.patch("opsairlock.runtime.shutil.which", return_value=None):
                with self.assertRaises(RuntimeError) as ctx:
                    rt.ensure_prerequisites()
                self.assertIn("--runtime native", str(ctx.exception))

    def test_arch_mapping_and_sha256_download_fail_closed(self) -> None:
        self.assertEqual(resolve_warpgate_arch("x86_64"), "x86_64-linux")
        self.assertEqual(resolve_warpgate_arch("AMD64"), "x86_64-linux")
        self.assertEqual(resolve_warpgate_arch("aarch64"), "arm64-linux")
        self.assertEqual(resolve_warpgate_arch("arm64"), "arm64-linux")
        with self.assertRaises(RuntimeError):
            resolve_warpgate_arch("riscv64")

        payload = b"#!/bin/sh\necho fake-warpgate\n"
        good_sha = hashlib.sha256(payload).hexdigest()
        bad_sha = "0" * 64

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "bin" / "warpgate"
            # Fail-closed on SHA-256 mismatch
            with self.assertRaises(RuntimeError) as ctx:
                download_warpgate_binary(
                    dest,
                    machine="x86_64",
                    expected_sha256=bad_sha,
                    opener=lambda req, timeout=120: _BytesResp(payload),
                )
            self.assertIn("SHA-256 mismatch", str(ctx.exception))
            self.assertFalse(dest.exists())

            # Succeeds when SHA-256 matches and caches idempotently
            calls = {"n": 0}

            def _opener(req, timeout=120):
                calls["n"] += 1
                self.assertIn("warpgate-v0.30.0-arm64-linux", req.full_url)
                return _BytesResp(payload)

            out = download_warpgate_binary(
                dest,
                machine="aarch64",
                expected_sha256=good_sha,
                opener=_opener,
            )
            self.assertEqual(out, dest)
            self.assertTrue(os.access(dest, os.X_OK))
            self.assertEqual(calls["n"], 1)

            # Second call hits local SHA-256 cache with zero network requests
            out2 = download_warpgate_binary(
                dest,
                machine="aarch64",
                expected_sha256=good_sha,
                opener=_opener,
            )
            self.assertEqual(out2, dest)
            self.assertEqual(calls["n"], 1)

    def test_native_runtime_explicit_config_and_encryption_key_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            fake_bin = home / "bin" / "warpgate"
            fake_bin.parent.mkdir(parents=True, exist_ok=True)
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)

            env = {
                "RUNTIME_MODE": "native",
                "LISTEN_PORT": "18888",
                "WARPGATE_ENCRYPTION_KEY": "dGVzdC1lbmNyeXB0aW9uLWtleQ==",
                "WARPGATE_ADMIN_PASSWORD": "TestAdminPassword123",
            }
            rt = get_runtime(env, home)
            self.assertIsInstance(rt, NativeRuntime)

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_WARPGATE_BIN": str(fake_bin)}):
                with mock.patch("opsairlock.runtime.subprocess.run") as m_run:
                    rt.setup(env)
                    m_run.assert_called_once()
                    cmd = m_run.call_args[0][0]
                    sub_env = m_run.call_args[1]["env"]
                    expected_cfg = str(home / "warpgate-data" / "warpgate.yaml")
                    self.assertEqual(
                        cmd,
                        [
                            str(fake_bin),
                            "--config",
                            expected_cfg,
                            "unattended-setup",
                            "--data-path",
                            str(home / "warpgate-data"),
                            "--http-port",
                            "18888",
                        ],
                    )
                    self.assertEqual(sub_env["WARPGATE_ENCRYPTION_KEY"], env["WARPGATE_ENCRYPTION_KEY"])
                    self.assertEqual(sub_env["WARPGATE_ADMIN_PASSWORD"], env["WARPGATE_ADMIN_PASSWORD"])

                with mock.patch("opsairlock.runtime.subprocess.run") as m_keys:
                    rt.get_client_keys(env)
                    cmd = m_keys.call_args[0][0]
                    sub_env = m_keys.call_args[1]["env"]
                    self.assertEqual(cmd, [str(fake_bin), "--config", expected_cfg, "client-keys"])
                    self.assertEqual(sub_env["WARPGATE_ENCRYPTION_KEY"], env["WARPGATE_ENCRYPTION_KEY"])

    def test_loopback_port_conflict_avoidance_and_yaml_sync(self) -> None:
        # Occupy a real ephemeral port on 127.0.0.1 and verify fallback probes next free port
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        occupied_port = blocker.getsockname()[1]
        try:
            chosen = resolve_loopback_port(
                preferred=occupied_port,
                fallback_start=18888,
                fallback_end=18988,
            )
            self.assertNotEqual(chosen, occupied_port)
            self.assertGreaterEqual(chosen, 18888)
        finally:
            blocker.close()

        # Verify patch_warpgate_yaml updates http.listen & ssh.listen
        sample = (
            "external_host: null\n"
            "http:\n"
            "  enable: true\n"
            "  listen: 0.0.0.0:8888\n"
            "  external_host: null\n"
            "  external_port: 8888\n"
            "  trust_x_forwarded_headers: false\n"
            "ssh:\n"
            "  enable: false\n"
            "  listen: 0.0.0.0:2222\n"
            "  host_key_verification: prompt\n"
        )
        patched = patch_warpgate_yaml(
            sample,
            external_host="s-demo.opsairlock.com",
            external_port=443,
            trust_x_forwarded=True,
            enable_agent_ssh=False,
            listen_addr="127.0.0.1:18888",
            ssh_listen_addr="127.0.0.1:2222",
        )
        self.assertIn("  listen: 127.0.0.1:18888", patched)
        self.assertIn("  listen: 127.0.0.1:2222", patched)
        self.assertIn("  external_port: 443", patched)
        self.assertIn("  trust_x_forwarded_headers: true", patched)

    def test_pid_process_manager_detached_idempotent_and_safe_stale_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            pm = PidProcessManager(home, "warpgate", "sleep")
            pid1 = pm.start([sys.executable, "-c", "import time; time.sleep(30)"], force_recreate=False)
            self.assertGreater(pid1, 1)
            self.assertTrue(pm.pid_file.is_file())
            self.assertTrue(pm.log_file.is_file())
            self.assertTrue(pm.is_running())

            # Idempotent start returns same PID
            pid2 = pm.start([sys.executable, "-c", "import time; time.sleep(30)"], force_recreate=False)
            self.assertEqual(pid1, pid2)

            # Force recreate replaces process cleanly
            pid3 = pm.start([sys.executable, "-c", "import time; time.sleep(30)"], force_recreate=True)
            self.assertNotEqual(pid1, pid3)
            self.assertTrue(pm.is_running())

            # Clean stop
            self.assertTrue(pm.stop())
            self.assertFalse(pm.is_running())
            self.assertFalse(pm.pid_file.exists())

            # Stale/reused PID (current test process does NOT match 'definitely-not-warpgate')
            pm_stale = PidProcessManager(home, "daemon", "definitely-not-warpgate-xyz")
            pm_stale.run_dir.mkdir(parents=True, exist_ok=True)
            pm_stale.pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
            # Must NOT kill current process; should clean stale PID file and return False
            self.assertIsNone(pm_stale.get_pid())
            self.assertFalse(pm_stale.pid_file.exists())

    def test_daemon_manager_falls_back_to_pid_without_systemd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            dm = DaemonManager(home)
            with mock.patch("opsairlock.runtime.is_systemd_user_available", return_value=False):
                with mock.patch.object(dm.proc_manager, "start", return_value=42424) as m_start:
                    res = dm.install_and_start(
                        opsairlock_bin="/usr/local/bin/opsairlock",
                        unit_text="[Unit]\n",
                        current_user="root",
                        dry_run=False,
                    )
                    self.assertEqual(res["manager"], "pid")
                    self.assertEqual(res["pid"], 42424)
                    m_start.assert_called_once()
                    args, kwargs = m_start.call_args
                    self.assertEqual(args[0], ["/usr/local/bin/opsairlock", "daemon"])
                    self.assertEqual(kwargs["env"]["OPSAIRLOCK_HOME"], str(home))

    def test_init_native_mode_defaults_loopback_target_and_skips_compose(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td}):
                rc = cli_main(["init", "--runtime", "native", "--port", "18888", "--dry-run"])
                self.assertEqual(rc, 0)
                env = load_env(home)
                self.assertEqual(env["RUNTIME_MODE"], "native")
                self.assertEqual(env["TARGET_HOST"], "127.0.0.1")
                self.assertEqual(env["LISTEN_PORT"], "18888")
                self.assertEqual(env["EXTERNAL_PORT"], "443")
                self.assertFalse((home / "docker-compose.yml").exists())

    def test_sshd_listening_check_and_doctor_integration(self) -> None:
        ok = check_sshd_listening(ss_output="LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n")
        self.assertEqual(ok["status"], "GREEN")
        miss = check_sshd_listening(ss_output="LISTEN 0 128 127.0.0.1:8888 0.0.0.0:*\n")
        self.assertEqual(miss["status"], "YELLOW")
        self.assertIn("sshd", miss["detail"])

        doc = run_doctor(
            sshd_text="PermitRootLogin no\nPasswordAuthentication no\n",
            ss_output="LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n",
            cron_text="0 2 * * * restic backup /data\n",
            runner=lambda cmd: "Status: active",
        )
        ids = [c["id"] for c in doc["checks"]]
        self.assertIn("SSHD_LISTENING", ids)

    def test_maybe_sudo_strips_prefix_for_root_only(self) -> None:
        with mock.patch("opsairlock.runtime.os.geteuid", return_value=0):
            self.assertEqual(maybe_sudo(["sudo", "-n", "/usr/local/sbin/helper", "provision"]), ["/usr/local/sbin/helper", "provision"])
            self.assertEqual(maybe_sudo(["sudo", "rm", "-rf", "/tmp/x"]), ["rm", "-rf", "/tmp/x"])
        with mock.patch("opsairlock.runtime.os.geteuid", return_value=1000):
            self.assertEqual(maybe_sudo(["sudo", "-n", "/usr/local/sbin/helper", "provision"]), ["sudo", "-n", "/usr/local/sbin/helper", "provision"])


    def test_loopback_sshd_manager_auto_starts_only_when_needed(self) -> None:
        from opsairlock.runtime import LoopbackSshdManager

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            mgr = LoopbackSshdManager(home)

            # 1. Host sshd already listening -> zero interference
            res_host = mgr.ensure_running(port=22, probe_fn=lambda h, p: True)
            self.assertTrue(res_host["running"])
            self.assertFalse(res_host["managed"])

            # 2. Not listening & root & sshd present -> auto-starts loopback-only sshd
            probe_calls = {"n": 0}

            def _probe(h: str, p: int) -> bool:
                probe_calls["n"] += 1
                return probe_calls["n"] >= 2

            with mock.patch("opsairlock.runtime.os.geteuid", return_value=0),                  mock.patch("opsairlock.runtime.shutil.which", side_effect=lambda x: "/usr/sbin/sshd" if x == "sshd" else None),                  mock.patch("opsairlock.runtime.Path.mkdir"),                  mock.patch.object(mgr.proc_manager, "start", return_value=51515) as m_start:
                res_auto = mgr.ensure_running(port=22, probe_fn=_probe)
                self.assertTrue(res_auto["running"])
                self.assertTrue(res_auto["managed"])
                self.assertEqual(res_auto["pid"], 51515)
                cmd = m_start.call_args[0][0]
                self.assertIn("ListenAddress=127.0.0.1", cmd)
                self.assertIn("Port=22", cmd)
                self.assertIn("PasswordAuthentication=no", cmd)
                self.assertIn("PubkeyAuthentication=yes", cmd)
                self.assertIn("UsePAM=no", cmd)

            # 3. Not listening & sshd missing -> clear install hint
            with mock.patch("opsairlock.runtime.shutil.which", return_value=None),                  mock.patch("opsairlock.runtime.Path.is_file", return_value=False):
                res_miss = mgr.ensure_running(port=22, probe_fn=lambda h, p: False)
                self.assertFalse(res_miss["running"])
                self.assertIn("openssh-server", res_miss["detail"])

    def test_sandbox_plan_unlocks_shadow_for_pubkey_only_auth(self) -> None:
        from opsairlock.sandbox import build_sandbox_plan

        for prof, kw in (
            ("readonly", {}),
            ("workspace", {"workdir": "/opt/app"}),
            ("deploy", {"workdir": "/opt/app"}),
        ):
            plan = build_sandbox_plan(profile=prof, username="human-ops-t1", **kw)
            self.assertIn(["sudo", "usermod", "-p", "*", "human-ops-t1"], plan["commands"])


if __name__ == "__main__":
    unittest.main()
