import importlib.machinery
import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace

from opsairlock.sandbox import (
    SANDBOX_GROUP,
    build_sandbox_plan,
    render_daemon_sudoers_whitelist,
    render_sudoers_whitelist,
)


def _load_priv_helper_module():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_mod", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestSandboxProfiles(unittest.TestCase):
    def test_readonly_profile_has_no_sudo_and_no_docker_group(self):
        plan = build_sandbox_plan("readonly", "agent-ops-1234")
        self.assertEqual(plan["profile"], "readonly")
        self.assertEqual(plan["sandbox_group"], SANDBOX_GROUP)
        self.assertFalse(plan["docker_group_granted"])
        self.assertIsNone(plan["sudoers_content"])
        flat = " ".join(" ".join(c) for c in plan["commands"])
        self.assertNotIn("docker", flat)
        self.assertIn(f"groupadd -f {SANDBOX_GROUP}", flat)
        self.assertIn(f"usermod -aG {SANDBOX_GROUP} agent-ops-1234", flat)

    def test_workspace_profile_requires_safe_absolute_workdir(self):
        with self.assertRaises(ValueError):
            build_sandbox_plan("workspace", "human-ops-1")
        with self.assertRaises(ValueError):
            build_sandbox_plan("workspace", "human-ops-1", workdir="/etc")
        plan = build_sandbox_plan("workspace", "human-ops-1", workdir="/srv/n8n")
        self.assertEqual(plan["workdir"], "/srv/n8n")
        self.assertIsNone(plan["sudoers_content"])
        flat = " ".join(" ".join(c) for c in plan["commands"])
        self.assertIn(f"usermod -aG {SANDBOX_GROUP} human-ops-1", flat)

    def test_deploy_profile_narrow_sudoers_never_docker_group(self):
        plan = build_sandbox_plan("deploy", "human-ops-2", workdir="/srv/n8n", service_unit="caddy")
        self.assertFalse(plan["docker_group_granted"])
        sudoers = plan["sudoers_content"]
        self.assertIn("docker compose -f /srv/n8n/docker-compose.yml up -d", sudoers)
        self.assertIn("systemctl restart caddy", sudoers)
        self.assertNotIn("NOPASSWD: ALL", sudoers)

    def test_priv_helper_exists_isolated_and_matches_daemon_sudoers_contract(self):
        root = Path(__file__).resolve().parent.parent
        helper_path = root / "bin" / "opsairlock-priv-helper"
        self.assertTrue(helper_path.is_file())
        first_line = helper_path.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first_line, "#!/usr/bin/python3 -I")

        install_sh = (root / "install.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/local/sbin/opsairlock-priv-helper", install_sh)
        self.assertIn("install -o root -g root -m 0755", install_sh)

        ds = render_daemon_sudoers_whitelist("ubuntu")
        self.assertIn("/usr/local/sbin/opsairlock-priv-helper", ds)
        self.assertIn(f"%{SANDBOX_GROUP}", ds)

    def test_priv_helper_provision_and_teardown_happy_path_and_rejections(self):
        mod = _load_priv_helper_module()
        calls = []

        def fake_runner(cmd, input_text=None):
            calls.append((cmd, input_text))
            return SimpleNamespace(returncode=0)

        import tempfile
        import shutil
        safe_base = Path.home() / "opsairlock_test_priv_helper_base"
        safe_base.mkdir(parents=True, exist_ok=True)
        deploy_dir = Path(tempfile.mkdtemp(prefix="app_", dir=str(safe_base)))
        try:
            (deploy_dir / "docker-compose.yml").write_text(
                "services:\n  web:\n    image: nginx:alpine\n",
                encoding="utf-8",
            )
            mod.handle_provision(
                {
                    "username": "agent-ops-a1b2",
                    "profile": "deploy",
                    "workdir": str(deploy_dir),
                    "service_unit": "caddy",
                    "expire_date": "2026-12-31",
                    "bastion_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey opsairlock",
                },
                runner=fake_runner,
            )
        finally:
            shutil.rmtree(deploy_dir, ignore_errors=True)
            try:
                safe_base.rmdir()
            except OSError:
                pass
        flat = [" ".join(c[0]) for c in calls]
        self.assertTrue(any(f"groupadd -f {SANDBOX_GROUP}" in line for line in flat))
        self.assertTrue(any(f"usermod -aG {SANDBOX_GROUP} agent-ops-a1b2" in line for line in flat))
        self.assertTrue(any("visudo -cf /etc/sudoers.d/.opsairlock-agent-ops-a1b2.tmp" in line for line in flat))
        self.assertTrue(any("/etc/sudoers.d/opsairlock-agent-ops-a1b2" in line for line in flat))
        self.assertTrue(any("/home/agent-ops-a1b2/.ssh/authorized_keys" in line for line in flat))

        td_calls = []
        mod.handle_teardown("agent-ops-a1b2", runner=lambda cmd: td_calls.append(" ".join(cmd)))
        self.assertTrue(any("usermod -L agent-ops-a1b2" in line for line in td_calls))
        self.assertTrue(any("userdel -r -f agent-ops-a1b2" in line for line in td_calls))

        # Security rejections
        with self.assertRaises(ValueError):
            mod.handle_provision({"username": "ubuntu", "profile": "readonly"}, runner=fake_runner)
        with self.assertRaises(ValueError):
            mod.handle_provision({"username": "agent-ops-x1", "profile": "workspace", "workdir": "/etc"}, runner=fake_runner)
        with self.assertRaises(ValueError):
            mod.handle_provision(
                {
                    "username": "agent-ops-x1",
                    "profile": "readonly",
                    "bastion_pubkey": "ssh-ed25519 AAAA\nssh-ed25519 BBBB",
                },
                runner=fake_runner,
            )
        with self.assertRaises(ValueError):
            mod.handle_teardown("root", runner=fake_runner)


    def test_priv_helper_blocks_unsafe_compose_and_symlinks(self):
        import tempfile
        import shutil

        mod = _load_priv_helper_module()
        calls = []

        def fake_runner(cmd, input_text=None):
            calls.append(cmd)
            return SimpleNamespace(returncode=0)

        safe_base = Path.home() / "opsairlock_test_priv_p0"
        safe_base.mkdir(parents=True, exist_ok=True)
        try:
            # 1. Unsafe docker-compose.yml (privileged: true / docker.sock) rejected before any command runs
            d_bad = Path(tempfile.mkdtemp(prefix="bad_", dir=str(safe_base)))
            (d_bad / "docker-compose.yml").write_text(
                "services:\n  pwn:\n    image: alpine\n    privileged: true\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx1:
                mod.handle_provision(
                    {"username": "agent-ops-p0a", "profile": "deploy", "workdir": str(d_bad)},
                    runner=fake_runner,
                )
            self.assertIn("privileged", str(ctx1.exception))
            self.assertEqual(calls, [])

            # 2. Symlink docker-compose.yml rejected before chown/chmod
            d_sym = Path(tempfile.mkdtemp(prefix="sym_", dir=str(safe_base)))
            (d_sym / "docker-compose.yml").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError) as ctx2:
                mod.handle_provision(
                    {"username": "agent-ops-p0b", "profile": "deploy", "workdir": str(d_sym)},
                    runner=fake_runner,
                )
            self.assertIn("symlink", str(ctx2.exception).lower())
            self.assertEqual(calls, [])

            # 3. Symlink .env rejected before chown/chmod
            d_env = Path(tempfile.mkdtemp(prefix="env_", dir=str(safe_base)))
            (d_env / "docker-compose.yml").write_text(
                "services:\n  web:\n    image: nginx:alpine\n",
                encoding="utf-8",
            )
            (d_env / ".env").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError) as ctx3:
                mod.handle_provision(
                    {"username": "agent-ops-p0c", "profile": "deploy", "workdir": str(d_env)},
                    runner=fake_runner,
                )
            self.assertIn("symlink", str(ctx3.exception).lower())
            self.assertEqual(calls, [])

            # 4. Missing docker-compose.yml fails closed
            d_empty = Path(tempfile.mkdtemp(prefix="empty_", dir=str(safe_base)))
            with self.assertRaises(ValueError) as ctx4:
                mod.handle_provision(
                    {"username": "agent-ops-p0d", "profile": "deploy", "workdir": str(d_empty)},
                    runner=fake_runner,
                )
            self.assertIn("not found", str(ctx4.exception).lower())
            self.assertEqual(calls, [])
        finally:
            shutil.rmtree(safe_base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
