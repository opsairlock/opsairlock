import unittest

from opsairlock.sandbox import build_sandbox_plan, render_sudoers_whitelist


class TestSandboxProfiles(unittest.TestCase):
    def test_readonly_profile_has_no_sudo_and_no_docker_group(self):
        plan = build_sandbox_plan("readonly", "agent-ops-1234")
        self.assertEqual(plan["profile"], "readonly")
        self.assertFalse(plan["docker_group_granted"])
        self.assertIsNone(plan["sudoers_content"])
        flat = " ".join(" ".join(c) for c in plan["commands"])
        self.assertNotIn("docker", flat)

    def test_workspace_profile_requires_safe_absolute_workdir(self):
        with self.assertRaises(ValueError):
            build_sandbox_plan("workspace", "human-ops-1")
        with self.assertRaises(ValueError):
            build_sandbox_plan("workspace", "human-ops-1", workdir="/etc")
        plan = build_sandbox_plan("workspace", "human-ops-1", workdir="/srv/n8n")
        self.assertEqual(plan["workdir"], "/srv/n8n")
        self.assertIsNone(plan["sudoers_content"])

    def test_deploy_profile_narrow_sudoers_never_docker_group(self):
        plan = build_sandbox_plan("deploy", "human-ops-2", workdir="/srv/n8n", service_unit="caddy")
        self.assertFalse(plan["docker_group_granted"])
        sudoers = plan["sudoers_content"]
        self.assertIn("docker compose -f /srv/n8n/docker-compose.yml up -d", sudoers)
        self.assertIn("systemctl restart caddy", sudoers)
        self.assertNotIn("NOPASSWD: ALL", sudoers)


if __name__ == "__main__":
    unittest.main()
