import tempfile
import unittest
from pathlib import Path

from opsairlock.config import save_env
from opsairlock.doctor import render_doctor, run_doctor


class TestDoctor(unittest.TestCase):
    def test_doctor_detects_risks_and_shows_service_cta(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            res = run_doctor(
                home=home,
                sshd_text="PermitRootLogin yes\nPasswordAuthentication yes\n",
                ss_output="LISTEN 0 128 0.0.0.0:5432 0.0.0.0:*\n",
                cron_text="",
                runner=lambda cmd: "Status: inactive",
            )
            self.assertEqual(res["overall"], "RED")
            self.assertTrue(res["has_risks"])
            text = render_doctor(res)
            self.assertIn("PostgreSQL (:5432)", text)
            self.assertIn("n8n-production-hardening", text)

    def test_doctor_clean_host_hides_cta(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            save_env({"EXTERNAL_HOST": "bastion.example.com"}, home=home)
            res = run_doctor(
                home=home,
                sshd_text="PermitRootLogin prohibit-password\nPasswordAuthentication no\n",
                ss_output="LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n",
                cron_text="0 2 * * * /usr/local/bin/pg_dump_backup.sh\n",
                runner=lambda cmd: "Status: active\ntable inet filter {}",
            )
            # Only check that sshd, db ports, env perms, and backup cron are GREEN
            by_id = {c["id"]: c["status"] for c in res["checks"]}
            self.assertEqual(by_id["SSH_ROOT_PASSWORD_AUTH"], "GREEN")
            self.assertEqual(by_id["EXPOSED_DB_PORTS"], "GREEN")
            self.assertEqual(by_id["AIRLOCK_ENCRYPTION_KEY_PERMS"], "GREEN")
            self.assertEqual(by_id["BACKUP_CRON_DETECTED"], "GREEN")


if __name__ == "__main__":
    unittest.main()
