"""Isolated functional integrity audit tests covering scenarios 1–10.

All tests run against temporary SQLite databases and evidence directories so
existing user investigations under instance/ are never modified.
"""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
import database.models as models
from forensic.timeline import build_soc_overview


class FunctionalIntegrityAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "audit.sqlite3"
        self.evidence_dir = Path(self.temp.name) / "evidence"
        self.db_patch = patch.object(models, "DATABASE_PATH", self.db_path)
        self.upload_patch = patch.object(app_module, "UPLOAD_DIR", self.evidence_dir)
        self.db_patch.start()
        self.upload_patch.start()
        models.initialize()
        app_module.app.config.update(TESTING=True, SECRET_KEY="audit-session-key")
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.upload_patch.stop()
        self.db_patch.stop()
        self.temp.cleanup()

    def _csrf(self) -> str:
        self.client.get("/")
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def _upload(self, filename: str, content: bytes):
        return self.client.post(
            "/analyze",
            data={"csrf_token": self._csrf(), "log_file": (io.BytesIO(content), filename)},
            content_type="multipart/form-data",
        )

    def test_01_normal_activity_creates_no_findings_or_incidents(self):
        csv_data = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T10:00:00Z,login_success,priya,203.0.113.10,Successful login,success\n"
            "2026-12-22T14:30:00Z,file_read,priya,203.0.113.10,Opened weekly report,ok\n"
        ).encode("utf-8")
        res = self._upload("normal.csv", csv_data)
        self.assertEqual(res.status_code, 302)
        case = models.get(models.list_all()[0]["id"])
        data = json.loads(case["data_json"])
        self.assertEqual(len(data["events"]), 2)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["incidents"], [])
        summary = self.client.get(f"/investigations/{case['id']}/summary").get_json()
        self.assertEqual(summary["finding_count"], 0)
        self.assertEqual(summary["incident_count"], 0)

    def test_02_repeated_login_failures_detected_and_scored(self):
        csv_data = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T09:00:00Z,login_failure,dev,198.51.100.5,Failed login,rejected\n"
            "2026-12-22T09:02:00Z,login_failure,dev,198.51.100.5,Failed login,rejected\n"
            "2026-12-22T09:05:00Z,login_failure,dev,198.51.100.5,Failed login,rejected\n"
        ).encode("utf-8")
        self._upload("brute.csv", csv_data)
        case = models.get(models.list_all()[0]["id"])
        data = json.loads(case["data_json"])
        rules = [f["rule"] for f in data["findings"]]
        self.assertEqual(rules.count("authentication_failure"), 3)
        self.assertEqual(rules.count("repeated_login_failures"), 1)
        self.assertEqual(len(data["incidents"]), 1)
        # 3 * 30 + 50 = 140 -> capped at 100 (Critical)
        self.assertEqual(data["incidents"][0]["raw_score"], 140)
        self.assertEqual(data["incidents"][0]["score"], 100)
        self.assertEqual(data["incidents"][0]["severity"], "Critical")

    def test_03_privilege_activity_and_top_rule_uses_highest_severity(self):
        csv_data = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T11:00:00Z,access_denied,maya,198.51.100.9,Access denied,denied\n"
            "2026-12-22T11:03:00Z,privilege_change,maya,198.51.100.9,Executed sudo command,review\n"
        ).encode("utf-8")
        self._upload("priv.csv", csv_data)
        summary_rows = models.list_all_with_summary()
        self.assertEqual(summary_rows[0]["top_rule"], "Privilege Related")
        data = json.loads(models.get(summary_rows[0]["id"])["data_json"])
        # 15 (access_denied) + 45 (privilege_related) = 60 -> High
        self.assertEqual(data["incidents"][0]["score"], 60)
        self.assertEqual(data["incidents"][0]["severity"], "High")

    def test_04_unrelated_users_and_ips_not_correlated(self):
        csv_data = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T12:00:00Z,login_failure,user_a,192.0.2.10,Failed login,rejected\n"
            "2026-12-22T12:01:00Z,login_failure,user_b,198.51.100.20,Failed login,rejected\n"
        ).encode("utf-8")
        self._upload("unrelated.csv", csv_data)
        data = json.loads(models.get(models.list_all()[0]["id"])["data_json"])
        self.assertEqual(len(data["incidents"]), 2)
        identities = {(inc["username"], inc["source_ip"]) for inc in data["incidents"]}
        self.assertEqual(identities, {("user_a", "192.0.2.10"), ("user_b", "198.51.100.20")})

    def test_05_time_window_splits_after_30_minutes(self):
        csv_data = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T10:00:00Z,login_failure,ravi,198.51.100.3,Failed login,rejected\n"
            "2026-12-22T10:25:00Z,login_failure,ravi,198.51.100.3,Failed login,rejected\n"
            "2026-12-22T10:40:00Z,login_failure,ravi,198.51.100.3,Failed login,rejected\n"
        ).encode("utf-8")
        self._upload("window.csv", csv_data)
        data = json.loads(models.get(models.list_all()[0]["id"])["data_json"])
        self.assertEqual([len(inc["events"]) for inc in data["incidents"]], [2, 1])

    def test_06_different_inputs_produce_different_outputs(self):
        first = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T10:00:00Z,login_success,alpha,203.0.113.1,Successful login,ok\n"
        ).encode("utf-8")
        second = json.dumps(
            {
                "events": [
                    {
                        "timestamp": "2026-12-22T12:00:00Z",
                        "event_type": "access_denied",
                        "username": "beta",
                        "source_ip": "198.51.100.44",
                        "description": "Access denied to admin panel",
                        "status": "denied",
                    },
                    {
                        "timestamp": "2026-12-22T12:05:00Z",
                        "event_type": "privilege_change",
                        "username": "beta",
                        "source_ip": "198.51.100.44",
                        "description": "Role changed to administrator",
                        "status": "elevated",
                    },
                ]
            }
        ).encode("utf-8")
        self._upload("first.csv", first)
        self._upload("second.json", second)
        rows = models.list_all_with_summary()
        by_name = {r["filename"]: r for r in rows}
        self.assertEqual(by_name["first.csv"]["event_count"], 1)
        self.assertEqual(by_name["first.csv"]["incident_count"], 0)
        self.assertEqual(by_name["first.csv"]["highest_severity"], "None")
        self.assertEqual(by_name["second.json"]["event_count"], 2)
        self.assertEqual(by_name["second.json"]["incident_count"], 1)
        self.assertEqual(by_name["second.json"]["highest_severity"], "High")

    def test_07_empty_and_malformed_files_never_load_sample_data(self):
        for name, body in (
            ("empty.csv", b""),
            ("bad.json", b"{invalid"),
            ("no_ts.csv", b"timestamp,event_type\nnot-a-date,login_failure\n"),
            ("unsupported.txt", b"hello"),
        ):
            self._upload(name, body)
        self.assertEqual(models.list_all(), [])
        dashboard = self.client.get("/").get_data(as_text=True)
        self.assertIn("No investigations yet.", dashboard)

    def test_08_persistence_and_delete_updates_dashboard_metrics(self):
        payload = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T15:00:00Z,privilege_change,nina,198.51.100.88,Role changed to administrator,ok\n"
        ).encode("utf-8")
        self._upload("persist.csv", payload)
        case_id = models.list_all()[0]["id"]
        # Re-initialize simulates a fresh app startup against the same SQLite file.
        models.initialize()
        reloaded = models.get(case_id)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded["evidence_sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(build_soc_overview(models.list_all_with_summary())["investigation_count"], 1)
        self.client.post(f"/investigations/{case_id}/delete", data={"csrf_token": self._csrf()})
        overview_after = build_soc_overview(models.list_all_with_summary())
        self.assertEqual(overview_after["investigation_count"], 0)
        self.assertEqual(overview_after["total_events"], 0)
        self.assertEqual(overview_after["total_incidents"], 0)

    def test_09_reports_match_stored_sqlite_record_and_digest(self):
        payload = (
            "timestamp,event_type,username,source_ip,description,status\n"
            "2026-12-22T16:00:00Z,login_failure,omar,198.51.100.70,Failed login,rejected\n"
            "2026-12-22T16:03:00Z,privilege_change,omar,198.51.100.70,Elevated privilege via sudo,review\n"
        ).encode("utf-8")
        self._upload("report_check.csv", payload)
        rec = models.get(models.list_all()[0]["id"])
        stored_data = json.loads(rec["data_json"])
        expected_sha = hashlib.sha256(payload).hexdigest()

        json_report = self.client.get(f"/investigations/{rec['id']}/report").get_json()
        self.assertEqual(json_report["case_id"], f"IR-{rec['id']:04d}")
        self.assertEqual(json_report["filename"], "report_check.csv")
        self.assertEqual(json_report["evidence_sha256"], expected_sha)
        self.assertEqual(len(json_report["events"]), len(stored_data["events"]))
        self.assertEqual(len(json_report["findings"]), len(stored_data["findings"]))
        self.assertEqual(json_report["incidents"][0]["score"], stored_data["incidents"][0]["score"])
        self.assertEqual(json_report["incidents"][0]["severity"], stored_data["incidents"][0]["severity"])

        pdf_bytes = self.client.get(f"/investigations/{rec['id']}/pdf").data
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(f"IR-{rec['id']:04d}".encode("latin-1"), pdf_bytes)
        self.assertIn(expected_sha.encode("latin-1"), pdf_bytes)
        self.assertIn(b"report_check.csv", pdf_bytes)

        print_html = self.client.get(f"/investigations/{rec['id']}/print").get_data(as_text=True)
        self.assertIn(f"IR-{rec['id']:04d}", print_html)
        self.assertIn(expected_sha, print_html)
        self.assertIn("Risk score 75/100", print_html)

    def test_10_empty_database_shows_honest_zero_state(self):
        overview = build_soc_overview(models.list_all_with_summary())
        self.assertEqual(overview["investigation_count"], 0)
        self.assertEqual(overview["total_events"], 0)
        self.assertEqual(overview["total_findings"], 0)
        self.assertEqual(overview["total_incidents"], 0)
        self.assertEqual(overview["avg_risk_score"], 0)
        self.assertIsNone(overview["health_score"])
        self.assertEqual(overview["health_label"], "No Data")
        self.assertEqual(overview["topology_graph"]["nodes"], [])
        self.assertEqual(overview["volume_trend"], [])
        self.assertEqual(overview["recent_timeline"], [])
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('data-score=""', html)
        self.assertIn('data-label="No Data"', html)
        self.assertIn("No investigations yet.", html)


if __name__ == "__main__":
    unittest.main()
