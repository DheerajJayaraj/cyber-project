import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
import database.models as models


class PersistenceTests(unittest.TestCase):
    def test_database_round_trip_and_schema_migration(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "records.sqlite3"
            with patch.object(models, "DATABASE_PATH", path):
                models.initialize()
                item_id = models.save("fixture.csv", [{"source_ref": "row-1"}], [], [], "evidence.csv", "abc", ["row 2 skipped"])
                item = models.get(item_id)
                self.assertEqual(item["filename"], "fixture.csv")
                self.assertEqual(item["evidence_sha256"], "abc")
                self.assertEqual(json.loads(item["validation_errors_json"]), ["row 2 skipped"])
                self.assertEqual(models.list_all()[0]["event_count"], 1)


class FlaskWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "test.sqlite3"
        self.evidence_dir = Path(self.temp.name) / "evidence"
        self.db_patch = patch.object(models, "DATABASE_PATH", self.db_path)
        self.upload_patch = patch.object(app_module, "UPLOAD_DIR", self.evidence_dir)
        self.db_patch.start()
        self.upload_patch.start()
        models.initialize()
        app_module.app.config.update(TESTING=True, SECRET_KEY="test-session-key")
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.upload_patch.stop()
        self.db_patch.stop()
        self.temp.cleanup()

    def csrf(self):
        self.client.get("/")
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def test_upload_persists_original_and_reports_digest(self):
        data = b"timestamp,event_type,username,source_ip,description,status\n2026-12-21T08:00:00Z,login_failure,casey,198.51.100.77,Failed login,password rejected\n"
        response = self.client.post("/analyze", data={"csrf_token": self.csrf(), "log_file": ( __import__("io").BytesIO(data), "fixture.csv")}, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 302)
        item = models.get(models.list_all()[0]["id"])
        source = self.evidence_dir / item["evidence_name"]
        self.assertEqual(source.read_bytes(), data)
        self.assertEqual(item["evidence_sha256"], hashlib.sha256(data).hexdigest())
        case_id = item["id"]
        evidence_response = self.client.get(f"/investigations/{case_id}/evidence")
        self.assertEqual(evidence_response.data, data)
        evidence_response.close()
        report = self.client.get(f"/investigations/{case_id}/report")
        self.assertEqual(report.status_code, 200)
        self.assertEqual(json.loads(report.data)["evidence_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.client.get(f"/investigations/{case_id}/print").status_code, 200)
        pdf = self.client.get(f"/investigations/{case_id}/pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf.data)
        summary = self.client.get(f"/investigations/{case_id}/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(json.loads(summary.data)["case_id"], f"IR-{case_id:04d}")
        favicon = self.client.get("/favicon.ico")
        self.assertEqual(favicon.status_code, 200)
        delete_response = self.client.post(f"/investigations/{case_id}/delete", data={"csrf_token": self.csrf()})
        self.assertEqual(delete_response.status_code, 302)
        self.assertIsNone(models.get(case_id))
        self.assertFalse(source.exists())

    def test_csrf_and_extension_validation(self):
        dashboard = self.client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertEqual(dashboard.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(dashboard.headers["X-Frame-Options"], "DENY")
        invalid_token = self.client.post("/analyze", data={"csrf_token": "bad", "log_file": (__import__("io").BytesIO(b"x"), "fixture.csv")})
        self.assertEqual(invalid_token.status_code, 400)
        response = self.client.post("/analyze", data={"csrf_token": self.csrf(), "log_file": (__import__("io").BytesIO(b"x"), "fixture.exe")})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(models.list_all(), [])

    def test_delete_requires_valid_csrf(self):
        item_id = models.save("fixture.csv", [{"source_ref": "row-1"}], [], [])
        bad = self.client.post(f"/investigations/{item_id}/delete", data={"csrf_token": "bad"})
        self.assertEqual(bad.status_code, 400)
        self.assertIsNotNone(models.get(item_id))

    def test_empty_and_malformed_uploads_are_rejected_cleanly(self):
        io_mod = __import__("io")
        cases = [
            ("empty.csv", b""),
            ("headers_only.csv", b"timestamp,event_type,username\n"),
            ("bad_timestamps.csv", b"timestamp,event_type,username\nnot-a-date,login_failure,alex\n"),
            ("broken.json", b"{not valid json"),
            ("wrong_shape.json", b'{"foo": "bar"}'),
        ]
        for filename, payload in cases:
            res = self.client.post(
                "/analyze",
                data={"csrf_token": self.csrf(), "log_file": (io_mod.BytesIO(payload), filename)},
                content_type="multipart/form-data",
            )
            self.assertEqual(res.status_code, 302, f"Unexpected status for {filename}")
        self.assertEqual(models.list_all(), [])
        if self.evidence_dir.exists():
            self.assertEqual(list(self.evidence_dir.iterdir()), [])

    def test_missing_investigation_returns_404(self):
        for suffix in ("", "/summary", "/report", "/pdf", "/print", "/evidence"):
            res = self.client.get(f"/investigations/9999{suffix}")
            self.assertEqual(res.status_code, 404)


if __name__ == "__main__":
    unittest.main()
