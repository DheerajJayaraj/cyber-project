import csv
import json
import tempfile
import unittest
from pathlib import Path

from detection.correlation import correlate
from detection.risk_scoring import score_incident
from detection.rules import detect
from forensic.log_parser import LogParseError, parse_log
from forensic.normalizer import normalize
from forensic.timeline import build_correlation_graph, build_soc_overview, build_summary, build_timeline, build_volume_trend


ROOT = Path(__file__).resolve().parents[1]


class ParserTests(unittest.TestCase):
    def test_csv_and_json_inputs(self):
        csv_rows = parse_log(ROOT / "sample_logs" / "authentication_logs.csv")
        json_rows = parse_log(ROOT / "sample_logs" / "system_events.json")
        self.assertEqual(len(csv_rows), 6)
        self.assertEqual(len(json_rows), 4)

    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.json"
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(LogParseError):
                parse_log(path)

    def test_normalizer_converts_utc_and_records_invalid_rows(self):
        events, errors = normalize([
            {"timestamp": "2026-12-21T10:00:00+02:00", "type": "login_success"},
            {"timestamp": "not-a-date", "type": "login_failure"},
        ])
        self.assertEqual(events[0]["timestamp"], "2026-12-21T08:00:00+00:00")
        self.assertEqual(events[0]["username"], "")
        self.assertEqual(len(errors), 1)


class DetectionAndCorrelationTests(unittest.TestCase):
    @staticmethod
    def event(ref, minutes, kind="login_failure", username="casey", ip="198.51.100.77", description=""):
        from datetime import datetime, timedelta, timezone
        timestamp = datetime(2026, 12, 21, tzinfo=timezone.utc) + timedelta(minutes=minutes)
        return {"timestamp": timestamp.isoformat(timespec="seconds"), "event_type": kind,
                "username": username, "source_ip": ip, "description": description,
                "status": "", "source_ref": ref}

    def test_login_privilege_and_repeated_activity_rules(self):
        events = [self.event("row-1", 0), self.event("row-2", 2), self.event("row-3", 4),
                  self.event("row-4", 5, "role_changed", description="Role changed to administrator"),
                  self.event("row-5", 6, "process_start", description="pseudo terminal initialized")]
        findings = detect(events)
        rules = {item["rule"] for item in findings}
        self.assertIn("authentication_failure", rules)
        self.assertIn("repeated_login_failures", rules)
        self.assertIn("privilege_related", rules)
        self.assertNotIn("privilege_related", {item["rule"] for item in detect([events[-1]])})
        repeated = [item for item in findings if item["rule"] == "repeated_login_failures"]
        self.assertEqual(len(repeated), 1)
        self.assertEqual(repeated[0]["source_ref"], "row-3")

    def test_repeated_activity_has_a_30_minute_window(self):
        events = [self.event("row-1", 0), self.event("row-2", 20), self.event("row-3", 40)]
        self.assertFalse(any(item["rule"] == "repeated_login_failures" for item in detect(events)))

    def test_correlation_window_does_not_chain_past_30_minutes(self):
        events = [self.event("row-1", 0), self.event("row-2", 20), self.event("row-3", 40)]
        findings = [{"source_ref": event["source_ref"], "rule": "fixture", "score": 1} for event in events]
        incidents = correlate(events, findings)
        self.assertEqual([len(item["events"]) for item in incidents], [2, 1])
        self.assertEqual(incidents[0]["events"][-1]["source_ref"], "row-2")

    def test_unusual_login_time_and_multiple_source_ips(self):
        events = [
            self.event("row-1", 120, kind="login_success", username="sam", ip="203.0.113.10", description="Successful login"),
            self.event("row-2", 720, kind="login_success", username="sam", ip="203.0.113.45", description="Successful login"),
        ]
        findings = detect(events)
        rules = {item["rule"] for item in findings}
        self.assertIn("unusual_login_time", rules)
        self.assertIn("multiple_source_ips", rules)

    def test_risk_scoring_breakdown_and_recommendations(self):
        findings = [
            {"source_ref": "row-1", "rule": "authentication_failure", "severity": "Medium", "score": 30},
            {"source_ref": "row-2", "rule": "repeated_login_failures", "severity": "High", "score": 50},
            {"source_ref": "row-3", "rule": "privilege_related", "severity": "High", "score": 45},
        ]
        assessment = score_incident(findings)
        self.assertEqual(assessment["score"], 100)
        self.assertEqual(assessment["raw_score"], 125)
        self.assertEqual(assessment["severity"], "Critical")
        self.assertIn("capped at 100/100", assessment["score_explanation"])
        self.assertTrue(assessment["recommendations"])

    def test_timeline_and_summary_aggregation(self):
        events = [
            self.event("row-2", 10, kind="login_success", username="sam", ip="203.0.113.10"),
            self.event("row-1", 0, kind="login_failure", username="sam", ip="203.0.113.10"),
        ]
        findings = detect(events)
        incidents = correlate(events, findings)
        timeline = build_timeline(events, findings)
        summary = build_summary(events, findings, incidents)
        self.assertEqual([item["source_ref"] for item in timeline], ["row-1", "row-2"])
        self.assertTrue(timeline[0]["is_flagged"])
        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["unique_users"], ["sam"])

    def test_soc_overview_graph_and_volume_trend(self):
        events = [
            self.event("row-1", 0, kind="login_failure", username="sam", ip="203.0.113.10"),
            self.event("row-2", 65, kind="login_success", username="sam", ip="203.0.113.10"),
        ]
        findings = detect(events)
        incidents = correlate(events, findings)
        graph = build_correlation_graph(events, findings)
        self.assertTrue(any(n["kind"] == "source" for n in graph["nodes"]))
        self.assertTrue(any(e["flagged"] for e in graph["edges"]))
        trend = build_volume_trend(events, findings)
        self.assertEqual(len(trend), 2)
        overview = build_soc_overview([{"id": 1, "filename": "auth.csv", "data": {"events": events, "findings": findings, "incidents": incidents}}])
        self.assertEqual(overview["investigation_count"], 1)
        self.assertLessEqual(overview["health_score"], 100)
        self.assertGreaterEqual(overview["health_score"], 0)
        self.assertTrue(overview["recent_timeline"])
        self.assertIn("auth.csv" if False else "1 investigation", overview["forensic_summary"])

    def test_posture_health_score_does_not_saturate_at_zero(self):
        def make_case(case_id, severities):
            return {
                "id": case_id,
                "filename": f"case-{case_id}.csv",
                "data": {
                    "events": [],
                    "findings": [],
                    "incidents": [{"severity": sev, "score": 100 if sev == "Critical" else 40} for sev in severities],
                },
            }

        clean = build_soc_overview([make_case(1, [])])
        self.assertEqual(clean["health_score"], 100)
        self.assertEqual(clean["health_label"], "Healthy")

        six_critical = build_soc_overview([make_case(i, ["Critical"]) for i in range(1, 7)])
        self.assertEqual(six_critical["health_score"], 35)
        self.assertEqual(six_critical["health_label"], "Critical")
        self.assertEqual(six_critical["avg_risk_score"], 100)

        higher_density = build_soc_overview([make_case(i, ["Critical", "Critical"]) for i in range(1, 7)])
        self.assertLess(higher_density["health_score"], six_critical["health_score"])
        self.assertGreater(higher_density["health_score"], 0)

        mostly_clean = build_soc_overview([make_case(1, ["Critical"])] + [make_case(i, []) for i in range(2, 11)])
        self.assertGreater(mostly_clean["health_score"], six_critical["health_score"])


class LabeledSyntheticEvaluation(unittest.TestCase):
    def test_labelled_demo_metrics(self):
        path = ROOT / "sample_logs" / "validation_labeled.csv"
        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        expected, errors = normalize(rows)
        self.assertFalse(errors)
        findings = detect(expected)
        predicted_refs = {item["source_ref"] for item in findings}
        labels = {f"row-{index}": row["expected_suspicious"].lower() == "true" for index, row in enumerate(rows, 1)}
        tp = sum(1 for ref, label in labels.items() if label and ref in predicted_refs)
        fp = sum(1 for ref, label in labels.items() if not label and ref in predicted_refs)
        fn = sum(1 for ref, label in labels.items() if label and ref not in predicted_refs)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        self.assertEqual((tp, fp, fn), (5, 0, 0))
        self.assertEqual((precision, recall), (1.0, 1.0))
        # This fixture is intentionally built around the implemented rules; it is not a
        # representative estimate of real-world detection performance.


if __name__ == "__main__":
    unittest.main()
