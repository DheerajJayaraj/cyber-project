import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone

from config import DATABASE_PATH


def connect():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE_PATH)
    db.row_factory = sqlite3.Row
    return db


@contextmanager
def connection():
    db = connect()
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with connection() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
            created_at TEXT NOT NULL, event_count INTEGER NOT NULL,
            incident_count INTEGER NOT NULL, data_json TEXT NOT NULL,
            evidence_name TEXT, evidence_sha256 TEXT, validation_errors_json TEXT NOT NULL DEFAULT '[]')""")
        columns = {row["name"] for row in db.execute("PRAGMA table_info(investigations)")}
        migrations = {
            "evidence_name": "ALTER TABLE investigations ADD COLUMN evidence_name TEXT",
            "evidence_sha256": "ALTER TABLE investigations ADD COLUMN evidence_sha256 TEXT",
            "validation_errors_json": "ALTER TABLE investigations ADD COLUMN validation_errors_json TEXT NOT NULL DEFAULT '[]'",
        }
        for column, statement in migrations.items():
            if column not in columns:
                db.execute(statement)


def save(filename, events, findings, incidents, evidence_name=None, evidence_sha256=None, validation_errors=None):
    with connection() as db:
        cursor = db.execute("INSERT INTO investigations(filename,created_at,event_count,incident_count,data_json,evidence_name,evidence_sha256,validation_errors_json) VALUES(?,?,?,?,?,?,?,?)",
            (filename, datetime.now(timezone.utc).isoformat(timespec="seconds"), len(events), len(incidents),
             json.dumps({"events": events, "findings": findings, "incidents": incidents}), evidence_name,
             evidence_sha256, json.dumps(validation_errors or [])))
        return cursor.lastrowid


def get(investigation_id):
    with connection() as db:
        row = db.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    return dict(row) if row else None


def list_all():
    with connection() as db:
        return [dict(row) for row in db.execute("SELECT id,filename,created_at,event_count,incident_count FROM investigations ORDER BY id DESC")]


def list_all_with_summary():
    with connection() as db:
        rows = db.execute(
            "SELECT id,filename,created_at,event_count,incident_count,data_json,evidence_sha256,validation_errors_json FROM investigations ORDER BY id DESC"
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        data = json.loads(item.pop("data_json") or "{}")
        validation_errors = json.loads(item.pop("validation_errors_json") or "[]")
        item["validation_error_count"] = len(validation_errors)
        item["validation_errors"] = validation_errors
        incidents = data.get("incidents") or []
        findings = data.get("findings") or []
        item["finding_count"] = len(findings)
        item["format"] = item["filename"].rsplit(".", 1)[-1].upper() if "." in item["filename"] else "LOG"
        item["rules"] = sorted({f.get("rule", "") for f in findings if f.get("rule")})
        if findings:
            severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
            rule_freq = Counter(f.get("rule", "") for f in findings if f.get("rule"))
            best_finding = min(
                (f for f in findings if f.get("rule")),
                key=lambda f: (
                    severity_rank.get(f.get("severity", "Low"), 4),
                    -rule_freq[f.get("rule", "")],
                    f.get("rule", ""),
                ),
            )
            item["top_rule"] = best_finding.get("rule", "").replace("_", " ").title()
        else:
            item["top_rule"] = "No rule match"
        item["severity_counts"] = {
            level: sum(1 for inc in incidents if inc.get("severity") == level)
            for level in ("Critical", "High", "Medium", "Low")
        }
        highest = "None"
        for level in ("Critical", "High", "Medium", "Low"):
            if item["severity_counts"][level] > 0:
                highest = level
                break
        item["highest_severity"] = highest
        item["data"] = data
        result.append(item)
    return result


def delete(investigation_id):
    with connection() as db:
        row = db.execute(
            "SELECT evidence_name FROM investigations WHERE id=?",
            (investigation_id,),
        ).fetchone()
        if not row:
            return None
        db.execute("DELETE FROM investigations WHERE id=?", (investigation_id,))
        return row["evidence_name"]
